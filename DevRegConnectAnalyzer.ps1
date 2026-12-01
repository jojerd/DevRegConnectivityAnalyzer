# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
<#
MIT License

Copyright (c) 2024 Josh Jerdon

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

.NOTES
    Name: DevRegConnectAnalyzer.ps1
    Requires: PowerShell 5.1
    Major Release History:
        8/2/2024- 1.0 Initial Release
        8/9/2024- 1.01 Added error handling for connection attempts.
        11/13/2024 - 1.05 Additional features and error handling.
        4/15/2025 - 1.06 Added better timeout exception handling to help prevent script from hanging when encountering unreachable destinations.
        4/25/2025 - 1.07 Added additional error handling for connection attempts and added additional endpoint for commercial tenants.
        4/30/2025 - 1.08 Removed a bad timeout exception catch block that was causing the script to fail when it should have continued. 
                    Added a check for a required component script to be present in the same directory as this script.
        7/23/2025 - 1.09 Major refactoring for improved error handling, resource management, and logging optimization.
        8/1/2025  - 1.10 Added support for proxy configuration and authentication.
        4/23/2026 - 1.11 Added cross-device passkey (caBLE) endpoint check (cable.ua5v.com) with caveats when blocked/unreachable — required for Android cross-device passkey sign-in.
        8/18/2026 - 1.12 Fixed WinHTTP proxy detection so the proxy port is no longer stripped, and the detected proxy is now
                    applied to outbound requests. Added an end-of-run summary report covering DNS, connection timeouts,
                    reachable endpoints, certificates presented, TLS versions negotiated, and TLS inspection findings.
        8/18/2026 - 1.13 Runtime-discovered endpoints (tenant metadata / federation hosts) are now resolved non-critically,
                    so an unresolvable host is reported instead of aborting the run. Added AD FS specific endpoint path
                    probes for federated tenants. Removed a stale duplicate Get-USGov definition.
        12/1/2026 - 1.14 Added iOS cross-device passkey registration/authentication endpoints (cable.auth.com,
                    app-site-association.cdn-apple.com, app-site-association.networking.apple) with platform-specific
                    caveats, and added Apple Inc. to expected TLS certificate issuers.

.SYNOPSIS
Automates the process for checking device registration and Windows Hello for Business connectivity to Entra. Its a best effort attempt to check everything from IP
addresses resolved per hostname, and attempts to connect to each hostname IP returned over port 443 and will also attempt to provide the TLS version and connection information.
This information is useful to help troubleshoot connectivity to various Microsoft Entra endpoints.

.DESCRIPTION
This utility will check connectivity and TLS encryption to the required endpoints to help provide insight into connectivity related issues with Device Registration
and Windows Hello for Business issues.

.PARAMETER TenantDomain
Specify the tenant domain to override automatic detection

.PARAMETER ConnectionTimeout
Connection timeout in milliseconds (default: 5000)

.PARAMETER Port
Port to test connectivity on (default: 443)

.PARAMETER SkipWindowsHello
Skip Windows Hello for Business endpoint testing

.EXAMPLE
PowerShell as an Administrator: .\DevRegConnectAnalyzer.ps1

.EXAMPLE
PowerShell as an Administrator: .\DevRegConnectAnalyzer.ps1 -TenantDomain "contoso.onmicrosoft.com" -ConnectionTimeout 10000

.EXAMPLE
PowerShell as an Administrator: .\DevRegConnectAnalyzer.ps1 -SkipWindowsHello

#>

[CmdletBinding()]
param(
    [string]$TenantDomain,
    [ValidateRange(1000, 30000)]
    [int]$ConnectionTimeout = 5000,
    [ValidateRange(1, 65535)]
    [int]$Port = 443,
    [switch]$SkipWindowsHello,
    [string]$LogPath = (Get-Location)
)

#Requires -RunAsAdministrator
$Global:ProgressPreference = 'SilentlyContinue'
$Script:Logname = 'DevRegConnectivity.log'

# Enforce modern TLS for outbound HTTP requests; include TLS 1.3 if available on this platform
try {
    $sp = [Net.SecurityProtocolType]::Tls12
    if ([System.Enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) {
        $sp = $sp -bor [Net.SecurityProtocolType]::Tls13
    }
    [Net.ServicePointManager]::SecurityProtocol = $sp
} catch { }

# Global proxy configuration
$Script:ProxyCredential = $null
$Script:UseSystemProxy = $false
$Script:ProxyUri = $null
$Script:ProxyConfigured = $false

# Result collections used to build the end-of-run summary report
$Script:DNSResults = New-Object System.Collections.ArrayList
$Script:PortResults = New-Object System.Collections.ArrayList
$Script:TLSResults = New-Object System.Collections.ArrayList
$Script:FederationResults = New-Object System.Collections.ArrayList
$Script:FederationInfo = $null
$Script:ScriptStartTime = Get-Date

function Write-LogEx {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        
        [Parameter(Mandatory)]
        [string]$LogName,
        
        [ValidateSet('Info', 'Warning', 'Error', 'Success', 'Failure')]
        [string]$Level = 'Info',
        
        [switch]$ToScreen,
        [switch]$ToScreenOnly
    )
    
    $TimeStamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $LogEntry = "[$TimeStamp] [$Level] $Message"
    
    if (-not $ToScreenOnly) {
        $LogFilePath = Join-Path $LogPath $LogName
        $LogEntry | Out-File -FilePath $LogFilePath -Append -Confirm:$false
    }
    
    if ($ToScreen -or $ToScreenOnly) {
        switch ($Level) {
            'Success' { Write-Host $Message -ForegroundColor Green }
            'Failure' { Write-Host $Message -ForegroundColor Red }
            'Warning' { Write-Host $Message -ForegroundColor Yellow }
            'Error'   { Write-Host $Message -ForegroundColor Red }
            default   { Write-Host $Message }
        }
    }
}

function Write-Log {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$String,

        [Parameter(Mandatory = $true)]
        [string]$Name,

        [switch]$OutHost,
        [switch]$OpenLog
    )

    begin {
        $LogFile = Join-Path $LogPath $Name
        if ($OpenLog) {
            Notepad.exe $LogFile
            exit
        }
    }
    process {
        $date = Get-Date -Format G
        $logstring = "[$date] - $String"

        $logstring | Out-File -FilePath $LogFile -Append -Confirm:$false
        if ($OutHost) { 
            Write-Host $logstring 
        }
        else { 
            Write-Verbose $logstring 
        }
    }
}

# Proxy detection and configuration functions
function Test-ProxyConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "Detecting proxy configuration..." -LogName $LogName -Level 'Info'
    
    # Check system proxy settings (WinINET / IE)
    try {
        $ProxySettings = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        
        if ($ProxySettings.ProxyEnable -eq 1 -and $ProxySettings.ProxyServer) {
            Write-LogEx -Message "System proxy detected: $($ProxySettings.ProxyServer)" -LogName $LogName -Level 'Info' -ToScreen
            $Script:UseSystemProxy = $true
            try { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
            Request-ProxyCredentials -LogName $LogName | Out-Null
            return $true
        }
        
        # Check for automatic proxy detection
        if ($ProxySettings.AutoDetect -eq 1) {
            Write-LogEx -Message "Automatic proxy detection enabled" -LogName $LogName -Level 'Info' -ToScreen
            $Script:UseSystemProxy = $true
            try { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
            Request-ProxyCredentials -LogName $LogName | Out-Null
            return $true
        }
        
        # Check for PAC file
        if ($ProxySettings.AutoConfigURL) {
            Write-LogEx -Message "PAC file configured: $($ProxySettings.AutoConfigURL)" -LogName $LogName -Level 'Info' -ToScreen
            $Script:UseSystemProxy = $true
            try { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials } catch { }
            Request-ProxyCredentials -LogName $LogName | Out-Null
            return $true
        }
        
        # Fall through to check WinHTTP proxy config as well.
    }
    catch {
        Write-LogEx -Message "Error detecting proxy configuration: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
    }

    # Check WinHTTP proxy settings (used by services and sometimes by apps)
    try {
        $winhttpOutput = & netsh.exe winhttp show proxy 2>$null | Out-String
        if ($winhttpOutput -and ($winhttpOutput -notmatch 'Direct access')) {
            if ($winhttpOutput -match '(?im)^\s*Proxy Server(?:\(s\)| List)?\s*:\s*(?<ProxyServers>.+?)\s*$') {
                $proxyServers = $Matches['ProxyServers'].Trim()
                if ($proxyServers) {
                    # Pick https= if present, else use the first entry
                    $httpsProxy = ($proxyServers -split ';') | Where-Object { $_ -match '^https=' } | Select-Object -First 1
                    $rawProxy = if ($httpsProxy) { ($httpsProxy -replace '^https=','') } else { ($proxyServers -split ';')[0] }
                    if ($rawProxy) {
                        Write-LogEx -Message "WinHTTP proxy detected: $rawProxy" -LogName $LogName -Level 'Info' -ToScreen
                        $Script:UseSystemProxy = $true
                        $Script:ProxyUri = if ($rawProxy -match '^[a-z][a-z0-9+.-]*://') { $rawProxy } else { "http://$rawProxy" }
                        try {
                            $wp = New-Object System.Net.WebProxy($Script:ProxyUri)
                            $wp.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials
                            [System.Net.WebRequest]::DefaultWebProxy = $wp
                        }
                        catch {
                            Write-LogEx -Message "Unable to configure WinHTTP proxy $($Script:ProxyUri): $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
                            $Script:UseSystemProxy = $false
                            $Script:ProxyUri = $null
                            return $false
                        }
                        return $true
                    }
                }
            }
        }
    } catch {
        Write-LogEx -Message "Error checking WinHTTP proxy: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
    }

    Write-LogEx -Message "No proxy configuration detected" -LogName $LogName -Level 'Info'
    return $false
}

function Request-ProxyCredentials {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "Proxy detected. Checking if credentials are required..." -LogName $LogName -Level 'Info' -ToScreen
    
    # Test connectivity without credentials first
    try {
        $TestUrl = "https://login.microsoftonline.com"
        Invoke-WebRequest -Uri $TestUrl -Method Head -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop | Out-Null
        Write-LogEx -Message "Proxy access successful without credentials" -LogName $LogName -Level 'Success'
        return $true
    }
    catch {
        if ($_.Exception.Message -match "407|Proxy Authentication Required|unauthorized") {
            Write-LogEx -Message "Proxy requires authentication" -LogName $LogName -Level 'Warning' -ToScreen
            
            # Prompt for credentials
            try {
                $Script:ProxyCredential = Get-Credential -Message "Enter proxy credentials for authentication" -UserName "$env:USERDOMAIN\$env:USERNAME"
                if ($Script:ProxyCredential) {
                    Write-LogEx -Message "Proxy credentials provided" -LogName $LogName -Level 'Success' -ToScreen
                    return $true
                }
                else {
                    Write-LogEx -Message "No proxy credentials provided. Connectivity may fail." -LogName $LogName -Level 'Warning' -ToScreen
                    return $false
                }
            }
            catch {
                Write-LogEx -Message "Error obtaining proxy credentials: $($_.Exception.Message)" -LogName $LogName -Level 'Warning' -ToScreen
                return $false
            }
        }
        else {
            Write-LogEx -Message "Connectivity test failed (non-proxy related): $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
            return $false
        }
    }
}

function Invoke-RestMethodWithProxy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,
        
        [Parameter(Mandatory)]
        [string]$LogName,
        
        [string]$Method = "Get",
        [int]$TimeoutSec = 10,
        [hashtable]$Headers = @{},
    [string]$UserAgent = "DevRegConnectivityAnalyzer/1.13"
    )
    
    # Ensure we always request JSON
    $allHeaders = @{}
    if ($Headers) { foreach ($k in $Headers.Keys) { $allHeaders[$k] = $Headers[$k] } }
    if (-not $allHeaders.ContainsKey('Accept')) { $allHeaders['Accept'] = 'application/json' }

    $InvokeParams = @{
        Uri = $Uri
        Method = $Method
        TimeoutSec = $TimeoutSec
        Headers = $allHeaders
        ErrorAction = 'Stop'
    }
    if (-not [string]::IsNullOrEmpty($UserAgent)) { $InvokeParams['UserAgent'] = $UserAgent }
    
    # Configure proxy settings if detected
    if ($Script:UseSystemProxy) {
        $InvokeParams['UseDefaultCredentials'] = $true
        $InvokeParams['ProxyUseDefaultCredentials'] = $true
        if ($Script:ProxyUri) {
            $InvokeParams['Proxy'] = $Script:ProxyUri
        }
        
        if ($Script:ProxyCredential) {
            $InvokeParams['ProxyCredential'] = $Script:ProxyCredential
            Write-LogEx -Message "Using proxy with provided credentials for $Uri" -LogName $LogName -Level 'Info'
        }
        else {
            Write-LogEx -Message "Using system proxy with default credentials for $Uri" -LogName $LogName -Level 'Info'
        }
    }
    
    try {
        $Response = Invoke-RestMethod @InvokeParams
        Write-LogEx -Message "Successfully retrieved data from $Uri" -LogName $LogName -Level 'Success'
        return $Response
    }
    catch [System.Net.WebException] {
        # Attempt to extract HTTP status code and response body for better diagnostics
        $httpStatus = $null; $statusDesc = $null; $respBody = $null
        try {
            if ($_.Exception.Response -and ($_.Exception.Response -is [System.Net.HttpWebResponse])) {
                $httpStatus = [int]$_.Exception.Response.StatusCode
                $statusDesc = $_.Exception.Response.StatusDescription
                try {
                    $rs = $_.Exception.Response.GetResponseStream()
                    if ($rs) { $sr = New-Object System.IO.StreamReader($rs); $respBody = $sr.ReadToEnd(); $sr.Dispose(); $rs.Dispose() }
                } catch { }
            }
        } catch { }

        if ($_.Exception.Message -match "407|Proxy Authentication Required") {
            Write-LogEx -Message "Proxy authentication failed for $Uri" -LogName $LogName -Level 'Error' -ToScreen
            throw "Proxy authentication required but credentials invalid or not provided"
        }
        elseif ($_.Exception.Message -match "timeout|timed out") {
            Write-LogEx -Message "Request to $Uri timed out" -LogName $LogName -Level 'Error'
            throw "Request timeout - check network connectivity and proxy configuration"
        }
        else {
            $extra = if ($httpStatus) { " (HTTP $httpStatus $statusDesc)" } else { "" }
            if ($respBody) {
                Write-Log -String "Response body: $respBody" -Name $LogName
                # Also surface a truncated body to screen for quick triage
                $snippet = if ($respBody.Length -gt 500) { $respBody.Substring(0,500) + '…' } else { $respBody }
                Write-LogEx -Message "Response snippet: $snippet" -LogName $LogName -Level 'Warning' -ToScreen
            }
            Write-LogEx -Message "Web request failed for $Uri$extra : $($_.Exception.Message)" -LogName $LogName -Level 'Error'
            throw
        }
    }
    catch {
        Write-LogEx -Message "Unexpected error calling $Uri : $($_.Exception.Message)" -LogName $LogName -Level 'Error'
        throw
    }
}

function Resolve-EndpointSafely {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Endpoint,
        
        [Parameter(Mandatory)]
        [string]$LogName,
        
        [switch]$Critical
    )
    
    try {
        # Get DNS records and filter for A records only to avoid property errors
        $DNSRecords = Resolve-DnsName -Name $Endpoint -Type A -ErrorAction Stop
        
        # Extract IP addresses from A records
        $DNS = $DNSRecords | Where-Object { $_.Type -eq 'A' } | 
               ForEach-Object { $_.IPAddress } |
               Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }
        
        if ($DNS.Count -gt 0) {
            # Cleaner screen output - just show the endpoint and count
            Write-LogEx -Message "  [+] $Endpoint ($($DNS.Count) IPs)" -LogName $LogName -Level 'Success' -ToScreenOnly
            # Detailed info goes to log
            Write-Log -String "$Endpoint resolved successfully ($($DNS.Count) IPs): $($DNS -join ', ')" -Name $LogName
            [void]$Script:DNSResults.Add([PSCustomObject]@{
                Hostname     = $Endpoint
                Resolved     = $true
                IPAddresses  = @($DNS)
                ErrorMessage = $null
            })
            return $DNS
        }
        else {
            throw "No valid IP addresses returned"
        }
    }
    catch {
        $ErrorMsg = "Unable to resolve DNS for $Endpoint : $($_.Exception.Message)"
        Write-LogEx -Message "  [-] $Endpoint - DNS resolution failed" -LogName $LogName -Level 'Error' -ToScreenOnly
        Write-Log -String $ErrorMsg -Name $LogName -OutHost
        
        [void]$Script:DNSResults.Add([PSCustomObject]@{
            Hostname     = $Endpoint
            Resolved     = $false
            IPAddresses  = @()
            ErrorMessage = $_.Exception.Message
        })

        if ($Critical) {
            Write-Error "Critical DNS resolution failure for $Endpoint" -ErrorAction Stop
        }
        return $null
    }
}

function Test-TLSConnection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Endpoint,
        
        [Parameter(Mandatory)]
        [string]$IPAddress,
        
        [Parameter(Mandatory)]
        [int]$Port,
        
        [Parameter(Mandatory)]
    [System.Security.Authentication.SslProtocols]$Protocol,
        
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $SocketClient = $null
    $Stream = $null
    $SecureChannel = $null
    
    try {
        $SocketClient = New-Object System.Net.Sockets.Socket([System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
        $SocketClient.Connect($IPAddress, $Port)
        
        $Stream = New-Object System.Net.Sockets.NetworkStream($SocketClient, $true)
        $SecureChannel = New-Object System.Net.Security.SslStream($Stream, $true)
    $SecureChannel.AuthenticateAsClient($Endpoint, $null, $Protocol, $false)
        
        $Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]$SecureChannel.RemoteCertificate
        $ConnectedCipher = [System.Security.Authentication.CipherAlgorithmType]$SecureChannel.CipherAlgorithm
        
        # SSL Inspection Detection
        $SSLInspectionIndicators = @()
        $ExpectedIssuers = @(
            "Microsoft Corporation", "DigiCert", "GlobalSign", "Entrust", "Sectigo",
            "Let's Encrypt", "Amazon", "GoDaddy", "Symantec", "VeriSign", "Thawte",
            "Google Trust Services", "GTS", "Apple Inc."
        )
        
        # Check for common SSL inspection indicators
        if ($Certificate.Issuer -match "Zscaler|BlueCoat|Forcepoint|Palo Alto|SonicWall|Fortinet|Check Point|McAfee|Symantec ProxySG|Cisco|Barracuda") {
            $SSLInspectionIndicators += "Corporate SSL inspection device detected in certificate chain"
        }
        
        if ($Certificate.Subject -notmatch $Endpoint -and $Certificate.Subject -match "\.local|\.corp|\.internal") {
            $SSLInspectionIndicators += "Certificate subject suggests internal SSL inspection"
        }
        
        # Check if certificate is self-signed or issued by internal CA
        if ($Certificate.Issuer -eq $Certificate.Subject) {
            $SSLInspectionIndicators += "Self-signed certificate detected"
        } elseif ($Certificate.Issuer -notmatch ($ExpectedIssuers -join "|")) {
            $SSLInspectionIndicators += "Certificate issued by non-standard CA (possible SSL inspection)"
        }
        
    $protoName = $Protocol.ToString()
    Write-LogEx -Message "  [+] TLS $protoName successful" -LogName $LogName -Level 'Success' -ToScreenOnly
        
        $ConnectedReport = [PSCustomObject]@{
            Hostname                = $Endpoint
            IPAddress               = $IPAddress
            PortChecked             = $Port
            Certificate             = $Certificate.Subject
            Thumbprint              = $Certificate.Thumbprint
            Issuer                  = $Certificate.Issuer
            CertIssueDate           = $Certificate.NotBefore
            CertExpires             = $Certificate.NotAfter
            KeyLength               = $Certificate.PublicKey.Key.KeySize
            CertificateSignature    = $Certificate.SignatureAlgorithm.FriendlyName
            CipherUsed              = $ConnectedCipher
            ProtocolVersion         = $protoName
            ProtocolSupported       = "True"
            SSLInspectionDetected   = if ($SSLInspectionIndicators.Count -gt 0) { "Yes" } else { "No" }
            SSLInspectionIndicators = if ($SSLInspectionIndicators.Count -gt 0) { $SSLInspectionIndicators -join "; " } else { "None" }
        }
        
        Write-Log -String "+++++++++++++++++++++++++++++++++++ CERTIFICATE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName
        foreach ($property in $ConnectedReport.PSObject.Properties) {
            Write-Log -String "$($property.Name): $($property.Value)" -Name $LogName
        }
        Write-Log -String "+++++++++++++++++++++++++++++++++++ CERTIFICATE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName
        
        [void]$Script:TLSResults.Add([PSCustomObject]@{
            Hostname                = $Endpoint
            IPAddress               = $IPAddress
            Port                    = $Port
            Protocol                = $protoName
            Supported               = $true
            Certificate             = $Certificate.Subject
            Issuer                  = $Certificate.Issuer
            Thumbprint              = $Certificate.Thumbprint
            CertExpires             = $Certificate.NotAfter
            KeyLength               = $Certificate.PublicKey.Key.KeySize
            CertificateSignature    = $Certificate.SignatureAlgorithm.FriendlyName
            CipherUsed              = $ConnectedCipher.ToString()
            SSLInspectionDetected   = ($SSLInspectionIndicators.Count -gt 0)
            SSLInspectionIndicators = if ($SSLInspectionIndicators.Count -gt 0) { $SSLInspectionIndicators -join "; " } else { $null }
            ErrorCategory           = $null
            ErrorMessage            = $null
            TroubleshootingTip      = $null
        })

        # Alert if SSL inspection is detected
        if ($SSLInspectionIndicators.Count -gt 0) {
            Write-LogEx -Message "    [!] SSL Inspection detected: $($SSLInspectionIndicators -join ', ')" -LogName $LogName -Level 'Warning' -ToScreen
        }
    }
    catch {
        # Enhanced error handling with categorization and SSL inspection detection
        $ErrorCategory = "Unknown"
        $FriendlyMessage = $_.Exception.Message
        $TroubleshootingTip = ""
        $SSLInspectionSuspected = $false
        
        # Categorize the error based on exception message patterns
        switch -Regex ($_.Exception.Message) {
            "forcibly closed by the remote host" {
                $ErrorCategory = "Connection Reset"
                $FriendlyMessage = "Server rejected the TLS handshake (connection reset)"
                $TroubleshootingTip = "Server may not support $Protocol or has security policies blocking this version"
                $SSLInspectionSuspected = $true
            }
            "The request was aborted|The operation timed out" {
                $ErrorCategory = "Timeout"
                $FriendlyMessage = "TLS handshake timed out"
                $TroubleshootingTip = "Network latency or server overload may be causing delays"
            }
            "authentication failed|SSL handshake failed|handshake failure" {
                $ErrorCategory = "Authentication Failed"
                $FriendlyMessage = "TLS authentication failed during handshake"
                $TroubleshootingTip = "Certificate validation or protocol negotiation issue"
                $SSLInspectionSuspected = $true
            }
            "No such host is known|could not be resolved" {
                $ErrorCategory = "DNS Resolution"
                $FriendlyMessage = "Hostname could not be resolved"
                $TroubleshootingTip = "DNS resolution issue or hostname is incorrect"
            }
            "The remote certificate is invalid|certificate.*invalid|certificate.*expired" {
                $ErrorCategory = "Certificate Error"
                $FriendlyMessage = "Server certificate validation failed"
                $TroubleshootingTip = "Certificate may be expired, self-signed, or hostname mismatch"
                $SSLInspectionSuspected = $true
            }
            "not supported|unsupported|protocol.*not.*supported" {
                $ErrorCategory = "Protocol Not Supported"
                $FriendlyMessage = "TLS protocol version not supported by server"
                $TroubleshootingTip = "Server does not support $Protocol - try a different TLS version"
            }
            "No connection could be made|actively refused" {
                $ErrorCategory = "Connection Refused"
                $FriendlyMessage = "Connection was actively refused by the server"
                $TroubleshootingTip = "Port may be closed or service not running"
            }
            "trust.*fail|chain.*fail|certificate.*chain" {
                $ErrorCategory = "Certificate Trust Error"
                $FriendlyMessage = "Certificate trust chain validation failed"
                $TroubleshootingTip = "Certificate chain is broken or uses untrusted CA"
                $SSLInspectionSuspected = $true
            }
            default {
                $ErrorCategory = "TLS Handshake Error"
                $FriendlyMessage = $_.Exception.Message
                $TroubleshootingTip = "General TLS handshake failure - check server configuration"
                $SSLInspectionSuspected = $true
            }
        }
        
        # Additional SSL inspection detection logic for failed connections
        $SSLInspectionIndicators = @()
        if ($SSLInspectionSuspected) {
            # Check for patterns that commonly indicate SSL inspection interference
            if ($_.Exception.Message -match "certificate.*not.*trusted|certificate.*invalid|unknown.*authority") {
                $SSLInspectionIndicators += "Certificate trust issues suggest SSL inspection device"
            }
            if ($_.Exception.Message -match "handshake.*failure|protocol.*error") {
                $SSLInspectionIndicators += "Handshake failure pattern common with SSL inspection"
            }
            if ($ErrorCategory -eq "Connection Reset" -and $Protocol -eq "Tls13") {
                $SSLInspectionIndicators += "TLS 1.3 connection reset often caused by SSL inspection devices"
            }
        }
        
        # Enhanced screen output with SSL inspection warning
    $DisplayMessage = "  [-] TLS $($Protocol.ToString()) failed: $FriendlyMessage"
        if ($SSLInspectionIndicators.Count -gt 0) {
            $DisplayMessage += " [SSL INSPECTION SUSPECTED]"
        }
        Write-LogEx -Message $DisplayMessage -LogName $LogName -Level 'Failure' -ToScreen
        
        $UnableConnectReport = [PSCustomObject]@{
            Hostname                  = $Endpoint
            IPAddress                 = $IPAddress
            PortChecked               = $Port
            ProtocolVersion           = $Protocol
            ProtocolSupported         = "False"
            ErrorCategory             = $ErrorCategory
            ErrorMessage              = $FriendlyMessage
            OriginalErrorMessage      = $_.Exception.Message
            TroubleshootingTip        = $TroubleshootingTip
            SSLInspectionSuspected    = if ($SSLInspectionIndicators.Count -gt 0) { "Yes" } else { "No" }
            SSLInspectionIndicators   = if ($SSLInspectionIndicators.Count -gt 0) { $SSLInspectionIndicators -join "; " } else { "None" }
            InnerException            = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { "None" }
        }
        
        Write-Log -String "+++++++++++++++++++++++++++++++++++ TLS FAILURE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        foreach ($property in $UnableConnectReport.PSObject.Properties) {
            Write-Log -String "$($property.Name): $($property.Value)" -Name $LogName -OutHost
        }
        Write-Log -String "+++++++++++++++++++++++++++++++++++ TLS FAILURE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        
        [void]$Script:TLSResults.Add([PSCustomObject]@{
            Hostname                = $Endpoint
            IPAddress               = $IPAddress
            Port                    = $Port
            Protocol                = $Protocol.ToString()
            Supported               = $false
            Certificate             = $null
            Issuer                  = $null
            Thumbprint              = $null
            CertExpires             = $null
            KeyLength               = $null
            CertificateSignature    = $null
            CipherUsed              = $null
            SSLInspectionDetected   = ($SSLInspectionIndicators.Count -gt 0)
            SSLInspectionIndicators = if ($SSLInspectionIndicators.Count -gt 0) { $SSLInspectionIndicators -join "; " } else { $null }
            ErrorCategory           = $ErrorCategory
            ErrorMessage            = $FriendlyMessage
            TroubleshootingTip      = $TroubleshootingTip
        })

        # Additional SSL inspection guidance
        if ($SSLInspectionIndicators.Count -gt 0) {
            Write-Log -String "SSL INSPECTION DETECTED - Consider bypassing SSL inspection for Microsoft Entra endpoints" -Name $LogName -OutHost
            Write-Log -String "Common SSL inspection vendors: Zscaler, Blue Coat, Forcepoint, Palo Alto, SonicWall, Fortinet" -Name $LogName -OutHost
        }
    }
    finally {
        if ($SecureChannel) { 
            try { $SecureChannel.Close() } catch { }
            try { $SecureChannel.Dispose() } catch { }
        }
        if ($Stream) { 
            try { $Stream.Close() } catch { }
            try { $Stream.Dispose() } catch { }
        }
        if ($SocketClient) { 
            try { $SocketClient.Close() } catch { }
            try { $SocketClient.Dispose() } catch { }
        }
    }
}

function Add-EndpointToHashtable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Endpoint,
        
        [Parameter(Mandatory)]
        [array]$IPAddresses,
        
        [Parameter(Mandatory)]
        [hashtable]$HashTable
    )
    
    if (-not $HashTable.ContainsKey($Endpoint)) {
        $HashTable[$Endpoint] = @()
    }
    
    foreach ($IP in $IPAddresses) {
        if ($IP -notin $HashTable[$Endpoint]) {
            $HashTable[$Endpoint] += $IP
        }
    }
}

function Add-PortResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Endpoint,

        [Parameter(Mandatory)]
        [string]$IPAddress,

        [Parameter(Mandatory)]
        [int]$Port,

        [Parameter(Mandatory)]
        [ValidateSet('Open', 'Closed', 'Timeout', 'Error')]
        [string]$Status,

        [long]$ElapsedMs = 0,

        [string]$Detail
    )

    [void]$Script:PortResults.Add([PSCustomObject]@{
        Hostname  = $Endpoint
        IPAddress = $IPAddress
        Port      = $Port
        Status    = $Status
        ElapsedMs = $ElapsedMs
        Detail    = $Detail
    })
}

function Get-CertNamePart {
    [CmdletBinding()]
    param(
        [string]$DistinguishedName,
        [string]$Part = 'CN'
    )

    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return 'Unknown' }

    $Match = [regex]::Match($DistinguishedName, "(?:^|,)\s*$Part=(?<value>""[^""]*""|[^,]+)")
    if ($Match.Success) { return $Match.Groups['value'].Value.Trim(' "') }

    return $DistinguishedName
}

function Test-SingleConnection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Endpoint,
        
        [Parameter(Mandatory)]
        [string]$IPAddress,
        
        [Parameter(Mandatory)]
        [int]$Port,
        
        [Parameter(Mandatory)]
        [int]$Timeout,
        
        [Parameter(Mandatory)]
        [array]$ProtocolArray,
        
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $TCPClient = $null
    $PortStatus = "Closed"
    $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    
    try {
        $TCPClient = New-Object System.Net.Sockets.TcpClient
        $ConnectTask = $TCPClient.ConnectAsync($IPAddress, $Port)
        $PortCheck = $ConnectTask.Wait($Timeout)
        $Stopwatch.Stop()
        
        if ($PortCheck -and $TCPClient.Connected) {
            $PortStatus = "Open"
            Write-LogEx -Message "[+] $Endpoint ($IPAddress) - Port $Port Open" -LogName $LogName -Level 'Success' -ToScreenOnly
            Write-Log -String "Port $Port for $Endpoint IP Address $IPAddress is Open" -Name $LogName
            Add-PortResult -Endpoint $Endpoint -IPAddress $IPAddress -Port $Port -Status 'Open' -ElapsedMs $Stopwatch.ElapsedMilliseconds
        }
        else {
            if (-not $PortCheck) {
                $FailStatus = 'Timeout'
                $FailDetail = "No response within ${Timeout}ms"
            }
            else {
                $FailStatus = 'Closed'
                $FailDetail = "Connection refused or closed by remote host"
            }
            Write-LogEx -Message "[-] $Endpoint ($IPAddress) - Port $Port Closed/Unreachable" -LogName $LogName -Level 'Failure' -ToScreen
            Write-Log -String "Connection timeout for $Endpoint IP Address: $IPAddress" -Name $LogName -OutHost
            Add-PortResult -Endpoint $Endpoint -IPAddress $IPAddress -Port $Port -Status $FailStatus -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $FailDetail
            return $false
        }
    }
    catch [System.TimeoutException] {
        $Stopwatch.Stop()
        Write-LogEx -Message "[-] $Endpoint ($IPAddress) - Connection timeout" -LogName $LogName -Level 'Failure' -ToScreen
        Write-Log -String "Timed out attempting to connect to $Endpoint IP Address $IPAddress" -Name $LogName -OutHost
        Add-PortResult -Endpoint $Endpoint -IPAddress $IPAddress -Port $Port -Status 'Timeout' -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $_.Exception.Message
        return $false
    }
    catch {
        $Stopwatch.Stop()
        Write-LogEx -Message "[-] $Endpoint ($IPAddress) - Connection error: $($_.Exception.Message)" -LogName $LogName -Level 'Failure' -ToScreen
        Write-Log -String "Connection error for $Endpoint IP Address $IPAddress : $($_.Exception.Message)" -Name $LogName -OutHost
        $InnerMessage = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        Add-PortResult -Endpoint $Endpoint -IPAddress $IPAddress -Port $Port -Status 'Error' -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $InnerMessage
        return $false
    }
    finally {
        if ($TCPClient) { 
            try { $TCPClient.Close() } catch { }
            try { $TCPClient.Dispose() } catch { }
        }
    }
    
    if ($PortStatus -eq 'Open') {
        foreach ($Protocol in $ProtocolArray) {
            Test-TLSConnection -Endpoint $Endpoint -IPAddress $IPAddress -Port $Port -Protocol $Protocol -LogName $LogName
        }
        return $true
    }
    
    return $false
}

function Get-WANIPAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $WANServices = @(
        @{ URL = 'https://checkip.info/json'; IPProperty = 'IP' },
        @{ URL = 'https://ipinfo.io/json'; IPProperty = 'ip' },
        @{ URL = 'https://api.ipify.org?format=json'; IPProperty = 'ip' }
    )
    
    foreach ($Service in $WANServices) {
        try {
            $Response = Invoke-RestMethodWithProxy -Uri $Service.URL -LogName $LogName -TimeoutSec 10
            $IPProperty = $Service.IPProperty
            
            if ($Response.$IPProperty) {
                Write-LogEx -Message "Successfully retrieved WAN IP from $($Service.URL)" -LogName $LogName -Level 'Success'
                return $Response
            }
        }
        catch [System.TimeoutException] {
            Write-LogEx -Message "Timeout retrieving WAN IP from $($Service.URL)" -LogName $LogName -Level 'Warning'
            continue
        }
        catch {
            Write-LogEx -Message "Failed to retrieve WAN IP from $($Service.URL): $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
            continue
        }
    }
    
    Write-LogEx -Message "Unable to retrieve WAN IP from any service" -LogName $LogName -Level 'Warning' -ToScreen
    return @{ IP = "Unable to determine"; hostname = "Unknown"; city = "Unknown"; region = "Unknown"; country = "Unknown"; asn = "Unknown" }
}

function Test-Prerequisites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $ComponentScript = Join-Path $LogPath "ServiceDevRegConAnalyzer.ps1"
    if (-not (Test-Path -Path $ComponentScript)) {
        Write-LogEx -Message "Required component script not found: $ComponentScript" -LogName $LogName -Level 'Error' -ToScreen
        Write-LogEx -Message "Please ensure you are running this script from the same directory as ServiceDevRegConAnalyzer.ps1" -LogName $LogName -Level 'Error' -ToScreen
        throw "Required component script not found"
    }
    else {
        Write-LogEx -Message "Required component script found" -LogName $LogName -Level 'Success'
    }
    
    $CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-LogEx -Message "Script must be run as Administrator" -LogName $LogName -Level 'Error' -ToScreen
        throw "Insufficient privileges"
    }
}

function Get-SystemInformation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "Retrieving system information..." -LogName $LogName -Level 'Info' -ToScreen
    
    $DomainJoined = $null
    try {
        $DomainJoined = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
        Write-LogEx -Message "Machine is domain joined: $($DomainJoined.Name)" -LogName $LogName -Level 'Success'
    }
    catch {
        Write-LogEx -Message "Machine is not domain joined or unable to determine domain status: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
    }
    
    $User = $env:USERNAME
    $Script:TenantDomain = if ($TenantDomain) { $TenantDomain } else { $env:USERDNSDOMAIN }
    $UserUPN = "$env:USERNAME@$Script:TenantDomain"
    
    Write-Log -String "User UPN: $UserUPN" -Name $LogName -OutHost
    Write-Log -String "User who executed script: $User" -Name $LogName -OutHost
    Write-Log -String "Tenant domain: $Script:TenantDomain" -Name $LogName -OutHost
    Write-Log -String "Client is Domain joined: $($null -ne $DomainJoined)" -Name $LogName -OutHost
    
    if ($DomainJoined) {
        Write-Log -String "Host joined Domain Name: $($DomainJoined.Name)" -Name $LogName -OutHost
    }
    
    $Hostname = ([System.Net.Dns]::GetHostByName(($env:COMPUTERNAME))).Hostname
    $OS = Get-CimInstance -ClassName Win32_OperatingSystem | Select-Object Caption, OSArchitecture, Version, BuildNumber
    $ConnectionInfo = Get-NetIPConfiguration | Where-Object { $null -ne $_.IPv4DefaultGateway -and $_.NetAdapter.Status -ne "Disconnected" }
    
    Write-Log -String "Client hostname: $Hostname" -Name $LogName -OutHost
    Write-Log -String "Host Operating System: $($OS.Caption)" -Name $LogName -OutHost
    Write-Log -String "Host Operating System Architecture: $($OS.OSArchitecture)" -Name $LogName -OutHost
    Write-Log -String "Host Operating System Version: $($OS.Version)" -Name $LogName -OutHost
    Write-Log -String "Host Operating System Build Number: $($OS.BuildNumber)" -Name $LogName -OutHost
    
    if ($ConnectionInfo) {
        Write-Log -String "Host connected interface: $($ConnectionInfo.InterfaceAlias)" -Name $LogName -OutHost
        Write-Log -String "Host IP Address: $($ConnectionInfo.IPv4Address.IPAddress)" -Name $LogName -OutHost
        Write-Log -String "Host Default Gateway IP: $($ConnectionInfo.IPv4DefaultGateway.NextHop)" -Name $LogName -OutHost
        Write-Log -String "Host Configured DNS server(s): $($ConnectionInfo.DNSServer.ServerAddresses -join ', ')" -Name $LogName -OutHost
    }
    
    $VPNCheck = Get-VpnConnection -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionStatus -ne "Disconnected" }
    if ($VPNCheck) {
        Write-Log -String "Host VPN connection status: $($VPNCheck.ConnectionStatus)" -Name $LogName -OutHost
        Write-Log -String "Host VPN Name: $($VPNCheck.Name)" -Name $LogName -OutHost
    }
    
    $WAN = Get-WANIPAddress -LogName $LogName
    Write-Log -String "Host WAN IP: $($WAN.IP)" -Name $LogName -OutHost
    Write-Log -String "WAN Hostname: $($WAN.hostname)" -Name $LogName -OutHost
    Write-Log -String "WAN City: $($WAN.city)" -Name $LogName -OutHost
    Write-Log -String "WAN Region: $($WAN.region)" -Name $LogName -OutHost
    Write-Log -String "WAN Country: $($WAN.country)" -Name $LogName -OutHost
    Write-Log -String "WAN ASN: $($WAN.asn)" -Name $LogName -OutHost
    
    $FirewallProfiles = @('Public', 'Private', 'Domain')
    foreach ($FirewallProfileName in $FirewallProfiles) {
        $FirewallProfile = Get-NetFirewallProfile -Name $FirewallProfileName
        Write-Log -String "$FirewallProfileName Firewall Enabled: $($FirewallProfile.Enabled)" -Name $LogName -OutHost
    }
    
    Write-LogEx -Message "Retrieving system diagnostic information..." -LogName $LogName -Level 'Info'
    try {
        $DSReg = dsregcmd.exe /Status
        $DSReg | Out-File (Join-Path $LogPath "dsregcmd.log")
        
        $IPConfig = ipconfig.exe /all
        $IPConfig | Out-File (Join-Path $LogPath "IPconfig.log")
        
        $FltMC = fltMC.exe
        $FltMC | Out-File (Join-Path $LogPath "fltMC.log")
        
        Write-LogEx -Message "System diagnostic information saved to log files" -LogName $LogName -Level 'Success'
    }
    catch {
        Write-LogEx -Message "Error collecting system diagnostic information: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
    }
}

$Script:CommercialEndpoints = @('login.microsoftonline.com', 'device.login.microsoftonline.com', 'enterpriseregistration.windows.net', 'autologon.microsoftazuread-sso.com')
$Script:WindowsHelloEndpoints = @('account.live.com', 'aadcdn.msftauth.net', 'aadcdn.msauth.net')
$Script:GovEndpoints = @('login.microsoftonline.us', 'device.login.microsoftonline.us', 'enterpriseregistration.microsoftonline.us')
$Script:GovWindowsHelloEndpoints = @('fp-afd.azurefd.us', 'account.live.com', 'acctcdn.msauth.net', 'aadcdn.msauthimages.us')
# Cross-device passkey (caBLE / FIDO2 hybrid transport) and platform association endpoints.
# Required for Android and iOS cross-device passkey registration and authentication flows (QR-code / hybrid).
# Reference: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-register-passkey-authenticator
$Script:PasskeyEndpointPlatforms = [ordered]@{
    'cable.ua5v.com'                        = 'Android'
    'cable.auth.com'                        = 'iOS'
    'app-site-association.cdn-apple.com'    = 'iOS'
    'app-site-association.networking.apple' = 'iOS'
}
$Script:PasskeyEndpoints = @($Script:PasskeyEndpointPlatforms.Keys)

$Script:IPHashtable = @{}
$Script:PortsClosed = @{}

# Hostnames discovered at runtime (tenant metadata / federation). Tested non-critically
# so an unresolvable discovered host is reported rather than aborting the run.
$Script:DiscoveredEndpoints = @()

function Resolve-DiscoveredEndpoints {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )

    if (-not $Script:DiscoveredEndpoints -or $Script:DiscoveredEndpoints.Count -eq 0) { return }

    Write-LogEx -Message "`n--- Tenant/Federation Discovered Endpoints ---" -LogName $LogName -Level 'Info' -ToScreenOnly

    foreach ($Endpoint in $Script:DiscoveredEndpoints) {
        if ($Script:IPHashtable.ContainsKey($Endpoint)) { continue }

        # Intentionally not -Critical: a discovered host that cannot be resolved (for example an
        # internal-only AD FS name) is a finding to report, not a reason to abort the entire run.
        $DNS = Resolve-EndpointSafely -Endpoint $Endpoint -LogName $LogName
        if ($DNS) {
            Add-EndpointToHashtable -Endpoint $Endpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
        }
        else {
            Write-LogEx -Message "  [!] $Endpoint could not be resolved - continuing with remaining endpoints" -LogName $LogName -Level 'Warning' -ToScreen
        }
    }
}

function Test-AdfsEndpointPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,

        [Parameter(Mandatory)]
        [string]$LogName,

        [int]$TimeoutSec = 15
    )

    $InvokeParams = @{
        Uri             = $Uri
        Method          = 'Get'
        TimeoutSec      = $TimeoutSec
        UseBasicParsing = $true
        ErrorAction     = 'Stop'
    }

    # Route through the detected proxy, but never send user credentials to the STS -
    # an unanswered 401 challenge is exactly what proves the endpoint is published.
    if ($Script:UseSystemProxy) {
        $InvokeParams['ProxyUseDefaultCredentials'] = $true
        if ($Script:ProxyUri) { $InvokeParams['Proxy'] = $Script:ProxyUri }
        if ($Script:ProxyCredential) { $InvokeParams['ProxyCredential'] = $Script:ProxyCredential }
    }

    try {
        $Response = Invoke-WebRequest @InvokeParams
        return [PSCustomObject]@{
            StatusCode = [int]$Response.StatusCode
            Detail     = $null
            Reached    = $true
        }
    }
    catch [System.Net.WebException] {
        $StatusCode = $null
        if ($_.Exception.Response -and ($_.Exception.Response -is [System.Net.HttpWebResponse])) {
            $StatusCode = [int]$_.Exception.Response.StatusCode
        }

        if ($StatusCode) {
            return [PSCustomObject]@{ StatusCode = $StatusCode; Detail = $null; Reached = $true }
        }

        return [PSCustomObject]@{ StatusCode = $null; Detail = $_.Exception.Message; Reached = $false }
    }
    catch {
        return [PSCustomObject]@{ StatusCode = $null; Detail = $_.Exception.Message; Reached = $false }
    }
}

function Test-AdfsFederationEndpoints {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )

    if (-not $Script:FederationInfo) { return }

    if (-not $Script:FederationInfo.IsAdfs) {
        Write-LogEx -Message "Skipping AD FS endpoint probes - identity provider is not AD FS" -LogName $LogName -Level 'Info'
        return
    }

    $FederationHost = $Script:FederationInfo.Hostname

    Write-LogEx -Message "`n=== Probing AD FS Federation Endpoints ($FederationHost) ===" -LogName $LogName -Level 'Info' -ToScreenOnly

    # A completed TLS handshake to the AD FS host does not prove the individual endpoints are
    # published. Status codes below are the healthy responses for an unauthenticated GET:
    # SOAP endpoints reject a plain GET, and windowstransport answers with a 401 challenge.
    $AdfsPaths = @(
        [PSCustomObject]@{
            Path        = '/adfs/probe'
            Description = 'Proxy/load balancer health probe'
            Healthy     = @(200)
        },
        [PSCustomObject]@{
            Path        = '/FederationMetadata/2007-06/FederationMetadata.xml'
            Description = 'Federation metadata'
            Healthy     = @(200)
        },
        [PSCustomObject]@{
            Path        = '/adfs/ls/?wa=wsignin1.0'
            Description = 'Passive WS-Federation sign-in'
            Healthy     = @(200, 302)
        },
        [PSCustomObject]@{
            Path        = '/adfs/services/trust/13/usernamemixed'
            Description = 'WS-Trust username/password'
            Healthy     = @(400, 405, 415, 500)
        },
        [PSCustomObject]@{
            Path        = '/adfs/services/trust/13/windowstransport'
            Description = 'WS-Trust Windows Integrated'
            Healthy     = @(401, 400, 405, 415, 500)
        }
    )

    foreach ($Probe in $AdfsPaths) {
        $Uri = "https://$FederationHost$($Probe.Path)"
        $Result = Test-AdfsEndpointPath -Uri $Uri -LogName $LogName

        if (-not $Result.Reached) {
            $Status = 'Unreachable'
            $Level = 'Failure'
            $Detail = Get-TruncatedText -Text $Result.Detail -MaxLength 70
        }
        elseif ($Result.StatusCode -eq 404) {
            $Status = 'Not published'
            $Level = 'Warning'
            $Detail = 'HTTP 404 - endpoint is not published on this AD FS/WAP server'
        }
        elseif ($Result.StatusCode -eq 503) {
            $Status = 'Unavailable'
            $Level = 'Failure'
            $Detail = 'HTTP 503 - AD FS service unavailable'
        }
        elseif ($Result.StatusCode -eq 407) {
            $Status = 'Proxy auth required'
            $Level = 'Failure'
            $Detail = 'HTTP 407 - the proxy rejected the request before it reached AD FS'
        }
        elseif ($Probe.Healthy -contains $Result.StatusCode) {
            $Status = 'Published'
            $Level = 'Success'
            $Detail = $null
        }
        else {
            $Status = 'Unexpected response'
            $Level = 'Warning'
            $Detail = "HTTP $($Result.StatusCode) was not an expected response"
        }

        [void]$Script:FederationResults.Add([PSCustomObject]@{
            Hostname    = $FederationHost
            Path        = $Probe.Path
            Description = $Probe.Description
            StatusCode  = $Result.StatusCode
            Status      = $Status
            Detail      = $Detail
        })

        $StatusText = if ($Result.StatusCode) { "HTTP $($Result.StatusCode)" } else { 'no response' }
        $Symbol = if ($Level -eq 'Success') { '[+]' } else { '[-]' }
        Write-LogEx -Message "  $Symbol $($Probe.Path) - $Status ($StatusText)" -LogName $LogName -Level $Level -ToScreen
        Write-Log -String "AD FS probe $Uri => $Status ($StatusText)$(if ($Detail) { " - $Detail" })" -Name $LogName
    }
}

function Get-Commercial {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "`n=== Resolving Commercial Tenant Endpoints ===" -LogName $LogName -Level 'Info' -ToScreenOnly
    
    foreach ($Endpoint in $Script:CommercialEndpoints) {
        $DNS = Resolve-EndpointSafely -Endpoint $Endpoint -LogName $LogName -Critical
        if ($DNS) {
            Add-EndpointToHashtable -Endpoint $Endpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
        }
    }
    
    if (-not $SkipWindowsHello) {
        Write-LogEx -Message "`n--- Windows Hello for Business Endpoints ---" -LogName $LogName -Level 'Info' -ToScreenOnly
        foreach ($WHCEndpoint in $Script:WindowsHelloEndpoints) {
            $DNS = Resolve-EndpointSafely -Endpoint $WHCEndpoint -LogName $LogName
            if ($DNS) {
                Add-EndpointToHashtable -Endpoint $WHCEndpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
            }
        }
    }

    Write-LogEx -Message "`n--- Cross-Device Passkey (caBLE) Endpoints ---" -LogName $LogName -Level 'Info' -ToScreenOnly
    foreach ($PKEndpoint in $Script:PasskeyEndpoints) {
        $DNS = Resolve-EndpointSafely -Endpoint $PKEndpoint -LogName $LogName
        if ($DNS) {
            Add-EndpointToHashtable -Endpoint $PKEndpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
        }
        else {
            $Platform = $Script:PasskeyEndpointPlatforms[$PKEndpoint]
            Write-LogEx -Message "  [!] $PKEndpoint unreachable via DNS - cross-device passkey registration/sign-in from $Platform devices will NOT work." -LogName $LogName -Level 'Warning' -ToScreen
        }
    }

    Resolve-DiscoveredEndpoints -LogName $LogName

    Write-LogEx -Message "`nEndpoint resolution complete. Total: $($Script:IPHashtable.Keys.Count) endpoints" -LogName $LogName -Level 'Success' -ToScreenOnly
    Test-Connectivity -LogName $LogName
}

function Get-USGov {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "`n=== Resolving US Government Tenant Endpoints ===" -LogName $LogName -Level 'Info' -ToScreenOnly
    
    try {
        $USGovTenantUrl = "https://login.microsoftonline.us/getuserrealm.srf?json=1&login=$Script:TenantDomain"
        $USGovHRD = Invoke-RestMethodWithProxy -Uri $USGovTenantUrl -LogName $LogName -TimeoutSec 10
        Write-Log -String "USGov Domain: $($USGovHRD.NameSpaceType)" -Name $LogName -OutHost
        Write-Log -String "USGov IDP Url: $($USGovHRD.AuthURL)" -Name $LogName -OutHost
    }
    catch {
        Write-LogEx -Message "Unable to retrieve USGov tenant information: $($_.Exception.Message)" -LogName $LogName -Level 'Warning' -ToScreen
    }
    
    foreach ($Endpoint in $Script:GovEndpoints) {
        $DNS = Resolve-EndpointSafely -Endpoint $Endpoint -LogName $LogName -Critical
        if ($DNS) {
            Add-EndpointToHashtable -Endpoint $Endpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
        }
    }
    
    if (-not $SkipWindowsHello) {
        Write-LogEx -Message "`n--- US Government Windows Hello for Business Endpoints ---" -LogName $LogName -Level 'Info' -ToScreenOnly
        foreach ($WHGEndpoint in $Script:GovWindowsHelloEndpoints) {
            $DNS = Resolve-EndpointSafely -Endpoint $WHGEndpoint -LogName $LogName
            if ($DNS) {
                Add-EndpointToHashtable -Endpoint $WHGEndpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
            }
        }
    }

    Write-LogEx -Message "`n--- Cross-Device Passkey (caBLE) Endpoints ---" -LogName $LogName -Level 'Info' -ToScreenOnly
    foreach ($PKEndpoint in $Script:PasskeyEndpoints) {
        $DNS = Resolve-EndpointSafely -Endpoint $PKEndpoint -LogName $LogName
        if ($DNS) {
            Add-EndpointToHashtable -Endpoint $PKEndpoint -IPAddresses $DNS -HashTable $Script:IPHashtable
        }
        else {
            $Platform = $Script:PasskeyEndpointPlatforms[$PKEndpoint]
            Write-LogEx -Message "  [!] $PKEndpoint unreachable via DNS - cross-device passkey registration/sign-in from $Platform devices will NOT work." -LogName $LogName -Level 'Warning' -ToScreen
        }
    }

    Resolve-DiscoveredEndpoints -LogName $LogName

    Write-LogEx -Message "`nEndpoint resolution complete. Total: $($Script:IPHashtable.Keys.Count) endpoints" -LogName $LogName -Level 'Success' -ToScreenOnly
    Test-Connectivity -LogName $LogName
}

function Get-TenantInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $TempArray = @()
    
    Write-LogEx -Message "Retrieving Tenant Information..." -LogName $LogName -Level 'Info' -ToScreen
    
    $TenantUrl = "https://login.windows.net/$Script:TenantDomain/.well-known/openid-configuration"
    try {
        $TenantInfo = Invoke-RestMethodWithProxy -Uri $TenantUrl -LogName $LogName -TimeoutSec 10
    }
    catch {
        Write-LogEx -Message "Failed to retrieve tenant info automatically: $($_.Exception.Message)" -LogName $LogName -Level 'Warning' -ToScreen
        try {
            $Script:TenantDomain = Read-Host -Prompt "Enter Entra domain (Example: YourDomain.onmicrosoft.com)"
            $TenantUrl = "https://login.windows.net/$Script:TenantDomain/.well-known/openid-configuration"
            $TenantInfo = Invoke-RestMethodWithProxy -Uri $TenantUrl -LogName $LogName -TimeoutSec 10
        }
        catch [System.TimeoutException] {
            Write-LogEx -Message "Timed out retrieving Tenant details. Check connectivity to login.windows.net" -LogName $LogName -Level 'Error' -ToScreen
            throw
        }
        catch {
            Write-LogEx -Message "Failed to retrieve tenant information: $($_.Exception.Message)" -LogName $LogName -Level 'Error' -ToScreen
            throw
        }
    }
    
    $TenantIDInfo = ($TenantInfo.authorization_endpoint).Split("/")
    $TenantID = $TenantIDInfo[3]
    $Script:CloudInstance = $TenantInfo.cloud_instance_name
    $Script:TenantCloud = $TenantInfo.tenant_region_scope
    
    Write-Log -String "Tenant ID: $TenantID" -Name $LogName -OutHost
    Write-Log -String "Cloud Instance: $Script:CloudInstance" -Name $LogName -OutHost
    Write-Log -String "Tenant Cloud: $Script:TenantCloud" -Name $LogName -OutHost
    
    $HRDUrl = "https://login.microsoftonline.com/getuserrealm.srf?json=1&login=$Script:TenantDomain"
    try {
        $HomeRealmDiscoveryInfo = Invoke-RestMethodWithProxy -Uri $HRDUrl -LogName $LogName -TimeoutSec 10
        Write-Log -String "Domain Authentication Type: $($HomeRealmDiscoveryInfo.NameSpaceType)" -Name $LogName -OutHost
        Write-Log -String "Tenant IDP URL: $($HomeRealmDiscoveryInfo.AuthURL)" -Name $LogName -OutHost
    }
    catch [System.TimeoutException] {
        Write-LogEx -Message "Timed out attempting home realm discovery. Ensure login.microsoftonline.com is reachable" -LogName $LogName -Level 'Error' -ToScreen
        throw
    }
    catch {
        Write-LogEx -Message "Failed home realm discovery: $($_.Exception.Message)" -LogName $LogName -Level 'Error' -ToScreen
        throw
    }
    
    Write-LogEx -Message "Retrieving tenant-specific endpoints" -LogName $LogName -Level 'Info'
    foreach ($Property in $TenantInfo.PSObject.Properties) {
        if (($Property.Name -match "endpoint") -or ($Property.Name -match "issuer") -or ($Property.Name -match "rbac")) {
            $TenantEndpointObjects = $Property.Value -split "/"
            if ($TenantEndpointObjects.Count -gt 2) {
                $TempArray += $TenantEndpointObjects[2]
            }
        }
    }
    
    if ($HomeRealmDiscoveryInfo.NameSpaceType -eq "Federated" -and $HomeRealmDiscoveryInfo.AuthURL) {
        $FederationHost = $null
        $IsAdfs = $false

        try {
            $FederationUri = [System.Uri]$HomeRealmDiscoveryInfo.AuthURL
            $FederationHost = $FederationUri.Host
            # Only AD FS publishes the /adfs/ path layout. Third-party IdPs (Okta, Ping, etc.)
            # use entirely different paths, so path probing is limited to AD FS.
            $IsAdfs = $FederationUri.AbsolutePath -match '^/adfs/'
        }
        catch {
            $FederationEndpoint = $HomeRealmDiscoveryInfo.AuthURL -split "/"
            if ($FederationEndpoint.Count -gt 2) { $FederationHost = $FederationEndpoint[2] }
            Write-LogEx -Message "Could not parse federation AuthURL as a URI: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
        }

        if ($FederationHost) {
            $TempArray += $FederationHost
            $Script:FederationInfo = [PSCustomObject]@{
                Hostname = $FederationHost
                AuthUrl  = $HomeRealmDiscoveryInfo.AuthURL
                IsAdfs   = $IsAdfs
            }

            if ($IsAdfs) {
                Write-LogEx -Message "Federated tenant using AD FS detected: $FederationHost" -LogName $LogName -Level 'Info' -ToScreen
            }
            else {
                Write-LogEx -Message "Federated tenant using a non-AD FS identity provider: $FederationHost" -LogName $LogName -Level 'Info' -ToScreen
                Write-LogEx -Message "AD FS specific endpoint probes will be skipped (paths differ per identity provider)" -LogName $LogName -Level 'Info' -ToScreen
            }
        }
    }
    
    $HostnameRegex = "^(?=.{1,255}$)[0-9A-Za-z](?:(?:[0-9A-Za-z]|-){0,61}[0-9A-Za-z])?(?:\.[0-9A-Za-z](?:(?:[0-9A-Za-z]|-){0,61}[0-9A-Za-z])?)*\.?$"
    $AdditionalEndpoints = ($TempArray | Select-String -Pattern $HostnameRegex).Matches.Value | Select-Object -Unique
    
    switch ($Script:TenantCloud) {
        { $_ -in @("USG", "USGov") } {
            $Script:DiscoveredEndpoints = @($AdditionalEndpoints | Where-Object { $_ -notin $Script:GovEndpoints -and $_ -notin $Script:GovWindowsHelloEndpoints -and $_ -notin $Script:PasskeyEndpoints })
            Write-LogEx -Message "Tenant is in $Script:TenantCloud, calling Get-USGov function" -LogName $LogName -Level 'Info' -ToScreen
            Get-USGov -LogName $LogName
        }
        default {
            $Script:DiscoveredEndpoints = @($AdditionalEndpoints | Where-Object { $_ -notin $Script:CommercialEndpoints -and $_ -notin $Script:WindowsHelloEndpoints -and $_ -notin $Script:PasskeyEndpoints })
            Write-LogEx -Message "Tenant is in Commercial Cloud, calling Get-Commercial function" -LogName $LogName -Level 'Info' -ToScreen
            Get-Commercial -LogName $LogName
        }
    }
}

function Format-TlsProtocolName {
    [CmdletBinding()]
    param([string]$Protocol)

    switch ($Protocol) {
        'Tls13' { return 'TLS 1.3' }
        'Tls12' { return 'TLS 1.2' }
        'Tls11' { return 'TLS 1.1' }
        'Tls'   { return 'TLS 1.0' }
        default { return $Protocol }
    }
}

function Get-TruncatedText {
    [CmdletBinding()]
    param(
        [string]$Text,
        [int]$MaxLength = 60
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $Clean = ($Text -replace '\s+', ' ').Trim()
    if ($Clean.Length -le $MaxLength) { return $Clean }
    return $Clean.Substring(0, $MaxLength - 3) + '...'
}

function Get-ConnectivitySummaryContent {
    [CmdletBinding()]
    param()

    $Content = New-Object System.Collections.ArrayList

    function Add-SummaryLine {
        param(
            [string]$Text = '',
            [string]$Color = 'Gray'
        )
        [void]$Content.Add([PSCustomObject]@{ Text = $Text; Color = $Color })
    }

    function Add-SummaryTable {
        param([object[]]$Rows)

        $Rendered = ($Rows | Format-Table -AutoSize | Out-String -Width 500) -split "`r?`n"
        foreach ($Row in $Rendered) {
            if ($Row.Trim() -ne '') { Add-SummaryLine -Text $Row.TrimEnd() -Color 'Gray' }
        }
    }

    $Divider = '=' * 100

    # ---------------- Header ----------------
    Add-SummaryLine
    Add-SummaryLine -Text $Divider -Color 'Cyan'
    Add-SummaryLine -Text '                     CONNECTIVITY ANALYSIS SUMMARY - USER CONTEXT' -Color 'Cyan'
    Add-SummaryLine -Text $Divider -Color 'Cyan'

    $Duration = (Get-Date) - $Script:ScriptStartTime
    Add-SummaryLine -Text ("Generated       : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Add-SummaryLine -Text ("Duration        : {0:hh\:mm\:ss}" -f $Duration)
    Add-SummaryLine -Text ("Computer / User : {0} / {1}\{2}" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)
    Add-SummaryLine -Text ("Log file        : {0}" -f (Join-Path $LogPath $Script:Logname))
    Add-SummaryLine -Text ("Port tested     : {0}" -f $Port)
    Add-SummaryLine -Text ("Connect timeout : {0} ms" -f $ConnectionTimeout)

    if ($Script:UseSystemProxy) {
        $ProxyDisplay = if ($Script:ProxyUri) { $Script:ProxyUri } else { 'System configured proxy' }
        $ProxyAuth = if ($Script:ProxyCredential) { 'supplied credentials' } else { 'default credentials' }
        Add-SummaryLine -Text ("Proxy           : {0} ({1})" -f $ProxyDisplay, $ProxyAuth) -Color 'Yellow'
    }
    else {
        Add-SummaryLine -Text 'Proxy           : None detected (direct connection)'
    }

    # ---------------- Aggregates ----------------
    $ResolvedHosts = @($Script:DNSResults | Where-Object { $_.Resolved } | Select-Object -ExpandProperty Hostname -Unique)
    $DNSFailures = @($Script:DNSResults | Where-Object { -not $_.Resolved } | Group-Object Hostname | ForEach-Object { $_.Group[0] })

    $OpenPorts = @($Script:PortResults | Where-Object { $_.Status -eq 'Open' })
    $FailedPorts = @($Script:PortResults | Where-Object { $_.Status -ne 'Open' })
    $TimedOut = @($FailedPorts | Where-Object { $_.Status -eq 'Timeout' })
    $Refused = @($FailedPorts | Where-Object { $_.Status -eq 'Closed' })
    $PortErrors = @($FailedPorts | Where-Object { $_.Status -eq 'Error' })

    $TLSSuccess = @($Script:TLSResults | Where-Object { $_.Supported })
    $TLSFailed = @($Script:TLSResults | Where-Object { -not $_.Supported })
    $InspectedResults = @($Script:TLSResults | Where-Object { $_.SSLInspectionDetected })

    # Host/IP pairs that completed at least one successful TLS handshake
    $TLSSuccessKeys = @{}
    foreach ($Item in $TLSSuccess) { $TLSSuccessKeys["$($Item.Hostname)|$($Item.IPAddress)"] = $true }

    $InspectedEndpointCount = @($InspectedResults | Group-Object Hostname, IPAddress).Count

    Add-SummaryLine
    Add-SummaryLine -Text '--- OVERALL RESULTS ---' -Color 'White'
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Hostnames resolved', $ResolvedHosts.Count)
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'DNS resolution failures', $DNSFailures.Count) -Color $(if ($DNSFailures.Count -gt 0) { 'Red' } else { 'Green' })
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Host/IP pairs tested', $Script:PortResults.Count)
    Add-SummaryLine -Text ("{0,-30}: {1}" -f "  Port $Port reachable", $OpenPorts.Count) -Color $(if ($OpenPorts.Count -gt 0) { 'Green' } else { 'Red' })
    Add-SummaryLine -Text ("{0,-30}: {1}" -f '  Connection timeouts', $TimedOut.Count) -Color $(if ($TimedOut.Count -gt 0) { 'Red' } else { 'Green' })
    Add-SummaryLine -Text ("{0,-30}: {1}" -f '  Connections refused/closed', $Refused.Count) -Color $(if ($Refused.Count -gt 0) { 'Red' } else { 'Green' })
    if ($PortErrors.Count -gt 0) {
        Add-SummaryLine -Text ("{0,-30}: {1}" -f '  Connection errors', $PortErrors.Count) -Color 'Red'
    }
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'TLS handshakes succeeded', $TLSSuccess.Count) -Color $(if ($TLSSuccess.Count -gt 0) { 'Green' } else { 'Red' })
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'TLS handshakes failed', $TLSFailed.Count) -Color $(if ($TLSFailed.Count -gt 0) { 'Yellow' } else { 'Green' })
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Endpoints showing inspection', $InspectedEndpointCount) -Color $(if ($InspectedEndpointCount -gt 0) { 'Yellow' } else { 'Green' })

    # ---------------- Successful connections ----------------
    Add-SummaryLine
    Add-SummaryLine -Text '--- SUCCESSFUL CONNECTIONS (hostname, IP, port, TLS, certificate) ---' -Color 'Green'

    if ($TLSSuccess.Count -eq 0) {
        Add-SummaryLine -Text '  None - no endpoint completed a TLS handshake.' -Color 'Red'
    }
    else {
        $SuccessRows = $TLSSuccess | Group-Object Hostname, IPAddress | ForEach-Object {
            $Items = $_.Group
            $First = $Items[0]
            [PSCustomObject][ordered]@{
                Hostname      = $First.Hostname
                'IP Address'  = $First.IPAddress
                Port          = $First.Port
                'TLS'         = (($Items | ForEach-Object { Format-TlsProtocolName -Protocol $_.Protocol } | Sort-Object -Unique) -join ', ')
                Cipher        = $First.CipherUsed
                'Certificate' = Get-CertNamePart -DistinguishedName $First.Certificate
                'Issued By'   = Get-CertNamePart -DistinguishedName $First.Issuer
                'Expires'     = if ($First.CertExpires) { ([datetime]$First.CertExpires).ToString('yyyy-MM-dd') } else { 'Unknown' }
                'Inspected'   = if ($Items | Where-Object { $_.SSLInspectionDetected }) { 'YES' } else { 'No' }
            }
        } | Sort-Object Hostname, 'IP Address'

        Add-SummaryTable -Rows $SuccessRows
    }

    # ---------------- Certificates presented ----------------
    if ($TLSSuccess.Count -gt 0) {
        Add-SummaryLine
        Add-SummaryLine -Text '--- CERTIFICATES PRESENTED ---' -Color 'White'

        $CertRows = $TLSSuccess | Group-Object Hostname, Thumbprint | ForEach-Object {
            $First = $_.Group[0]
            [PSCustomObject][ordered]@{
                Hostname     = $First.Hostname
                Subject      = Get-TruncatedText -Text $First.Certificate -MaxLength 55
                Issuer       = Get-TruncatedText -Text $First.Issuer -MaxLength 55
                'Key Size'   = $First.KeyLength
                'Signature'  = $First.CertificateSignature
                'Valid Thru' = if ($First.CertExpires) { ([datetime]$First.CertExpires).ToString('yyyy-MM-dd') } else { 'Unknown' }
                Thumbprint   = $First.Thumbprint
            }
        } | Sort-Object Hostname

        Add-SummaryTable -Rows $CertRows
    }

    # ---------------- Connection failures ----------------
    Add-SummaryLine
    Add-SummaryLine -Text '--- CONNECTION FAILURES (timeouts / refused / unreachable) ---' -Color 'Red'

    if ($FailedPorts.Count -eq 0) {
        Add-SummaryLine -Text ("  None - port {0} was reachable on every resolved IP address." -f $Port) -Color 'Green'
    }
    else {
        $FailureRows = $FailedPorts | ForEach-Object {
            [PSCustomObject][ordered]@{
                Hostname     = $_.Hostname
                'IP Address' = $_.IPAddress
                Port         = $_.Port
                Status       = $_.Status
                'Elapsed ms' = $_.ElapsedMs
                Detail       = Get-TruncatedText -Text $_.Detail -MaxLength 55
            }
        } | Sort-Object Hostname, 'IP Address'

        Add-SummaryTable -Rows $FailureRows
    }

    # ---------------- TLS handshake failures ----------------
    if ($TLSFailed.Count -gt 0) {
        Add-SummaryLine
        Add-SummaryLine -Text '--- TLS HANDSHAKE FAILURES ---' -Color 'Yellow'

        $TLSFailureRows = $TLSFailed | ForEach-Object {
            $HadSuccess = $TLSSuccessKeys.ContainsKey("$($_.Hostname)|$($_.IPAddress)")
            [PSCustomObject][ordered]@{
                Hostname     = $_.Hostname
                'IP Address' = $_.IPAddress
                Protocol     = Format-TlsProtocolName -Protocol $_.Protocol
                Category     = $_.ErrorCategory
                Reason       = Get-TruncatedText -Text $_.ErrorMessage -MaxLength 45
                Impact       = if ($HadSuccess) { 'Info (another TLS version worked)' } else { 'CRITICAL (no TLS version worked)' }
            }
        } | Sort-Object Impact, Hostname, 'IP Address'

        Add-SummaryTable -Rows $TLSFailureRows
        Add-SummaryLine -Text '  Note: a failure is only critical when no TLS version succeeded for that host/IP.' -Color 'Gray'
    }

    # ---------------- TLS inspection ----------------
    Add-SummaryLine
    Add-SummaryLine -Text '--- TLS/SSL INSPECTION FINDINGS ---' -Color 'Yellow'

    if ($InspectedResults.Count -eq 0) {
        Add-SummaryLine -Text '  None - no evidence of TLS interception was found.' -Color 'Green'
    }
    else {
        $InspectionRows = $InspectedResults | Group-Object Hostname, IPAddress | ForEach-Object {
            $First = $_.Group[0]
            [PSCustomObject][ordered]@{
                Hostname     = $First.Hostname
                'IP Address' = $First.IPAddress
                'Issued By'  = if ($First.Issuer) { Get-CertNamePart -DistinguishedName $First.Issuer } else { 'No certificate returned' }
                Indicators   = Get-TruncatedText -Text $First.SSLInspectionIndicators -MaxLength 70
            }
        } | Sort-Object Hostname, 'IP Address'

        Add-SummaryTable -Rows $InspectionRows
        Add-SummaryLine -Text '  Microsoft Entra device registration endpoints should be exempt from TLS inspection.' -Color 'Yellow'
    }

    # ---------------- DNS failures ----------------
    if ($DNSFailures.Count -gt 0) {
        Add-SummaryLine
        Add-SummaryLine -Text '--- DNS RESOLUTION FAILURES ---' -Color 'Red'

        $DNSRows = $DNSFailures | ForEach-Object {
            [PSCustomObject][ordered]@{
                Hostname = $_.Hostname
                Reason   = Get-TruncatedText -Text $_.ErrorMessage -MaxLength 70
            }
        } | Sort-Object Hostname

        Add-SummaryTable -Rows $DNSRows
    }

    # ---------------- AD FS federation endpoints ----------------
    if ($Script:FederationInfo) {
        Add-SummaryLine
        Add-SummaryLine -Text '--- FEDERATION (IDENTITY PROVIDER) ---' -Color 'White'
        Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Federation host', $Script:FederationInfo.Hostname)
        Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Identity provider type', $(if ($Script:FederationInfo.IsAdfs) { 'AD FS' } else { 'Third-party (non-AD FS)' }))

        if (-not $Script:FederationInfo.IsAdfs) {
            Add-SummaryLine -Text '  AD FS path probes skipped - endpoint paths differ per identity provider.' -Color 'Gray'
            Add-SummaryLine -Text '  The federation host itself was still tested for DNS, TCP, and TLS above.' -Color 'Gray'
        }
        elseif ($Script:FederationResults.Count -gt 0) {
            Add-SummaryLine
            Add-SummaryLine -Text '--- AD FS ENDPOINT PROBES ---' -Color 'White'

            $FedRows = $Script:FederationResults | ForEach-Object {
                [PSCustomObject][ordered]@{
                    Path     = $_.Path
                    Purpose  = $_.Description
                    HTTP     = if ($null -ne $_.StatusCode) { $_.StatusCode } else { '-' }
                    Result   = $_.Status
                    Detail   = Get-TruncatedText -Text $_.Detail -MaxLength 50
                }
            }

            Add-SummaryTable -Rows $FedRows

            $FedProblems = @($Script:FederationResults | Where-Object { $_.Status -ne 'Published' })
            if ($FedProblems.Count -eq 0) {
                Add-SummaryLine -Text '  All AD FS endpoints required for federated sign-in responded as expected.' -Color 'Green'
            }
            else {
                Add-SummaryLine -Text '  Note: SOAP endpoints reject a plain GET, so 400/405/415/500 means published and healthy.' -Color 'Gray'
                Add-SummaryLine -Text '        windowstransport answering 401 is expected - it proves the endpoint is published.' -Color 'Gray'
                if (@($FedProblems | Where-Object { $_.Path -like '*windowstransport*' -and $_.Status -eq 'Not published' }).Count -gt 0) {
                    Add-SummaryLine -Text '  [!] windowstransport is not published - Windows Integrated authentication to AD FS' -Color 'Yellow'
                    Add-SummaryLine -Text '      will fail. This is expected through a Web Application Proxy, but not internally.' -Color 'Yellow'
                }
            }
        }
    }

    # ---------------- Endpoints requiring attention ----------------
    $ProblemHosts = New-Object System.Collections.ArrayList
    foreach ($Name in @($FailedPorts | Select-Object -ExpandProperty Hostname -Unique)) {
        $ReachableIPs = @($OpenPorts | Where-Object { $_.Hostname -eq $Name })
        $Reason = if ($ReachableIPs.Count -eq 0) { 'All resolved IPs unreachable' } else { 'Some IPs unreachable' }
        [void]$ProblemHosts.Add([PSCustomObject][ordered]@{ Hostname = $Name; Issue = $Reason })
    }
    foreach ($Name in @($DNSFailures | Select-Object -ExpandProperty Hostname -Unique)) {
        [void]$ProblemHosts.Add([PSCustomObject][ordered]@{ Hostname = $Name; Issue = 'DNS resolution failed' })
    }
    foreach ($Name in @($TLSFailed | Select-Object -ExpandProperty Hostname -Unique)) {
        $HostSucceeded = @($TLSSuccess | Where-Object { $_.Hostname -eq $Name })
        if ($HostSucceeded.Count -eq 0) {
            [void]$ProblemHosts.Add([PSCustomObject][ordered]@{ Hostname = $Name; Issue = 'No TLS version negotiated' })
        }
    }
    foreach ($FedIssue in @($Script:FederationResults | Where-Object { $_.Status -in @('Unreachable', 'Not published', 'Unavailable', 'Proxy auth required') })) {
        [void]$ProblemHosts.Add([PSCustomObject][ordered]@{
            Hostname = $FedIssue.Hostname
            Issue    = "AD FS $($FedIssue.Path) - $($FedIssue.Status)"
        })
    }

    Add-SummaryLine
    if ($ProblemHosts.Count -eq 0) {
        Add-SummaryLine -Text '--- ENDPOINTS REQUIRING ATTENTION ---' -Color 'Green'
        Add-SummaryLine -Text '  None - all endpoints resolved, connected, and negotiated TLS successfully.' -Color 'Green'
    }
    else {
        Add-SummaryLine -Text '--- ENDPOINTS REQUIRING ATTENTION ---' -Color 'Red'
        Add-SummaryTable -Rows ($ProblemHosts | Sort-Object Hostname, Issue -Unique)
    }

    # ---------------- Scenario caveats ----------------
    foreach ($PKEndpoint in $Script:PasskeyEndpoints) {
        $PKFailed = @($FailedPorts | Where-Object { $_.Hostname -eq $PKEndpoint }).Count -gt 0 -or
                    @($DNSFailures | Where-Object { $_.Hostname -eq $PKEndpoint }).Count -gt 0
        if ($PKFailed) {
            $Platform = $Script:PasskeyEndpointPlatforms[$PKEndpoint]
            Add-SummaryLine
            Add-SummaryLine -Text "[CAVEAT] $PKEndpoint is blocked or unreachable." -Color 'Yellow'
            Add-SummaryLine -Text "         Cross-device passkey (caBLE / FIDO2 hybrid transport) registration/sign-in from" -Color 'Yellow'
            Add-SummaryLine -Text "         $Platform devices will NOT work until this endpoint is reachable over TCP 443." -Color 'Yellow'
            Add-SummaryLine -Text "         Allow outbound HTTPS to $PKEndpoint (and bypass SSL/TLS inspection for it)." -Color 'Yellow'
        }
    }

    Add-SummaryLine
    Add-SummaryLine -Text $Divider -Color 'Cyan'
    Add-SummaryLine -Text 'Full per-endpoint detail remains in the log file listed above.' -Color 'Cyan'
    Add-SummaryLine -Text $Divider -Color 'Cyan'
    Add-SummaryLine

    return $Content
}

function Write-ConnectivitySummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName,

        [switch]$ToScreen,
        [switch]$ToLog
    )

    if (-not $ToScreen -and -not $ToLog) {
        $ToScreen = $true
        $ToLog = $true
    }

    try {
        $Content = Get-ConnectivitySummaryContent

        if ($ToLog) {
            $LogFilePath = Join-Path $LogPath $LogName
            ($Content | ForEach-Object { $_.Text }) | Out-File -FilePath $LogFilePath -Append -Confirm:$false
        }

        if ($ToScreen) {
            foreach ($Line in $Content) {
                Write-Host $Line.Text -ForegroundColor $Line.Color
            }
        }
    }
    catch {
        Write-LogEx -Message "Unable to build connectivity summary: $($_.Exception.Message)" -LogName $LogName -Level 'Warning' -ToScreen
    }
}

function Test-Connectivity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    Write-LogEx -Message "`n=== Starting Connectivity Tests ===" -LogName $LogName -Level 'Info' -ToScreenOnly
    
    $Json = $Script:IPHashtable | ConvertTo-Json -Depth 3
    $JsonPath = Join-Path $LogPath "IPs.json"
    $Json | Out-File -FilePath $JsonPath
    Write-LogEx -Message "IP mappings saved to: $JsonPath" -LogName $LogName -Level 'Success'

    # Hand the federation details to the SYSTEM context run so it can repeat the AD FS
    # endpoint probes as the machine account (proxy authentication often differs there).
    $FederationJsonPath = Join-Path $LogPath "FederationInfo.json"
    try {
        if ($Script:FederationInfo) {
            $Script:FederationInfo | ConvertTo-Json -Depth 3 | Out-File -FilePath $FederationJsonPath
            Write-LogEx -Message "Federation details saved to: $FederationJsonPath" -LogName $LogName -Level 'Success'
        }
        elseif (Test-Path $FederationJsonPath) {
            # Remove a stale file from a previous run against a different tenant
            Remove-Item $FederationJsonPath -Force -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-LogEx -Message "Unable to save federation details: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
    }
    
    # Test TLS protocols used by Microsoft services. Prefer TLS 1.2 and include TLS 1.3 when supported by the platform/runtime.
    $ProtocolArray = @([System.Security.Authentication.SslProtocols]::Tls12)
    if ([System.Enum]::IsDefined([System.Security.Authentication.SslProtocols], 'Tls13')) {
        $ProtocolArray += [System.Security.Authentication.SslProtocols]::Tls13
    }
    
    $SuccessfulConnections = 0
    $FailedConnections = 0
    
    foreach ($HashEndpoint in $Script:IPHashtable.Keys) {
        Write-LogEx -Message "`nTesting: $HashEndpoint" -LogName $LogName -Level 'Info' -ToScreenOnly
        
        foreach ($IPAddress in $Script:IPHashtable[$HashEndpoint]) {
            Write-Log -String "Checking IP Address: $IPAddress" -Name $LogName
            
            $ConnectionResult = Test-SingleConnection -Endpoint $HashEndpoint -IPAddress $IPAddress -Port $Port -Timeout $ConnectionTimeout -ProtocolArray $ProtocolArray -LogName $LogName
            
            if ($ConnectionResult) {
                $SuccessfulConnections++
            }
            else {
                $FailedConnections++
                if (-not $Script:PortsClosed.ContainsKey($HashEndpoint)) {
                    $Script:PortsClosed[$HashEndpoint] = @()
                }
                $Script:PortsClosed[$HashEndpoint] += $IPAddress
            }
        }
    }
    
    Write-LogEx -Message "`n=== Connectivity Summary ===" -LogName $LogName -Level 'Info' -ToScreenOnly
    Write-LogEx -Message "Successful connections: $SuccessfulConnections" -LogName $LogName -Level 'Success' -ToScreenOnly
    Write-LogEx -Message "Failed connections: $FailedConnections" -LogName $LogName -Level $(if ($FailedConnections -gt 0) { 'Warning' } else { 'Success' }) -ToScreenOnly
    
    Write-Log -String "Script completed testing connectivity for user context" -Name $LogName
    
    if ($Script:PortsClosed.Keys.Count -gt 0) {
        Write-LogEx -Message "`nFailed endpoints:" -LogName $LogName -Level 'Warning' -ToScreenOnly
        foreach ($Endpoint in $Script:PortsClosed.Keys) {
            Write-LogEx -Message "  [-] $Endpoint ($($Script:PortsClosed[$Endpoint].Count) IPs failed)" -LogName $LogName -Level 'Warning' -ToScreenOnly
            Write-Log -String "$Endpoint - Port $Port closed for IPs: $($Script:PortsClosed[$Endpoint] -join ', ')" -Name $LogName -OutHost
        }

        # Emit caveats for specific endpoints that impact particular scenarios.
        foreach ($PKEndpoint in $Script:PasskeyEndpoints) {
            if ($Script:PortsClosed.ContainsKey($PKEndpoint)) {
                $Platform = $Script:PasskeyEndpointPlatforms[$PKEndpoint]
                Write-LogEx -Message "`n[CAVEAT] $PKEndpoint is blocked or unreachable." -LogName $LogName -Level 'Warning' -ToScreen
                Write-LogEx -Message "         Cross-device passkey (caBLE / FIDO2 hybrid transport) registration/sign-in from $Platform" -LogName $LogName -Level 'Warning' -ToScreen
                Write-LogEx -Message "         devices will NOT work until this endpoint is reachable over TCP 443." -LogName $LogName -Level 'Warning' -ToScreen
                Write-LogEx -Message "         Allow outbound HTTPS to $PKEndpoint (and bypass SSL/TLS inspection for it)." -LogName $LogName -Level 'Warning' -ToScreen
            }
        }
    }
    
    # Probe AD FS specific paths (only when the tenant is federated to AD FS)
    Test-AdfsFederationEndpoints -LogName $LogName

    Write-LogEx -Message "`n=== Creating SYSTEM Context Task ===" -LogName $LogName -Level 'Info' -ToScreenOnly
    # Write the summary to the log before Set-Task so it is captured in the log archive
    Write-ConnectivitySummary -LogName $LogName -ToLog

    Set-Task -LogName $LogName

    # Display the summary last so it is the final thing on screen
    Write-ConnectivitySummary -LogName $LogName -ToScreen
}

function Set-Task {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    try {
        $TaskName = 'DevRegConnectivity'
        $ComponentScript = Join-Path $LogPath "ServiceDevRegConAnalyzer.ps1"
        $BatchContent = "Powershell -ExecutionPolicy Bypass -File `"$ComponentScript`""
        $BatchPath = Join-Path $LogPath "run.bat"
        
        $BatchContent | Out-File $BatchPath -Encoding ASCII
        
        $TaskAction = New-ScheduledTaskAction -Execute $BatchPath -WorkingDirectory $LogPath
        $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        
        Register-ScheduledTask $TaskName -Action $TaskAction -Principal $Principal -Force | Out-Null
        Start-ScheduledTask $TaskName
        
        Write-LogEx -Message "Scheduled task '$TaskName' created and started" -LogName $LogName -Level 'Success' -ToScreen
        
        # Temporarily enable progress bars for this operation
        $OriginalProgressPreference = $Global:ProgressPreference
        $Global:ProgressPreference = 'Continue'
        
        try {
            # Monitor task with progress bar
            $StartTime = Get-Date
            $TimeoutMinutes = 10  # Maximum time to wait for task completion
            $CheckInterval = 2    # Check every 2 seconds
            $ProgressId = 1
            
            do {
                $TaskInfo = Get-ScheduledTaskInfo -TaskName $TaskName
                $CurrentTime = Get-Date
                $ElapsedSeconds = ($CurrentTime - $StartTime).TotalSeconds
                $ElapsedMinutes = [math]::Round($ElapsedSeconds / 60, 1)
                
                # Calculate progress percentage (assuming max 10 minutes)
                $ProgressPercent = [math]::Min(($ElapsedSeconds / ($TimeoutMinutes * 60)) * 100, 99)
                
                # Determine status message based on task state
                try {
                    $TaskState = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).State
                } catch {
                    $TaskState = "Unknown"
                }
                
                switch ($TaskState) {
                    'Running' { 
                        $StatusMessage = "SYSTEM context connectivity tests in progress..." 
                        $Activity = "Running Device Registration Connectivity Analysis"
                    }
                    'Ready' { 
                        $StatusMessage = "Task completed successfully"
                        $Activity = "Connectivity Analysis Complete"
                        break
                    }
                    'Disabled' { 
                        $StatusMessage = "Task is disabled"
                        $Activity = "Task Error"
                        break
                    }
                    default { 
                        $StatusMessage = "Task state: $TaskState"
                        $Activity = "Monitoring Task Status"
                    }
                }
                
                # Show progress bar with elapsed time and status
                Write-Progress -Id $ProgressId -Activity $Activity -Status "$StatusMessage (Elapsed: ${ElapsedMinutes}m)" -PercentComplete $ProgressPercent
                
                # Check if task is still running (267009 = SCHED_S_TASK_RUNNING)
                if ($TaskInfo.LastTaskResult -ne 267009) {
                    Write-Progress -Id $ProgressId -Activity $Activity -Status "Task completed" -PercentComplete 100
                    Start-Sleep -Seconds 1  # Brief pause to show 100% completion
                    break
                }
                
                # Timeout protection
                if ($ElapsedSeconds -gt ($TimeoutMinutes * 60)) {
                    Write-LogEx -Message "Task monitoring timed out after $TimeoutMinutes minutes" -LogName $LogName -Level 'Warning' -ToScreen
                    break
                }
                
                Start-Sleep -Seconds $CheckInterval
                
            } while ($TaskInfo.LastTaskResult -eq 267009)
            
            # Clear the progress bar
            Write-Progress -Id $ProgressId -Activity "Complete" -Completed
        }
        finally {
            # Restore original progress preference
            $Global:ProgressPreference = $OriginalProgressPreference
        }
        
        # Check final task result
        $FinalTaskInfo = Get-ScheduledTaskInfo -TaskName $TaskName
        if ($FinalTaskInfo.LastTaskResult -eq 0) {
            Write-LogEx -Message "SYSTEM context task completed successfully" -LogName $LogName -Level 'Success' -ToScreen
        } elseif ($FinalTaskInfo.LastTaskResult -eq 267009) {
            Write-LogEx -Message "Task may still be running or timed out" -LogName $LogName -Level 'Warning' -ToScreen
        } else {
            Write-LogEx -Message "Task completed with result code: $($FinalTaskInfo.LastTaskResult)" -LogName $LogName -Level 'Warning' -ToScreen
        }
        
        # Cleanup scheduled task and batch file.
        try {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Remove-Item $BatchPath -Force -ErrorAction SilentlyContinue
            Write-LogEx -Message "Scheduled task cleaned up successfully" -LogName $LogName -Level 'Success' -ToScreen
        }
        catch {
            Write-LogEx -Message "Warning: Could not clean up scheduled task: $($_.Exception.Message)" -LogName $LogName -Level 'Warning' -ToScreen
        }
        # Create a zip archive of log files
        $LogFiles = Get-ChildItem -Path $LogPath | Where-Object { ($_.Extension -like "*.log") -or ($_.Extension -like "*.json") }
        if ($LogFiles) {
            $ArchivePath = Join-Path $LogPath "DevRegLogs.zip"
            $LogFiles | Compress-Archive -DestinationPath $ArchivePath -Update
            Write-LogEx -Message "Log archive created: $ArchivePath" -LogName $LogName -Level 'Success' -ToScreen
        }
    }
    catch {
        Write-LogEx -Message "Error in scheduled task creation/execution: $($_.Exception.Message)" -LogName $LogName -Level 'Error' -ToScreen
        # Ensure progress bar is cleared on error
        try {
            Write-Progress -Id 1 -Activity "Error" -Completed
        } catch { }
        # Restore progress preference if it was changed
        if ($OriginalProgressPreference) {
            $Global:ProgressPreference = $OriginalProgressPreference
        }
    }
}

function Main {
    try {
        Write-LogEx -Message "Starting DevRegConnectivityAnalyzer v1.13" -LogName $Script:Logname -Level 'Info' -ToScreen
        
        # Initialize proxy configuration
        Write-LogEx -Message "`n=== Proxy Configuration Check ===" -LogName $Script:Logname -Level 'Info' -ToScreenOnly
        if (Test-ProxyConfiguration -LogName $Script:Logname) {
            Write-LogEx -Message "Proxy configuration completed" -LogName $Script:Logname -Level 'Success' -ToScreen
        } else {
            Write-LogEx -Message "No proxy detected - using direct connection" -LogName $Script:Logname -Level 'Info' -ToScreen
        }
        $Script:ProxyConfigured = $true
        
        Test-Prerequisites -LogName $Script:Logname
        Get-SystemInformation -LogName $Script:Logname
        Get-TenantInfo -LogName $Script:Logname
    }
    catch {
        Write-LogEx -Message "Critical error: $($_.Exception.Message)" -LogName $Script:Logname -Level 'Error' -ToScreen
        Write-LogEx -Message "Script execution failed. Check log file for details." -LogName $Script:Logname -Level 'Error' -ToScreen
        throw
    }
    finally {
        Write-LogEx -Message "Script execution completed" -LogName $Script:Logname -Level 'Info' -ToScreen
    }
}

Main