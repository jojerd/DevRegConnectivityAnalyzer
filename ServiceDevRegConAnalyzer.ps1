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
	Name: ServiceDevRegConAnalyzer.ps1
	Requires: PowerShell 5.1
    Major Release History:
        8/2/2024- 1.0 Initial Release
        8/9/2024- 1.01 Added error handling for connection attempts.
        8/1/2025- 1.10 Enhanced error handling, performance optimization, improved display output, 
                  and added Proxy handling for SYSTEM context.
        8/18/2026 - 1.11 Added an end-of-run connectivity analysis summary covering connection timeouts,
                  reachable endpoints with IP/port, certificates presented, TLS versions negotiated,
                  and TLS inspection findings. Written to both the console and the log file.
        8/18/2026 - 1.12 Added AD FS federation endpoint probing under SYSTEM context, using federation
                  details handed over from the main script via FederationInfo.json. Detects proxy 407
                  rejections of the machine account, a common device registration only failure.
        12/1/2026 - 1.13 Added iOS cross-device passkey endpoint caveats (cable.auth.com,
                  app-site-association.cdn-apple.com, app-site-association.networking.apple) in the
                  SYSTEM summary and added Google Trust Services, GTS, and Apple Inc. to expected TLS issuers.

.SYNOPSIS
SYSTEM context connectivity analyzer for Microsoft Entra device registration endpoints.
This script runs under SYSTEM context to test connectivity that may differ from user context.

.DESCRIPTION
This utility performs connectivity and TLS testing under SYSTEM context to identify potential
differences in network access, proxy behavior, or certificate validation that may affect
device registration and Windows Hello for Business functionality.

.EXAMPLE
Executed automatically by DevRegConnectAnalyzer.ps1 via scheduled task

#>

# Enhanced error handling and performance optimizations
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# Get script directory for proper log file placement - enhanced for SYSTEM context
$Script:ScriptDirectory = $null

# Try multiple methods to get the script directory
if ($PSScriptRoot) {
    $Script:ScriptDirectory = $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
    $Script:ScriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
    # Fallback to current location
    $Script:ScriptDirectory = Get-Location
}

# Initialize global variables
$IPHashtable = @{}
$Portsclosed = @{}
$Script:ConnectionResults = @{
    Successful = 0
    Failed = 0
    PortClosed = 0
    TLSFailures = 0
}
$Script:ProxyConfig = @{}

# Result collections used to build the end-of-run summary report
$Script:PortResults = New-Object System.Collections.ArrayList
$Script:TLSResults = New-Object System.Collections.ArrayList
$Script:FederationResults = New-Object System.Collections.ArrayList
$Script:FederationInfo = $null
$Script:ScriptStartTime = Get-Date

$Logname = 'SYSTEM-DevRegConAnalyzer.log'

# Proxy configuration detection for SYSTEM context
function Test-SystemProxyConfiguration {
    [CmdletBinding()]
    param()
    
    try {
        Write-LogEx -Message "Testing SYSTEM context proxy configuration" -LogName $Logname -Level 'Info'
        
        # Check system proxy settings from registry
        $ProxySettings = @{
            Enabled = $false
            Server = $null
            AutoConfigURL = $null
            UseSystemDefault = $false
        }
        
        # Check Internet Settings registry key (system-wide settings)
        $InternetSettingsPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
        if (Test-Path $InternetSettingsPath) {
            $RegProxy = Get-ItemProperty -Path $InternetSettingsPath -ErrorAction SilentlyContinue
            
            if ($RegProxy.ProxyEnable -eq 1) {
                $ProxySettings.Enabled = $true
                $ProxySettings.Server = $RegProxy.ProxyServer
                Write-Host "  [SYSTEM] Registry proxy enabled: $($RegProxy.ProxyServer)" -ForegroundColor Yellow
                Write-LogEx -Message "Registry proxy detected: $($RegProxy.ProxyServer)" -LogName $Logname -Level 'Info'
            }
            
            if ($RegProxy.AutoConfigURL) {
                $ProxySettings.AutoConfigURL = $RegProxy.AutoConfigURL
                Write-Host "  [SYSTEM] Auto-config URL detected: $($RegProxy.AutoConfigURL)" -ForegroundColor Yellow
                Write-LogEx -Message "Auto-config URL detected: $($RegProxy.AutoConfigURL)" -LogName $Logname -Level 'Info'
            }
        }
        
        # Also check WinHTTP proxy settings (used by many system services)
        try {
            $WinHttpProxy = & netsh winhttp show proxy 2>$null | Out-String
            if ($WinHttpProxy -match "Proxy Server\(s\)\s*:\s*(.+)" -and $Matches[1] -ne "none") {
                if (-not $ProxySettings.Enabled) {
                    $ProxySettings.Enabled = $true
                    $ProxySettings.Server = $Matches[1].Trim()
                    Write-Host "  [SYSTEM] WinHTTP proxy detected: $($ProxySettings.Server)" -ForegroundColor Yellow
                    Write-LogEx -Message "WinHTTP proxy detected: $($ProxySettings.Server)" -LogName $Logname -Level 'Info'
                }
            }
        }
        catch {
            Write-LogEx -Message "Could not check WinHTTP proxy settings: $($_.Exception.Message)" -LogName $Logname -Level 'Warning'
        }
        
        # Check if we should use system default credentials
        if ($ProxySettings.Enabled -or $ProxySettings.AutoConfigURL) {
            $ProxySettings.UseSystemDefault = $true
            Write-Host "  [SYSTEM] Will use default system credentials for proxy" -ForegroundColor Green
            Write-LogEx -Message "Using system default credentials for proxy authentication" -LogName $Logname -Level 'Info'
        } else {
            Write-Host "  [SYSTEM] No proxy configuration detected - using direct connection" -ForegroundColor Gray
            Write-LogEx -Message "No proxy configuration detected - using direct connection" -LogName $Logname -Level 'Info'
        }
        
        return $ProxySettings
    }
    catch {
        Write-Host "  [SYSTEM] Error detecting proxy configuration: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogEx -Message "Error detecting proxy configuration: $($_.Exception.Message)" -LogName $Logname -Level 'Error'
        return @{ Enabled = $false; Server = $null; AutoConfigURL = $null; UseSystemDefault = $false }
    }
}

# System context HTTP request with proxy support
function Invoke-SystemRestMethod {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,
        
        [Parameter(Mandatory)]
        [hashtable]$ProxyConfig,
        
        [int]$TimeoutSec = 30
    )
    
    try {
        $RequestParams = @{
            Uri = $Uri
            Method = 'GET'
            TimeoutSec = $TimeoutSec
            ErrorAction = 'Stop'
        }
        
        # Configure proxy if detected
        if ($ProxyConfig.Enabled -and $ProxyConfig.Server) {
            # Parse proxy server (handle host:port format)
            if ($ProxyConfig.Server -match '^([^:]+):(\d+)$') {
                $ProxyUri = "http://$($ProxyConfig.Server)"
            } else {
                $ProxyUri = "http://$($ProxyConfig.Server):8080"  # Default port
            }
            
            $RequestParams.Proxy = $ProxyUri
            
            # Use default credentials for SYSTEM context
            if ($ProxyConfig.UseSystemDefault) {
                $RequestParams.ProxyUseDefaultCredentials = $true
                Write-LogEx -Message "Using system default credentials for proxy: $ProxyUri" -LogName $Logname -Level 'Info'
            }
        }
        
        Write-LogEx -Message "Making HTTP request to: $Uri" -LogName $Logname -Level 'Info'
        $Response = Invoke-RestMethod @RequestParams
        Write-LogEx -Message "HTTP request successful to: $Uri" -LogName $Logname -Level 'Success'
        
        return $Response
    }
    catch {
        Write-LogEx -Message "HTTP request failed to ${Uri}: $($_.Exception.Message)" -LogName $Logname -Level 'Error'
        throw
    }
}

# Enhanced logging function with better formatting and error handling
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
    $LogEntry = "[$TimeStamp] [$Level] [SYSTEM] $Message"
    
    if (-not $ToScreenOnly) {
        try {
            $LogFilePath = Join-Path $Script:ScriptDirectory $LogName
            
            # Ensure directory exists
            $LogDir = Split-Path $LogFilePath -Parent
            if (-not (Test-Path $LogDir)) {
                New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
            }
            
            $LogEntry | Out-File -FilePath $LogFilePath -Append -Confirm:$false -ErrorAction Stop
        }
        catch {
            # Fallback to console if file logging fails
            Write-Warning "Failed to write to log file: $($_.Exception.Message)"
        }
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
# Special thanks to EE Matt Byrd for the Write-Log function
function Write-Log {
    [cmdletbinding()]
    param
    (
        [Parameter(Mandatory = $true)]
        [string]$String,

        [Parameter(Mandatory = $true)]
        [string]$Name,

        [switch]$OutHost,
        [switch]$OpenLog
    )

    begin {
        # Get our log file path using script directory
        $LogFile = Join-Path $Script:ScriptDirectory $Name
        
        # Ensure directory exists
        $LogDir = Split-Path $LogFile -Parent
        if (-not (Test-Path $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }
        
        if ($OpenLog) {
            Notepad.exe $LogFile
            exit
        }
    }
    process {
        # Get the current date
        [string]$date = Get-Date -Format G

        # Build output string
        [string]$logstring = ( "[" + $date + "] - " + $string)

        # Write everything to our log file and the screen
        try {
            $logstring | Out-File -FilePath $LogFile -Append -Confirm:$false -ErrorAction Stop
            
            if ($OutHost) { 
                Write-Host $logstring 
            }
            else { Write-Verbose $logstring }
        }
        catch {
            Write-Warning "Failed to write log entry to $LogFile : $($_.Exception.Message)"
        }
    }
}

# Initialize script and load IP data
function Initialize-Script {
    try {
        Write-Host ""
        Write-Host "============================================" -ForegroundColor Cyan
        Write-Host "SYSTEM Context Connectivity Analysis" -ForegroundColor Cyan
        Write-Host "============================================" -ForegroundColor Cyan
        
        Write-LogEx -Message "Starting SYSTEM context connectivity analysis" -LogName $Logname -Level 'Info'
        
        # Detect proxy configuration for SYSTEM context
        Write-Host "Detecting SYSTEM context proxy configuration..." -ForegroundColor Cyan
        $Script:ProxyConfig = Test-SystemProxyConfiguration
        
        if ($Script:ProxyConfig.Enabled) {
            Write-Host "  Proxy detected and will be used for HTTP requests" -ForegroundColor Green
        } elseif ($Script:ProxyConfig.AutoConfigURL) {
            Write-Host "  Auto-configuration URL detected" -ForegroundColor Green  
        } else {
            Write-Host "  No proxy configuration detected - using direct connection" -ForegroundColor Gray
        }
        
        # Load IP data from JSON file created by main script
        $JsonPath = Join-Path $Script:ScriptDirectory "IPs.json"
        if (-not (Test-Path $JsonPath)) {
            throw "IPs.json file not found at $JsonPath. Main script must run first."
        }
        
        $JsonFile = Get-Content $JsonPath -ErrorAction Stop
        $PSObject = $JsonFile | ConvertFrom-Json
        $PSObject.PSObject.Properties | ForEach-Object {
            $IPHashtable[$_.Name] = $_.Value
        }
        
        Write-Host "Loaded $($IPHashtable.Keys.Count) endpoints for SYSTEM context testing" -ForegroundColor Green
        Write-LogEx -Message "Loaded $($IPHashtable.Keys.Count) endpoints for testing" -LogName $Logname -Level 'Success'
        
        # Federation details are optional - only present when the tenant is federated
        $FederationJsonPath = Join-Path $Script:ScriptDirectory "FederationInfo.json"
        if (Test-Path $FederationJsonPath) {
            try {
                $Script:FederationInfo = Get-Content $FederationJsonPath -Raw -ErrorAction Stop | ConvertFrom-Json
                if ($Script:FederationInfo.IsAdfs) {
                    Write-Host "Federated tenant using AD FS: $($Script:FederationInfo.Hostname)" -ForegroundColor Yellow
                    Write-LogEx -Message "Federated tenant using AD FS: $($Script:FederationInfo.Hostname)" -LogName $Logname -Level 'Info'
                }
                else {
                    Write-Host "Federated tenant using a non-AD FS identity provider: $($Script:FederationInfo.Hostname)" -ForegroundColor Yellow
                    Write-LogEx -Message "Federated tenant using a non-AD FS identity provider: $($Script:FederationInfo.Hostname)" -LogName $Logname -Level 'Info'
                }
            }
            catch {
                Write-LogEx -Message "Unable to read federation details: $($_.Exception.Message)" -LogName $Logname -Level 'Warning'
                $Script:FederationInfo = $null
            }
        }
        
        # Log execution context
        $WhoCheck = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        Write-Host "Execution context: $($WhoCheck.Name)" -ForegroundColor Yellow
        Write-Host "Running as SYSTEM: $($WhoCheck.IsSystem)" -ForegroundColor Yellow
        Write-LogEx -Message "Execution context: $($WhoCheck.Name)" -LogName $Logname -Level 'Info'
        Write-LogEx -Message "Running as SYSTEM: $($WhoCheck.IsSystem)" -LogName $Logname -Level 'Info'
        
        return $true
    }
    catch {
        Write-Host "SYSTEM Context Initialization failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogEx -Message "Initialization failed: $($_.Exception.Message)" -LogName $Logname -Level 'Error'
        return $false
    }
}

# Summary helpers - record results and format report values
function Add-SystemPortResult {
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

function Format-TlsProtocolName {
    [CmdletBinding()]
    param([string]$Protocol)

    switch ($Protocol.Trim()) {
        'Tls13' { return 'TLS 1.3' }
        'Tls12' { return 'TLS 1.2' }
        'Tls11' { return 'TLS 1.1' }
        'Tls'   { return 'TLS 1.0' }
        default { return $Protocol.Trim() }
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

function Test-AdfsEndpointPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Uri,

        [int]$TimeoutSec = 15
    )

    $RequestParams = @{
        Uri             = $Uri
        Method          = 'Get'
        TimeoutSec      = $TimeoutSec
        UseBasicParsing = $true
        ErrorAction     = 'Stop'
    }

    # Route through the SYSTEM proxy using machine account credentials, but never send
    # user credentials to the STS - an unanswered 401 is what proves the endpoint exists.
    if ($Script:ProxyConfig.Enabled -and $Script:ProxyConfig.Server) {
        if ($Script:ProxyConfig.Server -match '^([^:]+):(\d+)$') {
            $ProxyUri = "http://$($Script:ProxyConfig.Server)"
        }
        else {
            $ProxyUri = "http://$($Script:ProxyConfig.Server):8080"
        }

        $RequestParams['Proxy'] = $ProxyUri
        if ($Script:ProxyConfig.UseSystemDefault) {
            $RequestParams['ProxyUseDefaultCredentials'] = $true
        }
    }

    try {
        $Response = Invoke-WebRequest @RequestParams
        return [PSCustomObject]@{ StatusCode = [int]$Response.StatusCode; Detail = $null; Reached = $true }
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
    param()

    if (-not $Script:FederationInfo) { return }

    if (-not $Script:FederationInfo.IsAdfs) {
        Write-LogEx -Message "Skipping AD FS endpoint probes - identity provider is not AD FS" -LogName $Logname -Level 'Info'
        return
    }

    $FederationHost = $Script:FederationInfo.Hostname

    Write-Host ""
    Write-Host "Probing AD FS federation endpoints under SYSTEM context ($FederationHost)..." -ForegroundColor Cyan
    Write-LogEx -Message "Probing AD FS federation endpoints ($FederationHost)" -LogName $Logname -Level 'Info'

    # A completed TLS handshake does not prove these endpoints are published. The status codes
    # below are the healthy responses to an unauthenticated GET: SOAP endpoints reject a plain
    # GET, and windowstransport answers with a 401 challenge.
    $AdfsPaths = @(
        [PSCustomObject]@{ Path = '/adfs/probe'; Description = 'Proxy/load balancer health probe'; Healthy = @(200) },
        [PSCustomObject]@{ Path = '/FederationMetadata/2007-06/FederationMetadata.xml'; Description = 'Federation metadata'; Healthy = @(200) },
        [PSCustomObject]@{ Path = '/adfs/ls/?wa=wsignin1.0'; Description = 'Passive WS-Federation sign-in'; Healthy = @(200, 302) },
        [PSCustomObject]@{ Path = '/adfs/services/trust/13/usernamemixed'; Description = 'WS-Trust username/password'; Healthy = @(400, 405, 415, 500) },
        [PSCustomObject]@{ Path = '/adfs/services/trust/13/windowstransport'; Description = 'WS-Trust Windows Integrated'; Healthy = @(401, 400, 405, 415, 500) }
    )

    foreach ($Probe in $AdfsPaths) {
        $Uri = "https://$FederationHost$($Probe.Path)"
        $Result = Test-AdfsEndpointPath -Uri $Uri

        if (-not $Result.Reached) {
            $Status = 'Unreachable'
            $Color = 'Red'
            $Detail = Get-TruncatedText -Text $Result.Detail -MaxLength 70
        }
        elseif ($Result.StatusCode -eq 404) {
            $Status = 'Not published'
            $Color = 'Yellow'
            $Detail = 'HTTP 404 - endpoint is not published on this AD FS/WAP server'
        }
        elseif ($Result.StatusCode -eq 503) {
            $Status = 'Unavailable'
            $Color = 'Red'
            $Detail = 'HTTP 503 - AD FS service unavailable'
        }
        elseif ($Result.StatusCode -eq 407) {
            $Status = 'Proxy auth required'
            $Color = 'Red'
            $Detail = 'HTTP 407 - proxy rejected the machine account before reaching AD FS'
        }
        elseif ($Probe.Healthy -contains $Result.StatusCode) {
            $Status = 'Published'
            $Color = 'Green'
            $Detail = $null
        }
        else {
            $Status = 'Unexpected response'
            $Color = 'Yellow'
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
        Write-Host ("    [SYSTEM] {0} - {1} ({2})" -f $Probe.Path, $Status, $StatusText) -ForegroundColor $Color
        Write-LogEx -Message "AD FS probe $($Probe.Path) => $Status ($StatusText)" -LogName $Logname -Level $(if ($Status -eq 'Published') { 'Success' } else { 'Warning' })
    }
}

# Enhanced TLS connection testing with better error handling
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
        [string]$Protocol,
        
        [Parameter(Mandatory)]
        [string]$LogName
    )
    
    $SocketClient = $null
    $Stream = $null
    $SecureChannel = $null
    
    try {
        # Create socket connection with proper timeout
        $SocketClient = New-Object System.Net.Sockets.Socket([System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
        $SocketClient.ReceiveTimeout = 10000  # 10 seconds
        $SocketClient.SendTimeout = 10000     # 10 seconds
        $SocketClient.Connect($IPAddress, $Port)
        
        # Create SSL stream and authenticate
        $Stream = New-Object System.Net.Sockets.NetworkStream($SocketClient, $true)
        $SecureChannel = New-Object System.Net.Security.SslStream($Stream, $true)
        $SecureChannel.AuthenticateAsClient($Endpoint, $null, $Protocol, $false)
        
        # Extract certificate information
        $Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]$SecureChannel.RemoteCertificate
        $ConnectedCipher = [System.Security.Authentication.CipherAlgorithmType]$SecureChannel.CipherAlgorithm
        
        # SSL Inspection Detection (enhanced from main script)
        $SSLInspectionIndicators = @()
        $ExpectedIssuers = @(
            "Microsoft Corporation", "DigiCert", "GlobalSign", "Entrust", "Sectigo",
            "Let's Encrypt", "Amazon", "GoDaddy", "Symantec", "VeriSign", "Thawte",
            "Google Trust Services", "GTS", "Apple Inc."
        )
        
        if ($Certificate.Issuer -match "Zscaler|BlueCoat|Forcepoint|Palo Alto|SonicWall|Fortinet|Check Point|McAfee|Symantec ProxySG|Cisco|Barracuda") {
            $SSLInspectionIndicators += "Corporate SSL inspection device detected"
        }
        
        if ($Certificate.Subject -notmatch $Endpoint -and $Certificate.Subject -match "\.local|\.corp|\.internal") {
            $SSLInspectionIndicators += "Internal certificate detected"
        }
        
        if ($Certificate.Issuer -eq $Certificate.Subject) {
            $SSLInspectionIndicators += "Self-signed certificate"
        } elseif ($Certificate.Issuer -notmatch ($ExpectedIssuers -join "|")) {
            $SSLInspectionIndicators += "Non-standard CA detected"
        }
        
        Write-LogEx -Message "[SYSTEM] TLS $Protocol successful for $Endpoint ($IPAddress)" -LogName $LogName -Level 'Success' -ToScreen
        Write-Host "    [SYSTEM SUCCESS] TLS $Protocol connection to $Endpoint ($IPAddress)" -ForegroundColor Green
        $Script:ConnectionResults.Successful++
        
        # Create detailed connection report
        $ConnectedReport = [PSCustomObject]@{
            Context                 = "SYSTEM"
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
            ProtocolVersion         = $Protocol
            ProtocolSupported       = "True"
            SSLInspectionDetected   = if ($SSLInspectionIndicators.Count -gt 0) { "Yes" } else { "No" }
            SSLInspectionIndicators = if ($SSLInspectionIndicators.Count -gt 0) { $SSLInspectionIndicators -join "; " } else { "None" }
        }
        
        # Log detailed certificate information
        Write-Log -String "+++++++++++++++++++++++++++++++++++ [SYSTEM] CERTIFICATE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        foreach ($property in $ConnectedReport.PSObject.Properties) {
            Write-Log -String "$($property.Name): $($property.Value)" -Name $LogName -OutHost
        }
        Write-Log -String "+++++++++++++++++++++++++++++++++++ [SYSTEM] CERTIFICATE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        
        [void]$Script:TLSResults.Add([PSCustomObject]@{
            Hostname                = $Endpoint
            IPAddress               = $IPAddress
            Port                    = $Port
            Protocol                = $Protocol.Trim()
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
        
        # Alert if SSL inspection detected
        if ($SSLInspectionIndicators.Count -gt 0) {
            Write-Host "    [SYSTEM WARNING] SSL Inspection detected: $($SSLInspectionIndicators -join ', ')" -ForegroundColor Yellow
            Write-LogEx -Message "[SYSTEM] SSL Inspection detected: $($SSLInspectionIndicators -join ', ')" -LogName $LogName -Level 'Warning'
        }
        
        # Test HTTP connectivity through proxy if available
        if ($Script:ProxyConfig.Enabled -or $Script:ProxyConfig.AutoConfigURL) {
            Write-Host "    Testing HTTP connectivity through proxy..." -ForegroundColor Gray
            try {
                $HttpUri = "https://$Endpoint"
                $HttpResponse = Invoke-SystemRestMethod -Uri $HttpUri -ProxyConfig $Script:ProxyConfig -TimeoutSec 10
                Write-Host "    [SYSTEM SUCCESS] HTTP request through proxy successful" -ForegroundColor Green
                Write-LogEx -Message "[SYSTEM] HTTP request through proxy successful for $Endpoint" -LogName $LogName -Level 'Success'
            }
            catch {
                Write-Host "    [SYSTEM WARNING] HTTP request through proxy failed: $($_.Exception.Message)" -ForegroundColor Yellow
                Write-LogEx -Message "[SYSTEM] HTTP request through proxy failed for ${Endpoint}: $($_.Exception.Message)" -LogName $LogName -Level 'Warning'
            }
        }
        
        return $true
    }
    catch {
        # Enhanced error categorization
        $ErrorCategory = "Unknown"
        $FriendlyMessage = $_.Exception.Message
        $TroubleshootingTip = ""
        $SSLInspectionSuspected = $false
        
        switch -Regex ($_.Exception.Message) {
            "forcibly closed by the remote host" {
                $ErrorCategory = "Connection Reset"
                $FriendlyMessage = "Server rejected TLS handshake (SYSTEM context)"
                $TroubleshootingTip = "SYSTEM context may have different network policies"
                $SSLInspectionSuspected = $true
            }
            "authentication failed|SSL handshake failed" {
                $ErrorCategory = "Authentication Failed" 
                $FriendlyMessage = "TLS authentication failed in SYSTEM context"
                $TroubleshootingTip = "SYSTEM may have different certificate stores or proxy settings"
                $SSLInspectionSuspected = $true
            }
            "The remote certificate is invalid" {
                $ErrorCategory = "Certificate Error"
                $FriendlyMessage = "Certificate validation failed in SYSTEM context"
                $TroubleshootingTip = "SYSTEM context certificate trust may differ from user context"
                $SSLInspectionSuspected = $true
            }
        }
        
        Write-LogEx -Message "[SYSTEM] TLS $Protocol failed for ${Endpoint}: $FriendlyMessage" -LogName $LogName -Level 'Failure' -ToScreen
        Write-Host "    [SYSTEM FAILURE] TLS $Protocol failed for ${Endpoint} (${IPAddress}): $FriendlyMessage" -ForegroundColor Red
        $Script:ConnectionResults.TLSFailures++
        
        # Create failure report
        $UnableConnectReport = [PSCustomObject]@{
            Context               = "SYSTEM"
            Hostname              = $Endpoint
            IPAddress             = $IPAddress
            PortChecked           = $Port
            ProtocolVersion       = $Protocol
            ProtocolSupported     = "False"
            ErrorCategory         = $ErrorCategory
            ErrorMessage          = $FriendlyMessage
            OriginalErrorMessage  = $_.Exception.Message
            TroubleshootingTip    = $TroubleshootingTip
            SSLInspectionSuspected = if ($SSLInspectionSuspected) { "Yes" } else { "No" }
        }
        
        Write-Log -String "+++++++++++++++++++++++++++++++++++ [SYSTEM] TLS FAILURE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        foreach ($property in $UnableConnectReport.PSObject.Properties) {
            Write-Log -String "$($property.Name): $($property.Value)" -Name $LogName -OutHost
        }
        Write-Log -String "+++++++++++++++++++++++++++++++++++ [SYSTEM] TLS FAILURE DETAILS +++++++++++++++++++++++++++++++++++++++++++++" -Name $LogName -OutHost
        
        [void]$Script:TLSResults.Add([PSCustomObject]@{
            Hostname                = $Endpoint
            IPAddress               = $IPAddress
            Port                    = $Port
            Protocol                = $Protocol.Trim()
            Supported               = $false
            Certificate             = $null
            Issuer                  = $null
            Thumbprint              = $null
            CertExpires             = $null
            KeyLength               = $null
            CertificateSignature    = $null
            CipherUsed              = $null
            SSLInspectionDetected   = $SSLInspectionSuspected
            SSLInspectionIndicators = if ($SSLInspectionSuspected) { $FriendlyMessage } else { $null }
            ErrorCategory           = $ErrorCategory
            ErrorMessage            = $FriendlyMessage
            TroubleshootingTip      = $TroubleshootingTip
        })
        
        return $false
    }
    finally {
        # Proper resource cleanup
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
# Enhanced connectivity testing with better performance and error handling
function Test-Connectivity {
    [CmdletBinding()]
    param()
    
    Write-Host ""
    Write-Host "Starting SYSTEM context connectivity tests..." -ForegroundColor Cyan
    Write-LogEx -Message "Starting SYSTEM context connectivity tests" -LogName $Logname -Level 'Info'
    
    # Enhanced protocol and timeout settings
    $Protocols = [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12, [Net.SecurityProtocolType]::Tls13
    $ProtocolArray = $Protocols -split ","
    [int]$Port = 443
    [int]$Timeout = 5000  # Increased from 500ms to 5000ms for better reliability
    
    # Progress tracking
    $TotalEndpoints = $IPHashtable.Keys.Count
    $CurrentEndpoint = 0
    
    Write-Host "Testing $TotalEndpoints endpoints under SYSTEM context..." -ForegroundColor Yellow
    
    foreach ($HashEndpoint in $IPHashtable.Keys) {
        $CurrentEndpoint++
        Write-Host ""
        Write-Host "[$CurrentEndpoint/$TotalEndpoints] Testing endpoint: $HashEndpoint" -ForegroundColor Cyan
        Write-LogEx -Message "[$CurrentEndpoint/$TotalEndpoints] Testing endpoint: $HashEndpoint" -LogName $Logname -Level 'Info'
        
        foreach ($IPaddress in $IPHashtable[$HashEndpoint]) {
            Write-Host "  Testing IP: $IPaddress" -ForegroundColor White
            Write-Log -String "Checking IP Address: $IPaddress for $HashEndpoint" -Name $Logname
            
            # Enhanced TCP connection test with proper resource management
            $TCPClient = $null
            $PortStatus = "Closed"
            $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            
            try {
                $TCPClient = New-Object System.Net.Sockets.TcpClient
                $ConnectTask = $TCPClient.ConnectAsync($IPaddress, $Port)
                $PortCheck = $ConnectTask.Wait($Timeout)
                $Stopwatch.Stop()
                
                if ($PortCheck -and $TCPClient.Connected) {
                    $PortStatus = "Open"
                    Write-Host "    [SYSTEM] Port $Port OPEN for $IPaddress" -ForegroundColor Green
                    Write-LogEx -Message "  [+] $HashEndpoint ($IPaddress) - Port $Port Open" -LogName $Logname -Level 'Success'
                    Write-Log -String "Port $Port for $HashEndpoint IP Address $IPaddress is Open" -Name $Logname
                    Add-SystemPortResult -Endpoint $HashEndpoint -IPAddress $IPaddress -Port $Port -Status 'Open' -ElapsedMs $Stopwatch.ElapsedMilliseconds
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
                    Write-Host "    [SYSTEM] Port $Port CLOSED/TIMEOUT for $IPaddress" -ForegroundColor Red
                    Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Port $Port Closed/Timeout" -LogName $Logname -Level 'Failure'
                    Write-Log -String "Connection timeout for $HashEndpoint IP Address: $IPaddress" -Name $Logname -OutHost
                    $Script:ConnectionResults.PortClosed++
                    Add-SystemPortResult -Endpoint $HashEndpoint -IPAddress $IPaddress -Port $Port -Status $FailStatus -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $FailDetail
                }
            }
            catch [System.TimeoutException] {
                $Stopwatch.Stop()
                Write-Host "    [SYSTEM] Connection TIMEOUT for $IPaddress" -ForegroundColor Red
                Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Connection timeout" -LogName $Logname -Level 'Failure'
                Write-Log -String "Timed out attempting to connect to $HashEndpoint IP Address $IPaddress" -Name $Logname -OutHost
                $Script:ConnectionResults.PortClosed++
                Add-SystemPortResult -Endpoint $HashEndpoint -IPAddress $IPaddress -Port $Port -Status 'Timeout' -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $_.Exception.Message
            }
            catch {
                $Stopwatch.Stop()
                Write-Host "    [SYSTEM] Connection ERROR for $IPaddress : $($_.Exception.Message)" -ForegroundColor Red
                Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Connection error: $($_.Exception.Message)" -LogName $Logname -Level 'Failure'
                Write-Log -String "Connection error for $HashEndpoint IP Address $IPaddress : $($_.Exception.Message)" -Name $Logname -OutHost
                $Script:ConnectionResults.Failed++
                $InnerMessage = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
                Add-SystemPortResult -Endpoint $HashEndpoint -IPAddress $IPaddress -Port $Port -Status 'Error' -ElapsedMs $Stopwatch.ElapsedMilliseconds -Detail $InnerMessage
            }
            finally {
                # Proper resource cleanup
                if ($TCPClient) { 
                    try { $TCPClient.Close() } catch { }
                    try { $TCPClient.Dispose() } catch { }
                }
            }
            
            # If port is open, test TLS protocols
            if ($PortStatus -eq 'Open') {
                foreach ($Protocol in $ProtocolArray) {
                    Write-Host "    Testing TLS $Protocol..." -ForegroundColor Gray
                    $TLSResult = Test-TLSConnection -Endpoint $HashEndpoint -IPAddress $IPaddress -Port $Port -Protocol $Protocol -LogName $Logname
                    if (-not $TLSResult) {
                        $Script:ConnectionResults.Failed++
                    }
                }
            }
            else {
                # Track closed ports for summary
                Write-Log -String "Skipping TLS diagnostics for $IPAddress as destination port is closed or unreachable" -Name $Logname
                
                if (-not $Portsclosed.ContainsKey($HashEndpoint)) {
                    $Portsclosed[$HashEndpoint] = @()
                }
                $Portsclosed[$HashEndpoint] += $IPaddress
            }
        }
    }
    
    # Probe AD FS specific paths (only when the tenant is federated to AD FS)
    Test-AdfsFederationEndpoints

    # Generate comprehensive summary
    Show-ConnectivitySummary
}

# Builds the end-of-run summary report as colored lines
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
    Add-SummaryLine -Text '                    CONNECTIVITY ANALYSIS SUMMARY - SYSTEM CONTEXT' -Color 'Cyan'
    Add-SummaryLine -Text $Divider -Color 'Cyan'

    $Duration = (Get-Date) - $Script:ScriptStartTime
    $Identity = try { [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { 'Unknown' }

    Add-SummaryLine -Text ("Generated       : {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Add-SummaryLine -Text ("Duration        : {0:hh\:mm\:ss}" -f $Duration)
    Add-SummaryLine -Text ("Computer        : {0}" -f $env:COMPUTERNAME)
    Add-SummaryLine -Text ("Run as          : {0}" -f $Identity)
    Add-SummaryLine -Text ("Log file        : {0}" -f (Join-Path $Script:ScriptDirectory $Logname))

    if ($Script:ProxyConfig.Enabled) {
        Add-SummaryLine -Text ("Proxy           : {0} (system default credentials)" -f $Script:ProxyConfig.Server) -Color 'Yellow'
    }
    elseif ($Script:ProxyConfig.AutoConfigURL) {
        Add-SummaryLine -Text ("Proxy           : PAC {0} (system default credentials)" -f $Script:ProxyConfig.AutoConfigURL) -Color 'Yellow'
    }
    else {
        Add-SummaryLine -Text 'Proxy           : None detected (direct connection)'
    }

    # ---------------- Aggregates ----------------
    $OpenPorts = @($Script:PortResults | Where-Object { $_.Status -eq 'Open' })
    $FailedPorts = @($Script:PortResults | Where-Object { $_.Status -ne 'Open' })
    $TimedOut = @($FailedPorts | Where-Object { $_.Status -eq 'Timeout' })
    $Refused = @($FailedPorts | Where-Object { $_.Status -eq 'Closed' })
    $PortErrors = @($FailedPorts | Where-Object { $_.Status -eq 'Error' })

    $TLSSuccess = @($Script:TLSResults | Where-Object { $_.Supported })
    $TLSFailed = @($Script:TLSResults | Where-Object { -not $_.Supported })
    $InspectedResults = @($Script:TLSResults | Where-Object { $_.SSLInspectionDetected })

    $TLSSuccessKeys = @{}
    foreach ($Item in $TLSSuccess) { $TLSSuccessKeys["$($Item.Hostname)|$($Item.IPAddress)"] = $true }

    $InspectedEndpointCount = @($InspectedResults | Group-Object Hostname, IPAddress).Count

    $TestedHosts = @($Script:PortResults | Select-Object -ExpandProperty Hostname -Unique)

    Add-SummaryLine
    Add-SummaryLine -Text '--- OVERALL RESULTS ---' -Color 'White'
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Hostnames tested', $TestedHosts.Count)
    Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Host/IP pairs tested', $Script:PortResults.Count)
    Add-SummaryLine -Text ("{0,-30}: {1}" -f '  Port 443 reachable', $OpenPorts.Count) -Color $(if ($OpenPorts.Count -gt 0) { 'Green' } else { 'Red' })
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
        Add-SummaryLine -Text '  None - no endpoint completed a TLS handshake from SYSTEM context.' -Color 'Red'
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
        Add-SummaryLine -Text '  None - port 443 was reachable on every IP address tested.' -Color 'Green'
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

    # ---------------- AD FS federation endpoints ----------------
    if ($Script:FederationInfo) {
        Add-SummaryLine
        Add-SummaryLine -Text '--- FEDERATION (IDENTITY PROVIDER) ---' -Color 'White'
        Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Federation host', $Script:FederationInfo.Hostname)
        Add-SummaryLine -Text ("{0,-30}: {1}" -f 'Identity provider type', $(if ($Script:FederationInfo.IsAdfs) { 'AD FS' } else { 'Third-party (non-AD FS)' }))

        if (-not $Script:FederationInfo.IsAdfs) {
            Add-SummaryLine -Text '  AD FS path probes skipped - endpoint paths differ per identity provider.' -Color 'Gray'
            Add-SummaryLine -Text '  The federation host itself was still tested for TCP and TLS above.' -Color 'Gray'
        }
        elseif ($Script:FederationResults.Count -gt 0) {
            Add-SummaryLine
            Add-SummaryLine -Text '--- AD FS ENDPOINT PROBES (SYSTEM CONTEXT) ---' -Color 'White'

            $FedRows = $Script:FederationResults | ForEach-Object {
                [PSCustomObject][ordered]@{
                    Path    = $_.Path
                    Purpose = $_.Description
                    HTTP    = if ($null -ne $_.StatusCode) { $_.StatusCode } else { '-' }
                    Result  = $_.Status
                    Detail  = Get-TruncatedText -Text $_.Detail -MaxLength 50
                }
            }

            Add-SummaryTable -Rows $FedRows

            $FedProblems = @($Script:FederationResults | Where-Object { $_.Status -ne 'Published' })
            if ($FedProblems.Count -eq 0) {
                Add-SummaryLine -Text '  All AD FS endpoints responded as expected from SYSTEM context.' -Color 'Green'
            }
            else {
                Add-SummaryLine -Text '  Note: SOAP endpoints reject a plain GET, so 400/405/415/500 means published and healthy.' -Color 'Gray'
                Add-SummaryLine -Text '        windowstransport answering 401 is expected - it proves the endpoint is published.' -Color 'Gray'

                if (@($FedProblems | Where-Object { $_.Status -eq 'Proxy auth required' }).Count -gt 0) {
                    Add-SummaryLine -Text '  [!] The proxy returned 407 to the machine account. An authenticated proxy that works' -Color 'Yellow'
                    Add-SummaryLine -Text '      for users often rejects SYSTEM, which breaks device registration specifically.' -Color 'Yellow'
                }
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
        $Reason = if ($ReachableIPs.Count -eq 0) { 'All IPs unreachable' } else { 'Some IPs unreachable' }
        [void]$ProblemHosts.Add([PSCustomObject][ordered]@{ Hostname = $Name; Issue = $Reason })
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
        Add-SummaryLine -Text '  None - all endpoints connected and negotiated TLS successfully from SYSTEM context.' -Color 'Green'
    }
    else {
        Add-SummaryLine -Text '--- ENDPOINTS REQUIRING ATTENTION ---' -Color 'Red'
        Add-SummaryTable -Rows ($ProblemHosts | Sort-Object Hostname, Issue -Unique)
    }

    # ---------------- Scenario caveats ----------------
    $PasskeyEndpointPlatforms = [ordered]@{
        'cable.ua5v.com'                        = 'Android'
        'cable.auth.com'                        = 'iOS'
        'app-site-association.cdn-apple.com'    = 'iOS'
        'app-site-association.networking.apple' = 'iOS'
    }
    foreach ($PKEndpoint in $PasskeyEndpointPlatforms.Keys) {
        $PKFailed = @($FailedPorts | Where-Object { $_.Hostname -eq $PKEndpoint })
        if ($PKFailed.Count -gt 0) {
            $Platform = $PasskeyEndpointPlatforms[$PKEndpoint]
            Add-SummaryLine
            Add-SummaryLine -Text "[CAVEAT] $PKEndpoint is blocked or unreachable from SYSTEM context." -Color 'Yellow'
            Add-SummaryLine -Text '         Cross-device passkey (caBLE / FIDO2 hybrid transport) registration/sign-in from' -Color 'Yellow'
            Add-SummaryLine -Text "         $Platform devices will NOT work until this endpoint is reachable over TCP 443." -Color 'Yellow'
            Add-SummaryLine -Text "         Allow outbound HTTPS to $PKEndpoint (and bypass SSL/TLS inspection for it)." -Color 'Yellow'
        }
    }

    # ---------------- Analysis notes ----------------
    Add-SummaryLine
    Add-SummaryLine -Text 'ANALYSIS NOTES:' -Color 'Yellow'
    Add-SummaryLine -Text '  - Compare these SYSTEM context results with the user context results.' -Color 'White'
    Add-SummaryLine -Text '  - Differences may indicate proxy, certificate, or network policy variations.' -Color 'White'
    Add-SummaryLine -Text '  - SYSTEM context may have different certificate stores or network access.' -Color 'White'

    Add-SummaryLine
    Add-SummaryLine -Text $Divider -Color 'Cyan'
    Add-SummaryLine -Text 'Full per-endpoint detail remains in the log file listed above.' -Color 'Cyan'
    Add-SummaryLine -Text $Divider -Color 'Cyan'
    Add-SummaryLine

    return $Content
}

# Enhanced summary display with better formatting and insights
function Show-ConnectivitySummary {
    [CmdletBinding()]
    param()

    try {
        $Content = Get-ConnectivitySummaryContent

        # Write raw lines so table alignment is preserved in the log file
        try {
            $LogFilePath = Join-Path $Script:ScriptDirectory $Logname
            ($Content | ForEach-Object { $_.Text }) | Out-File -FilePath $LogFilePath -Append -Confirm:$false -ErrorAction Stop
        }
        catch {
            Write-Warning "Failed to write summary to log file: $($_.Exception.Message)"
        }

        foreach ($Line in $Content) {
            Write-Host $Line.Text -ForegroundColor $Line.Color
        }
    }
    catch {
        Write-Host "Unable to build connectivity summary: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogEx -Message "Unable to build connectivity summary: $($_.Exception.Message)" -LogName $Logname -Level 'Warning'
    }
}

# Main execution with proper error handling
function Main {
    try {
        if (-not (Initialize-Script)) {
            Write-Host "SYSTEM context script initialization failed. Exiting." -ForegroundColor Red
            exit 1
        }
        
        Test-Connectivity
        
        Write-Host ""
        Write-Host "SYSTEM context script execution completed successfully" -ForegroundColor Green
        Write-LogEx -Message "Script execution completed successfully" -LogName $Logname -Level 'Success'
    }
    catch {
        Write-Host ""
        Write-Host "CRITICAL ERROR in SYSTEM context analysis:" -ForegroundColor Red
        Write-Host "$($_.Exception.Message)" -ForegroundColor Red
        Write-LogEx -Message "Critical error in SYSTEM context analysis: $($_.Exception.Message)" -LogName $Logname -Level 'Error'
        Write-Log -String "Critical error: $($_.Exception.Message)" -Name $Logname -OutHost
        Write-Log -String "Stack trace: $($_.ScriptStackTrace)" -Name $Logname -OutHost
        exit 1
    }
    finally {
        # Cleanup any remaining resources
        [System.GC]::Collect()
        [System.GC]::WaitForPendingFinalizers()
    }
}

# Execute main function
Main