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
            "Let's Encrypt", "Amazon", "GoDaddy", "Symantec", "VeriSign", "Thawte"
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
            
            try {
                $TCPClient = New-Object System.Net.Sockets.TcpClient
                $ConnectTask = $TCPClient.ConnectAsync($IPaddress, $Port)
                $PortCheck = $ConnectTask.Wait($Timeout)
                
                if ($PortCheck -and $TCPClient.Connected) {
                    $PortStatus = "Open"
                    Write-Host "    [SYSTEM] Port $Port OPEN for $IPaddress" -ForegroundColor Green
                    Write-LogEx -Message "  [+] $HashEndpoint ($IPaddress) - Port $Port Open" -LogName $Logname -Level 'Success'
                    Write-Log -String "Port $Port for $HashEndpoint IP Address $IPaddress is Open" -Name $Logname
                }
                else {
                    Write-Host "    [SYSTEM] Port $Port CLOSED/TIMEOUT for $IPaddress" -ForegroundColor Red
                    Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Port $Port Closed/Timeout" -LogName $Logname -Level 'Failure'
                    Write-Log -String "Connection timeout for $HashEndpoint IP Address: $IPaddress" -Name $Logname -OutHost
                    $Script:ConnectionResults.PortClosed++
                }
            }
            catch [System.TimeoutException] {
                Write-Host "    [SYSTEM] Connection TIMEOUT for $IPaddress" -ForegroundColor Red
                Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Connection timeout" -LogName $Logname -Level 'Failure'
                Write-Log -String "Timed out attempting to connect to $HashEndpoint IP Address $IPaddress" -Name $Logname -OutHost
                $Script:ConnectionResults.PortClosed++
            }
            catch {
                Write-Host "    [SYSTEM] Connection ERROR for $IPaddress : $($_.Exception.Message)" -ForegroundColor Red
                Write-LogEx -Message "  [-] $HashEndpoint ($IPaddress) - Connection error: $($_.Exception.Message)" -LogName $Logname -Level 'Failure'
                Write-Log -String "Connection error for $HashEndpoint IP Address $IPaddress : $($_.Exception.Message)" -Name $Logname -OutHost
                $Script:ConnectionResults.Failed++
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
    
    # Generate comprehensive summary
    Show-ConnectivitySummary
}

# Enhanced summary display with better formatting and insights
function Show-ConnectivitySummary {
    Write-Host ""
    Write-Host "============================================" -ForegroundColor Cyan
    Write-Host "SYSTEM Context Connectivity Summary" -ForegroundColor Cyan
    Write-Host "============================================" -ForegroundColor Cyan
    
    # Proxy configuration summary
    Write-Host ""
    Write-Host "Proxy Configuration (SYSTEM Context):" -ForegroundColor Yellow
    if ($Script:ProxyConfig.Enabled) {
        Write-Host "  Proxy Server: $($Script:ProxyConfig.Server)" -ForegroundColor Green
        Write-Host "  Authentication: System Default Credentials" -ForegroundColor Green
        Write-LogEx -Message "SYSTEM proxy configuration: Server=$($Script:ProxyConfig.Server), Auth=SystemDefault" -LogName $Logname -Level 'Info'
    } elseif ($Script:ProxyConfig.AutoConfigURL) {
        Write-Host "  Auto-Config URL: $($Script:ProxyConfig.AutoConfigURL)" -ForegroundColor Green
        Write-Host "  Authentication: System Default Credentials" -ForegroundColor Green
        Write-LogEx -Message "SYSTEM proxy configuration: AutoConfigURL=$($Script:ProxyConfig.AutoConfigURL), Auth=SystemDefault" -LogName $Logname -Level 'Info'
    } else {
        Write-Host "  No proxy detected - Direct connection" -ForegroundColor Gray
        Write-LogEx -Message "SYSTEM proxy configuration: Direct connection (no proxy)" -LogName $Logname -Level 'Info'
    }
    
    # Connection statistics with clear visual formatting
    Write-Host ""
    Write-Host "Connection Statistics:" -ForegroundColor Yellow
    Write-Host "Successful connections: $($Script:ConnectionResults.Successful)" -ForegroundColor Green
    Write-Host "Failed connections: $($Script:ConnectionResults.Failed)" -ForegroundColor $(if ($Script:ConnectionResults.Failed -gt 0) { 'Red' } else { 'Green' })
    Write-Host "Ports closed/unreachable: $($Script:ConnectionResults.PortClosed)" -ForegroundColor $(if ($Script:ConnectionResults.PortClosed -gt 0) { 'Yellow' } else { 'Green' })
    Write-Host "TLS failures: $($Script:ConnectionResults.TLSFailures)" -ForegroundColor $(if ($Script:ConnectionResults.TLSFailures -gt 0) { 'Red' } else { 'Green' })
    
    # Log summary to file
    Write-Log -String "SYSTEM Context Connectivity Summary:" -Name $Logname -OutHost
    Write-Log -String "- Successful connections: $($Script:ConnectionResults.Successful)" -Name $Logname -OutHost
    Write-Log -String "- Failed connections: $($Script:ConnectionResults.Failed)" -Name $Logname -OutHost
    Write-Log -String "- Ports closed: $($Script:ConnectionResults.PortClosed)" -Name $Logname -OutHost
    Write-Log -String "- TLS failures: $($Script:ConnectionResults.TLSFailures)" -Name $Logname -OutHost
    
    # Detailed failure information
    if ($Portsclosed.Keys.Count -gt 0) {
        Write-Host ""
        Write-Host "Endpoints with connectivity issues:" -ForegroundColor Yellow
        foreach ($Endpoint in $Portsclosed.Keys) {
            $FailedIPs = $Portsclosed[$Endpoint]
            Write-Host "  [-] $Endpoint ($($FailedIPs.Count) IPs failed)" -ForegroundColor Red
            
            # Log detailed IP information
            Write-Log -String "${Endpoint} - Port 443 closed/unreachable for IPs:" -Name $Logname -OutHost
            foreach ($IP in $FailedIPs) {
                Write-Host "      $IP" -ForegroundColor Red
                Write-Log -String "  IP: $IP" -Name $Logname -OutHost
            }
        }
    }
    else {
        Write-Host ""
        Write-Host "All endpoints successfully tested from SYSTEM context!" -ForegroundColor Green
    }
    
    # Context comparison note
    Write-Host ""
    Write-Host "ANALYSIS NOTES:" -ForegroundColor Yellow
    Write-Host "- Compare these SYSTEM context results with user context results" -ForegroundColor White
    Write-Host "- Differences may indicate proxy, certificate, or network policy variations" -ForegroundColor White
    Write-Host "- SYSTEM context may have different certificate stores or network access" -ForegroundColor White
    
    Write-Log -String "SYSTEM context connectivity analysis completed" -Name $Logname -OutHost
    Write-Host ""
    Write-Host "SYSTEM context analysis completed successfully" -ForegroundColor Green
    Write-Host "============================================" -ForegroundColor Cyan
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