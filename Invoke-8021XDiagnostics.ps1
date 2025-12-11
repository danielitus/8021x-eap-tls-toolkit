<#
.SYNOPSIS
    Comprehensive 802.1X EAP-TLS Diagnostics Tool for Windows 10/11

.DESCRIPTION
    All-in-one diagnostic script for troubleshooting 802.1X certificate-based
    authentication failures with Cisco ISE. Consolidates certificate verification,
    802.1X configuration audit, event log analysis, and ISE correlation into a
    single tool.

.PARAMETER Action
    The diagnostic action to perform:
    - FullDiagnostic    : Run complete diagnostic suite (default)
    - CertCheck         : Check certificates only
    - ConfigAudit       : Audit 802.1X configuration only
    - EventAnalysis     : Analyze event logs only
    - QuickTriage       : Fast triage with key indicators
    - ExportForISE      : Export data for ISE team correlation
    - MonitorMode       : Continuous monitoring for auth failures
    - CertExpiration    : Check for expiring certificates
    - NetworkCapture    : Start/stop network capture
    - PreISECheck       : Diagnose why ISE sees no EAP/certificate (supplicant not sending)

.PARAMETER Interface
    Network interface name (e.g., "Ethernet", "Wi-Fi"). Auto-detected if not specified.

.PARAMETER Thumbprint
    Specific certificate thumbprint to analyze. Auto-detected if not specified.

.PARAMETER Hours
    Number of hours to look back in event logs (default: 24)

.PARAMETER OutputPath
    Directory for output files (default: C:\Temp\8021X-Diagnostics)

.PARAMETER ExpirationWarningDays
    Days before expiration to trigger warning (default: 30)

.PARAMETER MonitorInterval
    Seconds between checks in monitor mode (default: 60)

.EXAMPLE
    .\Invoke-8021XDiagnostics.ps1
    Runs full diagnostic with auto-detection

.EXAMPLE
    .\Invoke-8021XDiagnostics.ps1 -Action QuickTriage
    Runs quick triage for fast issue identification

.EXAMPLE
    .\Invoke-8021XDiagnostics.ps1 -Action ExportForISE -OutputPath C:\Support
    Exports all correlation data for ISE team

.EXAMPLE
    .\Invoke-8021XDiagnostics.ps1 -Action MonitorMode -MonitorInterval 30
    Starts continuous monitoring, checking every 30 seconds

.EXAMPLE
    .\Invoke-8021XDiagnostics.ps1 -Action PreISECheck
    Diagnoses why ISE shows no EAP/certificate data (supplicant not sending)

.NOTES
    Author: Network Security Team
    Version: 1.0
    Requires: Windows 10/11, PowerShell 5.1+, Administrator privileges
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('FullDiagnostic', 'CertCheck', 'ConfigAudit', 'EventAnalysis',
                 'QuickTriage', 'ExportForISE', 'MonitorMode', 'CertExpiration',
                 'NetworkCapture', 'PreISECheck')]
    [string]$Action = 'FullDiagnostic',

    [Parameter()]
    [string]$Interface,

    [Parameter()]
    [string]$Thumbprint,

    [Parameter()]
    [int]$Hours = 24,

    [Parameter()]
    [string]$OutputPath = "C:\Temp\8021X-Diagnostics",

    [Parameter()]
    [int]$ExpirationWarningDays = 30,

    [Parameter()]
    [int]$MonitorInterval = 60,

    [Parameter()]
    [switch]$StopCapture
)

#Requires -RunAsAdministrator

# ============================================================================
# CONFIGURATION AND CONSTANTS
# ============================================================================

$Script:Config = @{
    Version = "1.0.0"
    ClientAuthOID = "1.3.6.1.5.5.7.3.2"
    ServerAuthOID = "1.3.6.1.5.5.7.3.1"

    EventLogs = @{
        WiredAutoConfig = 'Microsoft-Windows-Wired-AutoConfig/Operational'
        WLANAutoConfig  = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
        EapHost         = 'Microsoft-Windows-EapHost/Operational'
        CAPI2           = 'Microsoft-Windows-CAPI2/Operational'
    }

    CriticalEventIds = @{
        WiredSuccess     = @(15504)
        WiredFailure     = @(15506, 15507, 15508)
        WiredCertSelect  = @(15510)
        WLANSuccess      = @(11001)
        WLANFailure      = @(11002, 11004)
        EapCredential    = @(2100)
        EapComplete      = @(2003)
    }

    Colors = @{
        Success = 'Green'
        Warning = 'Yellow'
        Error   = 'Red'
        Info    = 'Cyan'
        Header  = 'Magenta'
    }
}

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

function Write-Header {
    param([string]$Text)
    $line = "=" * 70
    Write-Host "`n$line" -ForegroundColor $Script:Config.Colors.Header
    Write-Host "  $Text" -ForegroundColor $Script:Config.Colors.Header
    Write-Host "$line" -ForegroundColor $Script:Config.Colors.Header
}

function Write-SubHeader {
    param([string]$Text)
    Write-Host "`n--- $Text ---" -ForegroundColor $Script:Config.Colors.Info
}

function Write-Status {
    param(
        [string]$Check,
        [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')]
        [string]$Status,
        [string]$Detail
    )

    $color = switch ($Status) {
        'PASS' { $Script:Config.Colors.Success }
        'FAIL' { $Script:Config.Colors.Error }
        'WARN' { $Script:Config.Colors.Warning }
        'INFO' { $Script:Config.Colors.Info }
    }

    $statusText = "[$Status]".PadRight(6)
    Write-Host "  $statusText " -ForegroundColor $color -NoNewline
    Write-Host "$Check" -NoNewline
    if ($Detail) {
        Write-Host " - $Detail" -ForegroundColor Gray
    } else {
        Write-Host ""
    }
}

function Initialize-OutputDirectory {
    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    $Script:SessionPath = Join-Path $OutputPath "Session_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    New-Item -ItemType Directory -Path $Script:SessionPath -Force | Out-Null
    return $Script:SessionPath
}

function Convert-ToISESerialFormat {
    param([string]$WindowsSerial)
    return ($WindowsSerial -replace '(.{2})', '$1:').TrimEnd(':').ToLower()
}

function Get-8021XInterfaces {
    $interfaces = @()

    # Check wired interfaces
    try {
        $wiredProfiles = netsh lan show profiles 2>$null
        if ($wiredProfiles -notmatch "is not running") {
            $interfaces += [PSCustomObject]@{
                Type = 'Wired'
                Name = 'Ethernet'
                ServiceStatus = (Get-Service dot3svc -ErrorAction SilentlyContinue).Status
            }
        }
    } catch {}

    # Check wireless interfaces
    try {
        $wlanOutput = netsh wlan show interfaces 2>$null
        if ($wlanOutput -and $wlanOutput -notmatch "No wireless") {
            $wlanMatches = [regex]::Matches($wlanOutput, 'Name\s+:\s+(.+)')
            foreach ($match in $wlanMatches) {
                $interfaces += [PSCustomObject]@{
                    Type = 'Wireless'
                    Name = $match.Groups[1].Value.Trim()
                    ServiceStatus = (Get-Service wlansvc -ErrorAction SilentlyContinue).Status
                }
            }
        }
    } catch {}

    return $interfaces
}

# ============================================================================
# CERTIFICATE FUNCTIONS
# ============================================================================

function Get-8021XCertificates {
    param(
        [ValidateSet('LocalMachine', 'CurrentUser', 'Both')]
        [string]$StoreLocation = 'Both'
    )

    $results = @()
    $stores = @()

    if ($StoreLocation -eq 'Both' -or $StoreLocation -eq 'LocalMachine') {
        $stores += @{ Location = 'LocalMachine'; Path = 'Cert:\LocalMachine\My' }
    }
    if ($StoreLocation -eq 'Both' -or $StoreLocation -eq 'CurrentUser') {
        $stores += @{ Location = 'CurrentUser'; Path = 'Cert:\CurrentUser\My' }
    }

    foreach ($store in $stores) {
        $certs = Get-ChildItem -Path $store.Path -ErrorAction SilentlyContinue

        foreach ($cert in $certs) {
            # Check if certificate has Client Authentication EKU
            $hasClientAuth = $cert.EnhancedKeyUsageList |
                Where-Object { $_.ObjectId -eq $Script:Config.ClientAuthOID }

            if ($hasClientAuth) {
                $san = ($cert.Extensions |
                    Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }).Format(1)

                $results += [PSCustomObject]@{
                    StoreLocation   = $store.Location
                    Subject         = $cert.Subject
                    Thumbprint      = $cert.Thumbprint
                    SerialNumber    = $cert.SerialNumber
                    ISESerialFormat = Convert-ToISESerialFormat $cert.SerialNumber
                    Issuer          = $cert.Issuer
                    NotBefore       = $cert.NotBefore
                    NotAfter        = $cert.NotAfter
                    DaysRemaining   = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
                    HasPrivateKey   = $cert.HasPrivateKey
                    SAN             = $san
                    EKU             = ($cert.EnhancedKeyUsageList |
                                        ForEach-Object { $_.FriendlyName }) -join "; "
                    Certificate     = $cert
                }
            }
        }
    }

    return $results
}

function Test-CertificateChain {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag

    $isValid = $chain.Build($Certificate)

    $chainInfo = @{
        IsValid = $isValid
        ChainElements = @()
        ChainStatus = @()
    }

    foreach ($element in $chain.ChainElements) {
        $chainInfo.ChainElements += [PSCustomObject]@{
            Subject = $element.Certificate.Subject
            Issuer  = $element.Certificate.Issuer
            Status  = if ($element.ChainElementStatus) {
                        $element.ChainElementStatus.StatusInformation -join "; "
                      } else { "OK" }
        }
    }

    foreach ($status in $chain.ChainStatus) {
        $chainInfo.ChainStatus += $status.StatusInformation
    }

    $chain.Dispose()
    return $chainInfo
}

function Test-PrivateKeyAccess {
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $result = @{
        HasPrivateKey = $Certificate.HasPrivateKey
        CanAccess = $false
        KeyType = "Unknown"
        KeySize = 0
        Error = $null
    }

    if (-not $Certificate.HasPrivateKey) {
        $result.Error = "No private key associated with certificate"
        return $result
    }

    # Try RSA key access
    try {
        $rsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($rsaKey) {
            $result.CanAccess = $true
            $result.KeyType = "RSA"
            $result.KeySize = $rsaKey.KeySize
            return $result
        }
    } catch {
        # Not RSA or access denied
    }

    # Try ECDSA key access
    try {
        $ecdsaKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
        if ($ecdsaKey) {
            $result.CanAccess = $true
            $result.KeyType = "ECDSA"
            $result.KeySize = $ecdsaKey.KeySize
            return $result
        }
    } catch {
        # Not ECDSA or access denied
    }

    # Try legacy CSP access
    try {
        if ($Certificate.PrivateKey) {
            $result.CanAccess = $true
            $result.KeyType = "Legacy CSP"
            $result.KeySize = $Certificate.PrivateKey.KeySize
            return $result
        }
    } catch {
        $result.Error = $_.Exception.Message
    }

    return $result
}

function Invoke-CertificateCheck {
    param([string]$SpecificThumbprint)

    Write-Header "CERTIFICATE ANALYSIS"

    # Get all 802.1X capable certificates
    $certs = Get-8021XCertificates -StoreLocation 'Both'

    if (-not $certs) {
        Write-Status -Check "802.1X Certificates Found" -Status "FAIL" -Detail "No certificates with Client Authentication EKU found"
        return $null
    }

    Write-Status -Check "802.1X Certificates Found" -Status "PASS" -Detail "$($certs.Count) certificate(s) with Client Auth EKU"

    # If specific thumbprint provided, filter to that
    if ($SpecificThumbprint) {
        $certs = $certs | Where-Object { $_.Thumbprint -eq $SpecificThumbprint }
        if (-not $certs) {
            Write-Status -Check "Specified Certificate" -Status "FAIL" -Detail "Thumbprint not found: $SpecificThumbprint"
            return $null
        }
    }

    $allResults = @()

    foreach ($certInfo in $certs) {
        Write-SubHeader "Certificate: $($certInfo.Subject)"

        $certResult = [ordered]@{
            Subject = $certInfo.Subject
            Thumbprint = $certInfo.Thumbprint
            SerialNumber = $certInfo.SerialNumber
            ISESerial = $certInfo.ISESerialFormat
            StoreLocation = $certInfo.StoreLocation
            Checks = @{}
        }

        # Check 1: Validity Period
        $now = Get-Date
        if ($certInfo.NotBefore -le $now -and $certInfo.NotAfter -ge $now) {
            Write-Status -Check "Validity Period" -Status "PASS" -Detail "Valid until $($certInfo.NotAfter.ToString('yyyy-MM-dd'))"
            $certResult.Checks['Validity'] = 'PASS'
        } else {
            Write-Status -Check "Validity Period" -Status "FAIL" -Detail "Certificate not within valid date range"
            $certResult.Checks['Validity'] = 'FAIL'
        }

        # Check 2: Expiration Warning
        if ($certInfo.DaysRemaining -lt 0) {
            Write-Status -Check "Expiration" -Status "FAIL" -Detail "EXPIRED $([Math]::Abs($certInfo.DaysRemaining)) days ago"
            $certResult.Checks['Expiration'] = 'FAIL'
        } elseif ($certInfo.DaysRemaining -le $ExpirationWarningDays) {
            Write-Status -Check "Expiration" -Status "WARN" -Detail "$($certInfo.DaysRemaining) days remaining"
            $certResult.Checks['Expiration'] = 'WARN'
        } else {
            Write-Status -Check "Expiration" -Status "PASS" -Detail "$($certInfo.DaysRemaining) days remaining"
            $certResult.Checks['Expiration'] = 'PASS'
        }

        # Check 3: Private Key
        $pkTest = Test-PrivateKeyAccess -Certificate $certInfo.Certificate
        if ($pkTest.CanAccess) {
            Write-Status -Check "Private Key Access" -Status "PASS" -Detail "$($pkTest.KeyType) $($pkTest.KeySize)-bit"
            $certResult.Checks['PrivateKey'] = 'PASS'
        } elseif ($pkTest.HasPrivateKey) {
            Write-Status -Check "Private Key Access" -Status "FAIL" -Detail "Key exists but cannot access: $($pkTest.Error)"
            $certResult.Checks['PrivateKey'] = 'FAIL'
        } else {
            Write-Status -Check "Private Key Access" -Status "FAIL" -Detail "No private key associated"
            $certResult.Checks['PrivateKey'] = 'FAIL'
        }

        # Check 4: Client Authentication EKU
        Write-Status -Check "Client Auth EKU" -Status "PASS" -Detail "OID 1.3.6.1.5.5.7.3.2 present"
        $certResult.Checks['ClientAuthEKU'] = 'PASS'

        # Check 5: Certificate Chain
        $chainTest = Test-CertificateChain -Certificate $certInfo.Certificate
        if ($chainTest.IsValid) {
            Write-Status -Check "Certificate Chain" -Status "PASS" -Detail "$($chainTest.ChainElements.Count) certificates in chain"
            $certResult.Checks['Chain'] = 'PASS'
        } else {
            $chainErrors = $chainTest.ChainStatus -join "; "
            Write-Status -Check "Certificate Chain" -Status "FAIL" -Detail $chainErrors
            $certResult.Checks['Chain'] = 'FAIL'
        }
        $certResult['ChainDetails'] = $chainTest

        # Check 6: Subject Alternative Name
        if ($certInfo.SAN) {
            Write-Status -Check "Subject Alt Name" -Status "PASS" -Detail $certInfo.SAN.Trim()
            $certResult.Checks['SAN'] = 'PASS'
        } else {
            Write-Status -Check "Subject Alt Name" -Status "WARN" -Detail "No SAN extension (may cause ISE policy issues)"
            $certResult.Checks['SAN'] = 'WARN'
        }

        # Display ISE correlation info
        Write-Host ""
        Write-Host "  ISE Correlation Values:" -ForegroundColor $Script:Config.Colors.Info
        Write-Host "    Serial (ISE format): $($certInfo.ISESerialFormat)" -ForegroundColor Gray
        Write-Host "    Thumbprint: $($certInfo.Thumbprint)" -ForegroundColor Gray
        Write-Host "    Issuer: $($certInfo.Issuer)" -ForegroundColor Gray

        $allResults += [PSCustomObject]$certResult
    }

    return $allResults
}

# ============================================================================
# 802.1X CONFIGURATION FUNCTIONS
# ============================================================================

function Get-WiredProfile {
    param([string]$InterfaceName = "Ethernet")

    $result = @{
        Exists = $false
        Enabled = $false
        EAPType = $null
        ProfileName = $null
        RawOutput = $null
        XMLConfig = $null
    }

    # Check if wired autoconfig service is running
    $dot3svc = Get-Service dot3svc -ErrorAction SilentlyContinue
    if (-not $dot3svc -or $dot3svc.Status -ne 'Running') {
        $result.RawOutput = "Wired AutoConfig service (dot3svc) is not running"
        return $result
    }

    # Get profile info
    $profileOutput = netsh lan show profile interface="$InterfaceName" 2>&1
    $result.RawOutput = $profileOutput | Out-String

    if ($profileOutput -match "Profile\s+:\s+(.+)") {
        $result.ProfileName = $Matches[1].Trim()
        $result.Exists = $true
    }

    if ($profileOutput -match "802\.1X\s+:\s+Enabled") {
        $result.Enabled = $true
    }

    if ($profileOutput -match "EAP Type\s+:\s+(.+)") {
        $result.EAPType = $Matches[1].Trim()
    }

    # Try to export and parse XML
    $tempDir = Join-Path $env:TEMP "8021x_profile_$(Get-Random)"
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $exportResult = netsh lan export profile folder="$tempDir" interface="$InterfaceName" 2>&1
        $xmlFiles = Get-ChildItem -Path $tempDir -Filter "*.xml" -ErrorAction SilentlyContinue

        if ($xmlFiles) {
            $result.XMLConfig = [xml](Get-Content $xmlFiles[0].FullName)
        }
    } catch {
        # XML export failed, continue without it
    } finally {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    return $result
}

function Get-WirelessProfile {
    param([string]$ProfileName)

    $result = @{
        Exists = $false
        SSID = $null
        Authentication = $null
        EAPType = $null
        RawOutput = $null
        XMLConfig = $null
    }

    # Check if WLAN service is running
    $wlansvc = Get-Service wlansvc -ErrorAction SilentlyContinue
    if (-not $wlansvc -or $wlansvc.Status -ne 'Running') {
        $result.RawOutput = "WLAN AutoConfig service (wlansvc) is not running"
        return $result
    }

    if ($ProfileName) {
        $profileOutput = netsh wlan show profile name="$ProfileName" key=clear 2>&1
    } else {
        $profileOutput = netsh wlan show profiles 2>&1
    }

    $result.RawOutput = $profileOutput | Out-String

    if ($ProfileName -and $profileOutput -notmatch "not found") {
        $result.Exists = $true
        $result.SSID = $ProfileName

        if ($profileOutput -match "Authentication\s+:\s+(.+)") {
            $result.Authentication = $Matches[1].Trim()
        }

        if ($profileOutput -match "EAP Type\s+:\s+(.+)") {
            $result.EAPType = $Matches[1].Trim()
        }

        # Export XML
        $tempDir = Join-Path $env:TEMP "8021x_wlan_$(Get-Random)"
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

        try {
            netsh wlan export profile name="$ProfileName" folder="$tempDir" key=clear 2>&1 | Out-Null
            $xmlFiles = Get-ChildItem -Path $tempDir -Filter "*.xml" -ErrorAction SilentlyContinue

            if ($xmlFiles) {
                $result.XMLConfig = [xml](Get-Content $xmlFiles[0].FullName)
            }
        } catch {
            # XML export failed
        } finally {
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    return $result
}

function Invoke-ConfigAudit {
    Write-Header "802.1X CONFIGURATION AUDIT"

    $results = @{
        Services = @{}
        WiredProfiles = @()
        WirelessProfiles = @()
        Interfaces = @()
    }

    # Service Status
    Write-SubHeader "Service Status"

    $services = @(
        @{ Name = 'dot3svc'; DisplayName = 'Wired AutoConfig' },
        @{ Name = 'wlansvc'; DisplayName = 'WLAN AutoConfig' },
        @{ Name = 'Eaphost'; DisplayName = 'EAP Host' }
    )

    foreach ($svc in $services) {
        $service = Get-Service $svc.Name -ErrorAction SilentlyContinue
        if ($service) {
            $results.Services[$svc.Name] = $service.Status
            if ($service.Status -eq 'Running') {
                Write-Status -Check $svc.DisplayName -Status "PASS" -Detail "Running"
            } else {
                Write-Status -Check $svc.DisplayName -Status "WARN" -Detail $service.Status
            }
        } else {
            Write-Status -Check $svc.DisplayName -Status "FAIL" -Detail "Not found"
            $results.Services[$svc.Name] = 'NotFound'
        }
    }

    # Network Interfaces
    Write-SubHeader "Network Interfaces"
    $interfaces = Get-8021XInterfaces
    $results.Interfaces = $interfaces

    if ($interfaces) {
        foreach ($iface in $interfaces) {
            Write-Status -Check "$($iface.Type): $($iface.Name)" -Status "INFO" -Detail "Service: $($iface.ServiceStatus)"
        }
    } else {
        Write-Status -Check "Network Interfaces" -Status "WARN" -Detail "No 802.1X capable interfaces detected"
    }

    # Wired Profile Check
    Write-SubHeader "Wired 802.1X Profile"
    $wiredProfile = Get-WiredProfile -InterfaceName $Interface
    $results.WiredProfiles += $wiredProfile

    if ($wiredProfile.Exists) {
        Write-Status -Check "Profile Found" -Status "PASS" -Detail $wiredProfile.ProfileName

        if ($wiredProfile.Enabled) {
            Write-Status -Check "802.1X Enabled" -Status "PASS" -Detail "Active"
        } else {
            Write-Status -Check "802.1X Enabled" -Status "WARN" -Detail "Disabled in profile"
        }

        if ($wiredProfile.EAPType) {
            $expectedEAP = $wiredProfile.EAPType -match "certificate|TLS|Smart Card"
            if ($expectedEAP) {
                Write-Status -Check "EAP Type" -Status "PASS" -Detail $wiredProfile.EAPType
            } else {
                Write-Status -Check "EAP Type" -Status "WARN" -Detail "$($wiredProfile.EAPType) (expected EAP-TLS)"
            }
        }
    } else {
        Write-Status -Check "Wired Profile" -Status "INFO" -Detail "No wired 802.1X profile configured"
    }

    # Wireless Profiles
    Write-SubHeader "Wireless 802.1X Profiles"

    $wlanProfiles = netsh wlan show profiles 2>&1
    if ($wlanProfiles -match "All User Profile\s+:\s+(.+)") {
        $profileNames = [regex]::Matches($wlanProfiles, "All User Profile\s+:\s+(.+)") |
            ForEach-Object { $_.Groups[1].Value.Trim() }

        foreach ($profileName in $profileNames) {
            $wlanProfile = Get-WirelessProfile -ProfileName $profileName
            $results.WirelessProfiles += $wlanProfile

            if ($wlanProfile.Authentication -match "WPA.*Enterprise|802\.1X") {
                Write-Status -Check "Profile: $profileName" -Status "INFO" -Detail "Enterprise auth: $($wlanProfile.Authentication)"
            }
        }
    } else {
        Write-Status -Check "Wireless Profiles" -Status "INFO" -Detail "No wireless profiles found"
    }

    # GPO Check
    Write-SubHeader "Group Policy 802.1X Settings"

    $gpoWired = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WiredAutoConfig" -ErrorAction SilentlyContinue
    $gpoWlan = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WirelessAutoConfig" -ErrorAction SilentlyContinue

    if ($gpoWired) {
        Write-Status -Check "Wired GPO" -Status "INFO" -Detail "GPO policy applied"
        $results['GPO_Wired'] = $gpoWired
    } else {
        Write-Status -Check "Wired GPO" -Status "INFO" -Detail "No GPO override"
    }

    if ($gpoWlan) {
        Write-Status -Check "Wireless GPO" -Status "INFO" -Detail "GPO policy applied"
        $results['GPO_WLAN'] = $gpoWlan
    } else {
        Write-Status -Check "Wireless GPO" -Status "INFO" -Detail "No GPO override"
    }

    return $results
}

# ============================================================================
# EVENT LOG FUNCTIONS
# ============================================================================

function Get-8021XEvents {
    param(
        [int]$HoursBack = 24,
        [switch]$FailuresOnly
    )

    $startTime = (Get-Date).AddHours(-$HoursBack)
    $allEvents = @()

    foreach ($logName in $Script:Config.EventLogs.Values) {
        try {
            $filterHash = @{
                LogName   = $logName
                StartTime = $startTime
            }

            if ($FailuresOnly) {
                $filterHash['Level'] = @(2, 3)  # Error, Warning
            }

            $events = Get-WinEvent -FilterHashtable $filterHash -ErrorAction SilentlyContinue

            if ($events) {
                foreach ($event in $events) {
                    $allEvents += [PSCustomObject]@{
                        TimeCreated = $event.TimeCreated
                        LogName     = ($logName -split '/')[-1]
                        Id          = $event.Id
                        Level       = $event.LevelDisplayName
                        Message     = $event.Message
                        EventObject = $event
                    }
                }
            }
        } catch {
            # Log not accessible
        }
    }

    return $allEvents | Sort-Object TimeCreated -Descending
}

function Invoke-EventAnalysis {
    Write-Header "EVENT LOG ANALYSIS"

    Write-Host "  Analyzing events from the last $Hours hours..." -ForegroundColor Gray

    $events = Get-8021XEvents -HoursBack $Hours
    $results = @{
        TotalEvents = $events.Count
        ByLog = @{}
        ByLevel = @{}
        RecentFailures = @()
        AuthenticationAttempts = @()
    }

    # Summary by Log
    Write-SubHeader "Event Summary by Log"

    $logGroups = $events | Group-Object LogName
    foreach ($group in $logGroups) {
        $results.ByLog[$group.Name] = $group.Count
        $errors = ($group.Group | Where-Object { $_.Level -eq 'Error' }).Count
        $warnings = ($group.Group | Where-Object { $_.Level -eq 'Warning' }).Count

        $status = if ($errors -gt 0) { 'WARN' } else { 'INFO' }
        Write-Status -Check $group.Name -Status $status -Detail "$($group.Count) events ($errors errors, $warnings warnings)"
    }

    # Critical Events
    Write-SubHeader "Authentication Events (Last $Hours hours)"

    # Wired authentication events
    $wiredSuccess = $events | Where-Object {
        $_.Id -in $Script:Config.CriticalEventIds.WiredSuccess
    }
    $wiredFailure = $events | Where-Object {
        $_.Id -in $Script:Config.CriticalEventIds.WiredFailure
    }

    $results.AuthenticationAttempts += @{
        Type = 'Wired'
        Success = $wiredSuccess.Count
        Failure = $wiredFailure.Count
    }

    if ($wiredSuccess -or $wiredFailure) {
        $successRate = if (($wiredSuccess.Count + $wiredFailure.Count) -gt 0) {
            [math]::Round(($wiredSuccess.Count / ($wiredSuccess.Count + $wiredFailure.Count)) * 100, 1)
        } else { "N/A" }

        $status = if ($wiredFailure.Count -gt 0) { 'WARN' } else { 'PASS' }
        Write-Status -Check "Wired Authentication" -Status $status -Detail "$($wiredSuccess.Count) success, $($wiredFailure.Count) failures ($successRate% success rate)"
    }

    # Wireless authentication events
    $wlanSuccess = $events | Where-Object {
        $_.Id -in $Script:Config.CriticalEventIds.WLANSuccess
    }
    $wlanFailure = $events | Where-Object {
        $_.Id -in $Script:Config.CriticalEventIds.WLANFailure
    }

    $results.AuthenticationAttempts += @{
        Type = 'Wireless'
        Success = $wlanSuccess.Count
        Failure = $wlanFailure.Count
    }

    if ($wlanSuccess -or $wlanFailure) {
        $successRate = if (($wlanSuccess.Count + $wlanFailure.Count) -gt 0) {
            [math]::Round(($wlanSuccess.Count / ($wlanSuccess.Count + $wlanFailure.Count)) * 100, 1)
        } else { "N/A" }

        $status = if ($wlanFailure.Count -gt 0) { 'WARN' } else { 'PASS' }
        Write-Status -Check "Wireless Authentication" -Status $status -Detail "$($wlanSuccess.Count) success, $($wlanFailure.Count) failures ($successRate% success rate)"
    }

    # Recent Failures Detail
    $recentFailures = $events | Where-Object { $_.Level -in @('Error', 'Warning') } |
        Select-Object -First 10

    if ($recentFailures) {
        Write-SubHeader "Recent Failure Events (Last 10)"

        foreach ($failure in $recentFailures) {
            $results.RecentFailures += $failure

            Write-Host ""
            Write-Host "  [$($failure.TimeCreated.ToString('MM/dd HH:mm:ss'))] " -NoNewline -ForegroundColor Yellow
            Write-Host "Event $($failure.Id) - $($failure.LogName)" -ForegroundColor Gray

            # Truncate message for display
            $shortMessage = if ($failure.Message.Length -gt 200) {
                $failure.Message.Substring(0, 200) + "..."
            } else {
                $failure.Message
            }
            Write-Host "    $shortMessage" -ForegroundColor Gray
        }
    } else {
        Write-Status -Check "Recent Failures" -Status "PASS" -Detail "No failures in the last $Hours hours"
    }

    return $results
}

# ============================================================================
# QUICK TRIAGE FUNCTION
# ============================================================================

function Invoke-QuickTriage {
    Write-Header "QUICK TRIAGE - 802.1X HEALTH CHECK"

    $triageResult = [ordered]@{
        Timestamp = Get-Date
        ComputerName = $env:COMPUTERNAME
        Checks = @{}
        Recommendation = $null
        ISECorrelation = $null
    }

    Write-SubHeader "System Readiness"

    # Check 1: Services
    $dot3svc = Get-Service dot3svc -ErrorAction SilentlyContinue
    if ($dot3svc -and $dot3svc.Status -eq 'Running') {
        Write-Status -Check "Wired AutoConfig Service" -Status "PASS" -Detail "Running"
        $triageResult.Checks['WiredService'] = $true
    } else {
        Write-Status -Check "Wired AutoConfig Service" -Status "FAIL" -Detail "Not running"
        $triageResult.Checks['WiredService'] = $false
    }

    # Check 2: Certificate exists
    $certs = Get-8021XCertificates -StoreLocation 'LocalMachine'
    if ($certs) {
        $validCerts = $certs | Where-Object { $_.DaysRemaining -gt 0 -and $_.HasPrivateKey }
        if ($validCerts) {
            Write-Status -Check "Valid 802.1X Certificate" -Status "PASS" -Detail "$($validCerts.Count) valid certificate(s) found"
            $triageResult.Checks['ValidCert'] = $true
            $triageResult.ISECorrelation = $validCerts[0] | Select-Object Subject, Thumbprint, ISESerialFormat, DaysRemaining
        } else {
            Write-Status -Check "Valid 802.1X Certificate" -Status "FAIL" -Detail "No valid certificates (expired or missing private key)"
            $triageResult.Checks['ValidCert'] = $false
        }
    } else {
        Write-Status -Check "802.1X Certificate" -Status "FAIL" -Detail "No certificates with Client Auth EKU"
        $triageResult.Checks['ValidCert'] = $false
    }

    # Check 3: Recent auth events
    $recentEvents = Get-8021XEvents -HoursBack 1
    $recentFailures = $recentEvents | Where-Object { $_.Level -in @('Error', 'Warning') }

    if ($recentFailures.Count -eq 0) {
        Write-Status -Check "Recent Auth Failures (1h)" -Status "PASS" -Detail "No failures"
        $triageResult.Checks['NoRecentFailures'] = $true
    } else {
        Write-Status -Check "Recent Auth Failures (1h)" -Status "WARN" -Detail "$($recentFailures.Count) failure(s) detected"
        $triageResult.Checks['NoRecentFailures'] = $false
    }

    # Check 4: 802.1X Profile
    $wiredProfile = Get-WiredProfile
    if ($wiredProfile.Exists -and $wiredProfile.Enabled) {
        Write-Status -Check "Wired 802.1X Profile" -Status "PASS" -Detail $wiredProfile.ProfileName
        $triageResult.Checks['ProfileConfigured'] = $true
    } else {
        Write-Status -Check "Wired 802.1X Profile" -Status "WARN" -Detail "Not configured or disabled"
        $triageResult.Checks['ProfileConfigured'] = $false
    }

    # Check 5: Time sync
    try {
        $w32tmStatus = w32tm /query /status 2>&1 | Out-String
        if ($w32tmStatus -match "Leap Indicator:\s+0") {
            Write-Status -Check "Time Synchronization" -Status "PASS" -Detail "Synchronized"
            $triageResult.Checks['TimeSync'] = $true
        } else {
            Write-Status -Check "Time Synchronization" -Status "WARN" -Detail "May have sync issues"
            $triageResult.Checks['TimeSync'] = $false
        }
    } catch {
        Write-Status -Check "Time Synchronization" -Status "INFO" -Detail "Could not verify"
        $triageResult.Checks['TimeSync'] = $null
    }

    # Recommendation
    Write-SubHeader "Triage Recommendation"

    $failedChecks = $triageResult.Checks.GetEnumerator() | Where-Object { $_.Value -eq $false }

    if (-not $failedChecks) {
        Write-Host "  System appears healthy for 802.1X authentication." -ForegroundColor Green
        Write-Host "  If issues persist, check ISE logs for server-side failures." -ForegroundColor Gray
        $triageResult.Recommendation = "Healthy - Check ISE if issues persist"
    } else {
        Write-Host "  Issues detected:" -ForegroundColor Yellow
        foreach ($check in $failedChecks) {
            switch ($check.Key) {
                'WiredService' {
                    Write-Host "    - Start Wired AutoConfig service: Start-Service dot3svc" -ForegroundColor Yellow
                }
                'ValidCert' {
                    Write-Host "    - Certificate issue: Run with -Action CertCheck for details" -ForegroundColor Yellow
                }
                'NoRecentFailures' {
                    Write-Host "    - Recent failures: Run with -Action EventAnalysis for details" -ForegroundColor Yellow
                }
                'ProfileConfigured' {
                    Write-Host "    - Profile issue: Run with -Action ConfigAudit for details" -ForegroundColor Yellow
                }
                'TimeSync' {
                    Write-Host "    - Time sync: Run 'w32tm /resync /rediscover'" -ForegroundColor Yellow
                }
            }
        }
        $triageResult.Recommendation = "Issues found - see above"
    }

    # ISE Correlation Info
    if ($triageResult.ISECorrelation) {
        Write-SubHeader "ISE Correlation Data"
        Write-Host "  Use these values to search ISE RADIUS Live Logs:" -ForegroundColor Cyan
        Write-Host "    Endpoint Identity: $env:COMPUTERNAME" -ForegroundColor Gray
        Write-Host "    Cert Serial (ISE): $($triageResult.ISECorrelation.ISESerialFormat)" -ForegroundColor Gray
        Write-Host "    Cert Subject: $($triageResult.ISECorrelation.Subject)" -ForegroundColor Gray
    }

    return $triageResult
}

# ============================================================================
# EXPORT FUNCTIONS
# ============================================================================

function Invoke-ExportForISE {
    Write-Header "EXPORTING DATA FOR ISE CORRELATION"

    $sessionPath = Initialize-OutputDirectory
    Write-Host "  Output directory: $sessionPath" -ForegroundColor Gray

    $exportData = @{
        ExportTime = Get-Date
        ComputerName = $env:COMPUTERNAME
        Username = $env:USERNAME
        Domain = $env:USERDOMAIN
    }

    # Export Certificate Info
    Write-SubHeader "Exporting Certificate Data"
    $certs = Get-8021XCertificates -StoreLocation 'Both'

    if ($certs) {
        $certReport = $certs | ForEach-Object {
            [PSCustomObject]@{
                StoreLocation = $_.StoreLocation
                Subject = $_.Subject
                Thumbprint = $_.Thumbprint
                SerialNumber = $_.SerialNumber
                'Serial_ISE_Format' = $_.ISESerialFormat
                Issuer = $_.Issuer
                NotBefore = $_.NotBefore
                NotAfter = $_.NotAfter
                DaysRemaining = $_.DaysRemaining
                HasPrivateKey = $_.HasPrivateKey
                SAN = $_.SAN
                EKU = $_.EKU
            }
        }

        $certReport | Export-Csv -Path (Join-Path $sessionPath "Certificates.csv") -NoTypeInformation
        $certReport | ConvertTo-Json -Depth 5 | Out-File (Join-Path $sessionPath "Certificates.json")

        # Export actual certificates (public key only)
        $certExportPath = Join-Path $sessionPath "CertificateFiles"
        New-Item -ItemType Directory -Path $certExportPath -Force | Out-Null

        foreach ($certInfo in $certs) {
            $filename = "cert_$($certInfo.Thumbprint.Substring(0,8)).cer"
            Export-Certificate -Cert $certInfo.Certificate -FilePath (Join-Path $certExportPath $filename) -Type CERT | Out-Null
        }

        Write-Status -Check "Certificate Export" -Status "PASS" -Detail "$($certs.Count) certificate(s) exported"
        $exportData['Certificates'] = $certReport
    } else {
        Write-Status -Check "Certificate Export" -Status "WARN" -Detail "No 802.1X certificates found"
    }

    # Export 802.1X Profiles
    Write-SubHeader "Exporting 802.1X Profiles"

    $profilePath = Join-Path $sessionPath "Profiles"
    New-Item -ItemType Directory -Path $profilePath -Force | Out-Null

    # Wired profiles
    try {
        netsh lan export profile folder="$profilePath" 2>&1 | Out-Null
        Write-Status -Check "Wired Profiles" -Status "PASS" -Detail "Exported"
    } catch {
        Write-Status -Check "Wired Profiles" -Status "INFO" -Detail "None or service not running"
    }

    # Wireless profiles
    try {
        netsh wlan export profile folder="$profilePath" key=clear 2>&1 | Out-Null
        Write-Status -Check "Wireless Profiles" -Status "PASS" -Detail "Exported"
    } catch {
        Write-Status -Check "Wireless Profiles" -Status "INFO" -Detail "None or service not running"
    }

    # Export Event Logs
    Write-SubHeader "Exporting Event Logs"
    $events = Get-8021XEvents -HoursBack $Hours

    if ($events) {
        $eventReport = $events | Select-Object TimeCreated, LogName, Id, Level, Message
        $eventReport | Export-Csv -Path (Join-Path $sessionPath "Events_Last${Hours}h.csv") -NoTypeInformation
        Write-Status -Check "Event Log Export" -Status "PASS" -Detail "$($events.Count) events exported"
        $exportData['EventCount'] = $events.Count
    } else {
        Write-Status -Check "Event Log Export" -Status "INFO" -Detail "No events found"
    }

    # Export Network Info
    Write-SubHeader "Exporting Network Information"

    $netInfo = @{
        IPConfiguration = Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, DNSServer
        MACAddresses = Get-NetAdapter | Select-Object Name, MacAddress, Status
        Hostname = $env:COMPUTERNAME
        FQDN = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    }

    $netInfo | ConvertTo-Json -Depth 5 | Out-File (Join-Path $sessionPath "NetworkInfo.json")

    # Create MAC address list for ISE search
    $macList = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
        $mac = $_.MacAddress -replace '-', ':'
        "$($_.Name): $mac"
    }
    $macList | Out-File (Join-Path $sessionPath "MAC_Addresses.txt")

    Write-Status -Check "Network Info Export" -Status "PASS" -Detail "Exported"
    $exportData['NetworkInfo'] = $netInfo

    # Create Summary Report
    Write-SubHeader "Creating Summary Report"

    $summaryReport = @"
=============================================================================
802.1X DIAGNOSTIC EXPORT - ISE CORRELATION PACKAGE
=============================================================================

Export Time: $(Get-Date)
Computer Name: $env:COMPUTERNAME
FQDN: $([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)
User: $env:USERDOMAIN\$env:USERNAME

-----------------------------------------------------------------------------
MAC ADDRESSES (for ISE Endpoint Search)
-----------------------------------------------------------------------------
$($macList | Out-String)

-----------------------------------------------------------------------------
CERTIFICATES WITH CLIENT AUTHENTICATION EKU
-----------------------------------------------------------------------------
$(if ($certs) {
    $certs | ForEach-Object {
        @"

Subject: $($_.Subject)
Serial Number (Windows): $($_.SerialNumber)
Serial Number (ISE format): $($_.ISESerialFormat)
Thumbprint: $($_.Thumbprint)
Issuer: $($_.Issuer)
Valid: $($_.NotBefore) to $($_.NotAfter)
Days Remaining: $($_.DaysRemaining)
Has Private Key: $($_.HasPrivateKey)
SAN: $($_.SAN)
---
"@
    }
} else {
    "No certificates with Client Authentication EKU found."
})

-----------------------------------------------------------------------------
ISE SEARCH INSTRUCTIONS
-----------------------------------------------------------------------------
1. Go to: Operations > RADIUS > Live Logs
2. Filter by Endpoint ID (MAC): Use addresses listed above
3. OR Filter by Identity: $env:COMPUTERNAME
4. In Authentication Details, match Serial Number (ISE format)

-----------------------------------------------------------------------------
INCLUDED FILES
-----------------------------------------------------------------------------
- Certificates.csv / .json - Certificate details
- CertificateFiles/*.cer - Exported public certificates
- Profiles/*.xml - 802.1X profile configurations
- Events_Last${Hours}h.csv - Recent authentication events
- NetworkInfo.json - Network adapter information
- MAC_Addresses.txt - MAC addresses for ISE search

=============================================================================
"@

    $summaryReport | Out-File (Join-Path $sessionPath "README_ISE_Correlation.txt")

    # Create ZIP archive
    Write-SubHeader "Creating Archive"
    $zipPath = "$sessionPath.zip"
    Compress-Archive -Path $sessionPath -DestinationPath $zipPath -Force

    Write-Status -Check "Archive Created" -Status "PASS" -Detail $zipPath

    Write-Host ""
    Write-Host "  Export complete!" -ForegroundColor Green
    Write-Host "  Share this file with ISE team: $zipPath" -ForegroundColor Cyan

    return @{
        ExportPath = $sessionPath
        ZipPath = $zipPath
        Data = $exportData
    }
}

# ============================================================================
# MONITORING FUNCTION
# ============================================================================

function Invoke-MonitorMode {
    Write-Header "802.1X AUTHENTICATION MONITOR"
    Write-Host "  Monitoring for authentication events every $MonitorInterval seconds..." -ForegroundColor Cyan
    Write-Host "  Press Ctrl+C to stop" -ForegroundColor Gray
    Write-Host ""

    $lastCheckTime = Get-Date
    $sessionStats = @{
        StartTime = Get-Date
        SuccessCount = 0
        FailureCount = 0
        LastFailure = $null
    }

    try {
        while ($true) {
            $events = Get-8021XEvents -HoursBack 0.1  # Last ~6 minutes, but filter by time
            $newEvents = $events | Where-Object { $_.TimeCreated -gt $lastCheckTime }

            if ($newEvents) {
                foreach ($event in $newEvents) {
                    $isFailure = $event.Level -in @('Error', 'Warning')
                    $isSuccess = $event.Id -in ($Script:Config.CriticalEventIds.WiredSuccess +
                                                $Script:Config.CriticalEventIds.WLANSuccess)

                    if ($isFailure) {
                        $sessionStats.FailureCount++
                        $sessionStats.LastFailure = $event.TimeCreated

                        Write-Host "[$($event.TimeCreated.ToString('HH:mm:ss'))] " -NoNewline -ForegroundColor Red
                        Write-Host "FAILURE " -NoNewline -ForegroundColor Red
                        Write-Host "Event $($event.Id) - " -NoNewline -ForegroundColor Gray

                        $shortMsg = if ($event.Message.Length -gt 80) {
                            $event.Message.Substring(0, 80) + "..."
                        } else { $event.Message }
                        Write-Host $shortMsg -ForegroundColor Gray
                    }
                    elseif ($isSuccess) {
                        $sessionStats.SuccessCount++

                        Write-Host "[$($event.TimeCreated.ToString('HH:mm:ss'))] " -NoNewline -ForegroundColor Green
                        Write-Host "SUCCESS " -NoNewline -ForegroundColor Green
                        Write-Host "Authentication completed" -ForegroundColor Gray
                    }
                }
            }

            $lastCheckTime = Get-Date
            Start-Sleep -Seconds $MonitorInterval
        }
    }
    catch {
        # Ctrl+C pressed
    }
    finally {
        Write-Host ""
        Write-Host "  Monitoring stopped." -ForegroundColor Yellow
        Write-Host "  Session Statistics:" -ForegroundColor Cyan
        Write-Host "    Duration: $([math]::Round(((Get-Date) - $sessionStats.StartTime).TotalMinutes, 1)) minutes"
        Write-Host "    Successes: $($sessionStats.SuccessCount)"
        Write-Host "    Failures: $($sessionStats.FailureCount)"
        if ($sessionStats.LastFailure) {
            Write-Host "    Last Failure: $($sessionStats.LastFailure)"
        }
    }

    return $sessionStats
}

# ============================================================================
# CERTIFICATE EXPIRATION CHECK
# ============================================================================

function Invoke-CertExpirationCheck {
    Write-Header "CERTIFICATE EXPIRATION CHECK"

    $certs = Get-8021XCertificates -StoreLocation 'Both'

    if (-not $certs) {
        Write-Status -Check "802.1X Certificates" -Status "WARN" -Detail "No certificates with Client Auth EKU found"
        return @()
    }

    $results = @{
        Expired = @()
        ExpiringSoon = @()
        Valid = @()
    }

    foreach ($cert in $certs) {
        if ($cert.DaysRemaining -lt 0) {
            $results.Expired += $cert
            Write-Status -Check $cert.Subject -Status "FAIL" -Detail "EXPIRED $([Math]::Abs($cert.DaysRemaining)) days ago"
        }
        elseif ($cert.DaysRemaining -le $ExpirationWarningDays) {
            $results.ExpiringSoon += $cert
            Write-Status -Check $cert.Subject -Status "WARN" -Detail "Expires in $($cert.DaysRemaining) days ($($cert.NotAfter.ToString('yyyy-MM-dd')))"
        }
        else {
            $results.Valid += $cert
            Write-Status -Check $cert.Subject -Status "PASS" -Detail "Valid for $($cert.DaysRemaining) days"
        }
    }

    # Summary
    Write-SubHeader "Summary"
    Write-Host "  Total 802.1X Certificates: $($certs.Count)" -ForegroundColor Gray
    Write-Host "  Expired: $($results.Expired.Count)" -ForegroundColor $(if ($results.Expired.Count -gt 0) { 'Red' } else { 'Gray' })
    Write-Host "  Expiring within $ExpirationWarningDays days: $($results.ExpiringSoon.Count)" -ForegroundColor $(if ($results.ExpiringSoon.Count -gt 0) { 'Yellow' } else { 'Gray' })
    Write-Host "  Valid: $($results.Valid.Count)" -ForegroundColor Gray

    if ($results.Expired.Count -gt 0 -or $results.ExpiringSoon.Count -gt 0) {
        Write-Host ""
        Write-Host "  Action Required: Renew expiring certificates to prevent authentication failures" -ForegroundColor Yellow
    }

    return $results
}

# ============================================================================
# PRE-ISE CHECK - WHY ISE SEES NO EAP/CERTIFICATE
# ============================================================================

function Invoke-PreISECheck {
    <#
    .SYNOPSIS
    Diagnoses why ISE might not see any EAP or certificate data.
    This indicates the supplicant is not sending authentication requests.
    #>

    Write-Header "PRE-ISE DIAGNOSTIC - WHY ISE SEES NO EAP/CERTIFICATE"

    Write-Host ""
    Write-Host "  SCENARIO: ISE Live Logs show NO EAP data or certificate information" -ForegroundColor Yellow
    Write-Host "  This means authentication is failing BEFORE reaching ISE." -ForegroundColor Yellow
    Write-Host ""

    $results = [ordered]@{
        Timestamp = Get-Date
        ComputerName = $env:COMPUTERNAME
        Interface = $Interface
        FailurePoint = $null
        RootCause = @()
        Remediation = @()
        DetailedChecks = [ordered]@{}
    }

    $criticalFailure = $false

    # =========================================================================
    # PHASE 1: WINDOWS SUPPLICANT SERVICE CHECK
    # =========================================================================
    Write-SubHeader "PHASE 1: Windows Supplicant Services"

    # Check Wired AutoConfig (dot3svc)
    $dot3svc = Get-Service dot3svc -ErrorAction SilentlyContinue
    $results.DetailedChecks['dot3svc'] = @{
        Exists = $null -ne $dot3svc
        Status = $dot3svc.Status
        StartType = $dot3svc.StartType
    }

    if (-not $dot3svc) {
        Write-Status -Check "Wired AutoConfig Service (dot3svc)" -Status "FAIL" -Detail "Service not found!"
        $results.RootCause += "Wired AutoConfig service (dot3svc) is not installed"
        $results.Remediation += "Reinstall Windows networking components or check Windows Features"
        $criticalFailure = $true
    } elseif ($dot3svc.Status -ne 'Running') {
        Write-Status -Check "Wired AutoConfig Service (dot3svc)" -Status "FAIL" -Detail "Status: $($dot3svc.Status)"
        $results.RootCause += "Wired AutoConfig service is not running (Status: $($dot3svc.Status))"
        $results.Remediation += "Run: Start-Service dot3svc; Set-Service dot3svc -StartupType Automatic"

        # Try to start it
        Write-Host "    Attempting to start service..." -ForegroundColor Gray
        try {
            Start-Service dot3svc -ErrorAction Stop
            Start-Sleep -Seconds 2
            $dot3svc = Get-Service dot3svc
            if ($dot3svc.Status -eq 'Running') {
                Write-Status -Check "Service Start Attempt" -Status "PASS" -Detail "Service started successfully"
            }
        } catch {
            Write-Status -Check "Service Start Attempt" -Status "FAIL" -Detail $_.Exception.Message
            $criticalFailure = $true
        }
    } else {
        Write-Status -Check "Wired AutoConfig Service (dot3svc)" -Status "PASS" -Detail "Running"
    }

    # Check EAP Host Service
    $eaphost = Get-Service EapHost -ErrorAction SilentlyContinue
    $results.DetailedChecks['EapHost'] = @{
        Exists = $null -ne $eaphost
        Status = $eaphost.Status
        StartType = $eaphost.StartType
    }

    if (-not $eaphost -or $eaphost.Status -ne 'Running') {
        Write-Status -Check "EAP Host Service" -Status "FAIL" -Detail "Not running - EAP authentication cannot work"
        $results.RootCause += "EAP Host service is not running"
        $results.Remediation += "Run: Start-Service EapHost; Set-Service EapHost -StartupType Automatic"
        $criticalFailure = $true
    } else {
        Write-Status -Check "EAP Host Service" -Status "PASS" -Detail "Running"
    }

    # =========================================================================
    # PHASE 2: 802.1X PROFILE AND CONFIGURATION
    # =========================================================================
    Write-SubHeader "PHASE 2: 802.1X Profile Configuration"

    # Check if 802.1X is enabled on the interface
    $lanInterfaces = netsh lan show interfaces 2>&1 | Out-String
    $results.DetailedChecks['LanInterfaces'] = $lanInterfaces

    if ($lanInterfaces -match "service is not running") {
        Write-Status -Check "802.1X Interface Status" -Status "FAIL" -Detail "Wired AutoConfig service not responding"
        $criticalFailure = $true
    } else {
        Write-Status -Check "802.1X Interface Detection" -Status "PASS" -Detail "Service responding"
    }

    # Check for 802.1X profile
    $profileOutput = netsh lan show profile interface="$Interface" 2>&1 | Out-String
    $results.DetailedChecks['Profile'] = $profileOutput

    $profileExists = $profileOutput -match "Profile\s+:\s+(.+)"
    $dot1xEnabled = $profileOutput -match "802\.1X\s+:\s+Enabled"
    $eapType = if ($profileOutput -match "EAP Type\s+:\s+(.+)") { $Matches[1].Trim() } else { $null }

    if (-not $profileExists) {
        Write-Status -Check "802.1X Profile Exists" -Status "FAIL" -Detail "No profile configured for interface '$Interface'"
        $results.RootCause += "No 802.1X profile is configured for interface '$Interface'"
        $results.Remediation += "Configure 802.1X profile via GPO, netsh, or manually in Network Adapter settings"
        $criticalFailure = $true
    } else {
        $profileName = $Matches[1].Trim()
        Write-Status -Check "802.1X Profile Exists" -Status "PASS" -Detail $profileName

        if (-not $dot1xEnabled) {
            Write-Status -Check "802.1X Enabled in Profile" -Status "FAIL" -Detail "802.1X is DISABLED in the profile"
            $results.RootCause += "802.1X is disabled in the network profile"
            $results.Remediation += "Enable 802.1X in the network profile or GPO"
            $criticalFailure = $true
        } else {
            Write-Status -Check "802.1X Enabled in Profile" -Status "PASS" -Detail "Enabled"
        }

        if ($eapType) {
            $isEapTls = $eapType -match "Smart Card|certificate|TLS"
            if ($isEapTls) {
                Write-Status -Check "EAP Type" -Status "PASS" -Detail "$eapType (Certificate-based)"
            } else {
                Write-Status -Check "EAP Type" -Status "WARN" -Detail "$eapType (Expected EAP-TLS for certificate auth)"
                $results.RootCause += "EAP type is '$eapType' - not configured for certificate authentication"
                $results.Remediation += "Change EAP type to 'Smart Card or other certificate' for EAP-TLS"
            }
        }
    }

    # =========================================================================
    # PHASE 3: CERTIFICATE AVAILABILITY FOR SUPPLICANT
    # =========================================================================
    Write-SubHeader "PHASE 3: Certificate Availability"

    $certs = Get-8021XCertificates -StoreLocation 'LocalMachine'
    $results.DetailedChecks['Certificates'] = $certs | Select-Object Subject, Thumbprint, HasPrivateKey, DaysRemaining

    if (-not $certs) {
        Write-Status -Check "802.1X Certificates in Store" -Status "FAIL" -Detail "NO certificates with Client Authentication EKU found!"
        $results.RootCause += "No certificates with Client Authentication EKU in LocalMachine\My store"
        $results.Remediation += "Enroll for a certificate with Client Authentication EKU using: certutil -pulse"
        $criticalFailure = $true
    } else {
        Write-Status -Check "802.1X Certificates in Store" -Status "PASS" -Detail "$($certs.Count) certificate(s) found"

        # Check each certificate for usability
        $usableCerts = 0
        foreach ($cert in $certs) {
            $issues = @()

            if ($cert.DaysRemaining -lt 0) {
                $issues += "EXPIRED"
            }
            if (-not $cert.HasPrivateKey) {
                $issues += "NO PRIVATE KEY"
            }

            # Check private key access
            $pkTest = Test-PrivateKeyAccess -Certificate $cert.Certificate
            if (-not $pkTest.CanAccess) {
                $issues += "PRIVATE KEY INACCESSIBLE"
            }

            if ($issues.Count -eq 0) {
                $usableCerts++
                Write-Status -Check "Certificate: $($cert.Subject.Substring(0, [Math]::Min(40, $cert.Subject.Length)))..." -Status "PASS" -Detail "Valid, has accessible private key"
            } else {
                Write-Status -Check "Certificate: $($cert.Subject.Substring(0, [Math]::Min(40, $cert.Subject.Length)))..." -Status "FAIL" -Detail ($issues -join ", ")
            }
        }

        if ($usableCerts -eq 0) {
            $results.RootCause += "All certificates are unusable (expired, no private key, or key inaccessible)"
            $results.Remediation += "Renew certificates or fix private key permissions"
            $criticalFailure = $true
        }

        $results.DetailedChecks['UsableCertificates'] = $usableCerts
    }

    # =========================================================================
    # PHASE 4: CERTIFICATE SELECTION CRITERIA
    # =========================================================================
    Write-SubHeader "PHASE 4: Certificate Selection Analysis"

    # Export and analyze 802.1X profile XML to check certificate selection criteria
    $tempDir = Join-Path $env:TEMP "8021x_profile_check_$(Get-Random)"
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $exportResult = netsh lan export profile folder="$tempDir" interface="$Interface" 2>&1
        $xmlFiles = Get-ChildItem -Path $tempDir -Filter "*.xml" -ErrorAction SilentlyContinue

        if ($xmlFiles) {
            [xml]$profileXml = Get-Content $xmlFiles[0].FullName
            $results.DetailedChecks['ProfileXML'] = $xmlFiles[0].FullName

            # Parse EAP configuration
            $eapConfig = $profileXml.LANProfile.MSM.security.OneX.EAPConfig.EapHostConfig

            if ($eapConfig) {
                # Check credential source
                $credSource = $eapConfig.Config.Eap.EapType.CredentialsSource

                if ($credSource) {
                    $certStore = $credSource.CertificateStore
                    if ($certStore) {
                        Write-Status -Check "Certificate Source" -Status "INFO" -Detail "Using certificate store"

                        # Check if simple selection is enabled
                        if ($certStore.SimpleCertSelection -eq 'true') {
                            Write-Status -Check "Certificate Selection" -Status "INFO" -Detail "Simple selection enabled (auto-select)"
                        }

                        # Check for pinned certificate hash
                        if ($certStore.CertificateHash) {
                            $pinnedHash = $certStore.CertificateHash
                            Write-Status -Check "Pinned Certificate" -Status "INFO" -Detail "Profile requires specific cert: $pinnedHash"

                            # Verify this certificate exists
                            $pinnedCert = $certs | Where-Object { $_.Thumbprint -eq $pinnedHash }
                            if (-not $pinnedCert) {
                                Write-Status -Check "Pinned Certificate Available" -Status "FAIL" -Detail "Required certificate NOT FOUND in store!"
                                $results.RootCause += "Profile requires certificate with thumbprint $pinnedHash but it's not in the store"
                                $results.Remediation += "Either install the required certificate or update the 802.1X profile"
                                $criticalFailure = $true
                            } else {
                                Write-Status -Check "Pinned Certificate Available" -Status "PASS" -Detail "Certificate found"
                            }
                        }
                    }
                }

                # Check server validation settings
                $serverValidation = $eapConfig.Config.Eap.EapType.ServerValidation
                if ($serverValidation) {
                    $trustedRootCA = $serverValidation.TrustedRootCA
                    if ($trustedRootCA) {
                        Write-Status -Check "Trusted Root CA Configured" -Status "INFO" -Detail "Profile specifies trusted CA for server validation"
                    }
                }
            }
        }
    } catch {
        Write-Status -Check "Profile XML Analysis" -Status "WARN" -Detail "Could not parse profile XML: $($_.Exception.Message)"
    } finally {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE 5: NETWORK INTERFACE STATE
    # =========================================================================
    Write-SubHeader "PHASE 5: Network Interface State"

    # Get interface details
    $netAdapter = Get-NetAdapter -Name $Interface -ErrorAction SilentlyContinue
    $results.DetailedChecks['NetAdapter'] = $netAdapter | Select-Object Name, Status, LinkSpeed, MacAddress

    if (-not $netAdapter) {
        Write-Status -Check "Network Adapter '$Interface'" -Status "FAIL" -Detail "Adapter not found"
        $results.RootCause += "Network adapter '$Interface' not found"
        $criticalFailure = $true
    } elseif ($netAdapter.Status -ne 'Up') {
        Write-Status -Check "Network Adapter Status" -Status "FAIL" -Detail "$($netAdapter.Status) - Cable disconnected or adapter disabled"
        $results.RootCause += "Network adapter is not connected (Status: $($netAdapter.Status))"
        $results.Remediation += "Check network cable connection or enable the adapter"
        $criticalFailure = $true
    } else {
        Write-Status -Check "Network Adapter Status" -Status "PASS" -Detail "Up at $($netAdapter.LinkSpeed)"
        Write-Status -Check "MAC Address" -Status "INFO" -Detail $netAdapter.MacAddress
    }

    # =========================================================================
    # PHASE 6: RECENT 802.1X EVENT ANALYSIS
    # =========================================================================
    Write-SubHeader "PHASE 6: Recent Supplicant Events"

    $recentEvents = Get-8021XEvents -HoursBack 1
    $results.DetailedChecks['RecentEventCount'] = $recentEvents.Count

    if ($recentEvents.Count -eq 0) {
        Write-Status -Check "802.1X Events (Last Hour)" -Status "WARN" -Detail "NO events found - supplicant may not be attempting authentication"
        $results.RootCause += "No 802.1X events in the last hour - supplicant is not attempting to authenticate"
        $results.Remediation += "Try: Disable/enable network adapter, or run 'netsh lan reconnect'"
    } else {
        Write-Status -Check "802.1X Events (Last Hour)" -Status "INFO" -Detail "$($recentEvents.Count) events found"

        # Look for specific failure patterns
        $eapolStarts = $recentEvents | Where-Object { $_.Message -match "EAPOL.*Start|started|initiating" }
        $eapolFails = $recentEvents | Where-Object { $_.Level -in @('Error', 'Warning') }
        $certEvents = $recentEvents | Where-Object { $_.Message -match "certificate|credential" }

        if ($eapolStarts.Count -gt 0) {
            Write-Status -Check "EAPOL Start Attempts" -Status "INFO" -Detail "$($eapolStarts.Count) attempt(s)"
        } else {
            Write-Status -Check "EAPOL Start Attempts" -Status "WARN" -Detail "No EAPOL start events - supplicant not initiating"
        }

        if ($certEvents.Count -gt 0) {
            Write-Status -Check "Certificate-Related Events" -Status "INFO" -Detail "$($certEvents.Count) event(s)"

            # Show the most recent certificate event
            $lastCertEvent = $certEvents | Select-Object -First 1
            if ($lastCertEvent.Level -in @('Error', 'Warning')) {
                Write-Host ""
                Write-Host "    Most recent certificate event:" -ForegroundColor Yellow
                $shortMsg = if ($lastCertEvent.Message.Length -gt 150) {
                    $lastCertEvent.Message.Substring(0, 150) + "..."
                } else { $lastCertEvent.Message }
                Write-Host "    [$($lastCertEvent.TimeCreated.ToString('HH:mm:ss'))] $shortMsg" -ForegroundColor Gray
            }
        }

        # Look for specific error patterns
        $noCredsError = $recentEvents | Where-Object { $_.Message -match "no credentials|credential.*not.*found|cannot.*find.*certificate" }
        if ($noCredsError) {
            Write-Status -Check "Credential Error Detected" -Status "FAIL" -Detail "Windows cannot find suitable credentials"
            $results.RootCause += "Windows reports it cannot find suitable credentials for 802.1X"
            $results.Remediation += "Check certificate selection criteria in 802.1X profile matches available certificates"
        }

        $eapTimeouts = $recentEvents | Where-Object { $_.Message -match "timeout|timed out|no response" }
        if ($eapTimeouts) {
            Write-Status -Check "EAP Timeout Detected" -Status "WARN" -Detail "EAP exchange timing out - switch may not be responding"
            $results.RootCause += "EAP timeouts detected - switch may not be configured for 802.1X or not responding"
            $results.Remediation += "Verify switch port is configured for 802.1X (dot1x port-control auto)"
        }
    }

    # =========================================================================
    # PHASE 7: GROUP POLICY INTERFERENCE
    # =========================================================================
    Write-SubHeader "PHASE 7: Group Policy Check"

    $gpoWired = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WiredAutoConfig" -ErrorAction SilentlyContinue
    $gpoDot3 = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\dot3svc" -ErrorAction SilentlyContinue

    if ($gpoWired) {
        Write-Status -Check "Wired AutoConfig GPO" -Status "INFO" -Detail "GPO policy is applied"
        $results.DetailedChecks['GPO_WiredAutoConfig'] = $gpoWired

        # Check if GPO disables 802.1X
        if ($gpoWired.EnableBlockPeriod -eq 0 -or $gpoWired.BlockTime -eq 0) {
            Write-Status -Check "GPO Block Period" -Status "INFO" -Detail "Block period configured"
        }
    } else {
        Write-Status -Check "Wired AutoConfig GPO" -Status "INFO" -Detail "No GPO override"
    }

    # Check for policies that might disable 802.1X
    $lanmanWorkstation = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -ErrorAction SilentlyContinue
    if ($lanmanWorkstation) {
        $results.DetailedChecks['LanmanWorkstation'] = $lanmanWorkstation
    }

    # =========================================================================
    # PHASE 8: SWITCH-SIDE RECOMMENDATIONS
    # =========================================================================
    Write-SubHeader "PHASE 8: Switch-Side Verification Commands"

    Write-Host ""
    Write-Host "  Run these commands on the Cisco switch to verify 802.1X is configured:" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  show authentication sessions interface <port>" -ForegroundColor White
    Write-Host "  show dot1x interface <port> details" -ForegroundColor White
    Write-Host "  show dot1x all" -ForegroundColor White
    Write-Host "  debug dot1x all  (caution in production)" -ForegroundColor White
    Write-Host ""

    $macAddress = if ($netAdapter) { $netAdapter.MacAddress -replace '-', '.' -replace '(.{4})', '$1.' -TrimEnd('.') } else { "unknown" }
    Write-Host "  Client MAC (Cisco format): $macAddress" -ForegroundColor Yellow
    Write-Host ""

    Write-Host "  Common switch-side issues:" -ForegroundColor Gray
    Write-Host "    - dot1x system-auth-control not enabled globally" -ForegroundColor Gray
    Write-Host "    - Port not configured: authentication port-control auto" -ForegroundColor Gray
    Write-Host "    - RADIUS server not configured or unreachable" -ForegroundColor Gray
    Write-Host "    - Port in err-disabled state" -ForegroundColor Gray

    # =========================================================================
    # SUMMARY AND RECOMMENDATIONS
    # =========================================================================
    Write-Header "DIAGNOSIS SUMMARY"

    if ($criticalFailure) {
        $results.FailurePoint = "SUPPLICANT_SIDE"
        Write-Host ""
        Write-Host "  VERDICT: Problem is on the WINDOWS CLIENT side" -ForegroundColor Red
        Write-Host "  The supplicant is NOT sending EAP authentication requests." -ForegroundColor Red
        Write-Host ""

        Write-Host "  ROOT CAUSES IDENTIFIED:" -ForegroundColor Yellow
        foreach ($cause in $results.RootCause) {
            Write-Host "    - $cause" -ForegroundColor Yellow
        }

        Write-Host ""
        Write-Host "  RECOMMENDED ACTIONS:" -ForegroundColor Cyan
        foreach ($action in $results.Remediation) {
            Write-Host "    - $action" -ForegroundColor Cyan
        }
    } else {
        $results.FailurePoint = "NETWORK_OR_SWITCH_SIDE"
        Write-Host ""
        Write-Host "  VERDICT: Windows client appears correctly configured" -ForegroundColor Green
        Write-Host ""
        Write-Host "  If ISE still shows no EAP/certificate data, the problem is likely:" -ForegroundColor Yellow
        Write-Host "    1. Switch port not configured for 802.1X" -ForegroundColor Yellow
        Write-Host "    2. RADIUS traffic not reaching ISE (firewall, routing)" -ForegroundColor Yellow
        Write-Host "    3. Switch not sending EAP requests to client (check debug dot1x)" -ForegroundColor Yellow
        Write-Host "    4. Physical layer issue (cable, port)" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  NEXT STEPS:" -ForegroundColor Cyan
        Write-Host "    1. On switch: show authentication sessions interface <port>" -ForegroundColor Cyan
        Write-Host "    2. On switch: debug dot1x all (watch for EAPOL frames)" -ForegroundColor Cyan
        Write-Host "    3. On ISE: Check RADIUS Live Logs for any traffic from switch" -ForegroundColor Cyan
        Write-Host "    4. On Windows: Run -Action NetworkCapture to capture EAPOL frames" -ForegroundColor Cyan
    }

    Write-Host ""
    Write-Host "  TIP: Run with -Action NetworkCapture, reproduce the issue, then" -ForegroundColor Gray
    Write-Host "       check the capture in Wireshark for EAPOL frames." -ForegroundColor Gray
    Write-Host "       Filter: 'eapol' - you should see EAPOL-Start from the client." -ForegroundColor Gray

    return $results
}

# ============================================================================
# NETWORK CAPTURE FUNCTIONS
# ============================================================================

function Invoke-NetworkCapture {
    $traceFile = Join-Path $OutputPath "8021x-trace_$(Get-Date -Format 'yyyyMMdd_HHmmss').etl"

    if ($StopCapture) {
        Write-Header "STOPPING NETWORK CAPTURE"

        try {
            $stopResult = netsh trace stop 2>&1
            Write-Host $stopResult -ForegroundColor Gray

            # Find the most recent ETL file
            $etlFiles = Get-ChildItem -Path $OutputPath -Filter "*.etl" -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending |
                Select-Object -First 1

            if ($etlFiles) {
                Write-Status -Check "Capture Stopped" -Status "PASS" -Detail $etlFiles.FullName

                # Try to convert to pcapng if pktmon is available
                try {
                    $pcapFile = $etlFiles.FullName -replace '\.etl$', '.pcapng'
                    pktmon etl2pcap $etlFiles.FullName -o $pcapFile 2>&1 | Out-Null
                    if (Test-Path $pcapFile) {
                        Write-Status -Check "Converted to pcapng" -Status "PASS" -Detail $pcapFile
                    }
                } catch {
                    Write-Status -Check "pcapng Conversion" -Status "INFO" -Detail "pktmon not available, use Network Monitor for ETL"
                }
            }
        } catch {
            Write-Status -Check "Stop Capture" -Status "FAIL" -Detail $_.Exception.Message
        }
    }
    else {
        Write-Header "STARTING NETWORK CAPTURE"

        if (-not (Test-Path $OutputPath)) {
            New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        }

        Write-Host "  Trace file: $traceFile" -ForegroundColor Gray
        Write-Host ""

        try {
            $startResult = netsh trace start scenario=lan,wlan,InternetClient capture=yes tracefile="$traceFile" maxsize=500 2>&1

            if ($startResult -match "Trace configuration:" -or $startResult -match "started") {
                Write-Status -Check "Capture Started" -Status "PASS" -Detail "Capturing EAPOL, 802.1X, and network traffic"
                Write-Host ""
                Write-Host "  Reproduce the authentication issue now." -ForegroundColor Cyan
                Write-Host "  When done, run: .\Invoke-8021XDiagnostics.ps1 -Action NetworkCapture -StopCapture" -ForegroundColor Yellow
            } else {
                Write-Status -Check "Start Capture" -Status "FAIL" -Detail ($startResult | Out-String)
            }
        } catch {
            Write-Status -Check "Start Capture" -Status "FAIL" -Detail $_.Exception.Message
        }
    }
}

# ============================================================================
# FULL DIAGNOSTIC
# ============================================================================

function Invoke-FullDiagnostic {
    $startTime = Get-Date
    $sessionPath = Initialize-OutputDirectory

    Write-Host ""
    Write-Host "  802.1X EAP-TLS FULL DIAGNOSTIC" -ForegroundColor Cyan
    Write-Host "  ==============================" -ForegroundColor Cyan
    Write-Host "  Computer: $env:COMPUTERNAME"
    Write-Host "  Time: $startTime"
    Write-Host "  Output: $sessionPath"
    Write-Host ""

    $results = @{
        StartTime = $startTime
        ComputerName = $env:COMPUTERNAME
        SessionPath = $sessionPath
    }

    # Run all checks
    $results['Certificates'] = Invoke-CertificateCheck -SpecificThumbprint $Thumbprint
    $results['Configuration'] = Invoke-ConfigAudit
    $results['Events'] = Invoke-EventAnalysis

    # Overall Assessment
    Write-Header "DIAGNOSTIC SUMMARY"

    $issues = @()

    # Check for certificate issues
    if ($results.Certificates) {
        $certIssues = $results.Certificates | Where-Object {
            $_.Checks.Values -contains 'FAIL'
        }
        if ($certIssues) {
            $issues += "Certificate issues detected"
        }
    } else {
        $issues += "No 802.1X certificates found"
    }

    # Check for config issues
    if (-not $results.Configuration.Services['dot3svc'] -or
        $results.Configuration.Services['dot3svc'] -ne 'Running') {
        $issues += "Wired AutoConfig service not running"
    }

    # Check for recent failures
    if ($results.Events.RecentFailures.Count -gt 0) {
        $issues += "$($results.Events.RecentFailures.Count) authentication failures in last $Hours hours"
    }

    if ($issues.Count -eq 0) {
        Write-Host "  Overall Status: " -NoNewline
        Write-Host "HEALTHY" -ForegroundColor Green
        Write-Host ""
        Write-Host "  No critical issues detected on the Windows client side." -ForegroundColor Gray
        Write-Host "  If authentication is still failing, investigate ISE server-side." -ForegroundColor Gray
    } else {
        Write-Host "  Overall Status: " -NoNewline
        Write-Host "ISSUES DETECTED" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Findings:" -ForegroundColor Yellow
        foreach ($issue in $issues) {
            Write-Host "    - $issue" -ForegroundColor Yellow
        }
    }

    # Save results
    $results | ConvertTo-Json -Depth 10 | Out-File (Join-Path $sessionPath "DiagnosticResults.json")

    Write-Host ""
    Write-Host "  Full results saved to: $sessionPath" -ForegroundColor Cyan

    $endTime = Get-Date
    $duration = $endTime - $startTime
    Write-Host "  Diagnostic completed in $([math]::Round($duration.TotalSeconds, 1)) seconds" -ForegroundColor Gray

    return $results
}

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

# Banner
Write-Host ""
Write-Host "  ╔═══════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "  ║         802.1X EAP-TLS Diagnostics Tool v$($Script:Config.Version)              ║" -ForegroundColor Cyan
Write-Host "  ║               Windows 10/11 + Cisco ISE                       ║" -ForegroundColor Cyan
Write-Host "  ╚═══════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan

# Auto-detect interface if not specified
if (-not $Interface) {
    $interfaces = Get-8021XInterfaces
    if ($interfaces) {
        $Interface = $interfaces[0].Name
    } else {
        $Interface = "Ethernet"  # Default fallback
    }
}

# Execute requested action
switch ($Action) {
    'FullDiagnostic' {
        $result = Invoke-FullDiagnostic
    }
    'CertCheck' {
        $result = Invoke-CertificateCheck -SpecificThumbprint $Thumbprint
    }
    'ConfigAudit' {
        $result = Invoke-ConfigAudit
    }
    'EventAnalysis' {
        $result = Invoke-EventAnalysis
    }
    'QuickTriage' {
        $result = Invoke-QuickTriage
    }
    'ExportForISE' {
        $result = Invoke-ExportForISE
    }
    'MonitorMode' {
        $result = Invoke-MonitorMode
    }
    'CertExpiration' {
        $result = Invoke-CertExpirationCheck
    }
    'NetworkCapture' {
        $result = Invoke-NetworkCapture
    }
    'PreISECheck' {
        $result = Invoke-PreISECheck
    }
}

Write-Host ""
