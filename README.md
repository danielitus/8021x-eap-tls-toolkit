# 802.1X EAP-TLS Diagnostics Toolkit

Comprehensive troubleshooting toolkit for 802.1X EAP-TLS (certificate-based) authentication failures in enterprise environments using **Cisco ISE** and **Windows 10/11** clients.

## Overview

This toolkit provides:

1. **PowerShell Diagnostic Script** (`Invoke-8021XDiagnostics.ps1`) - All-in-one diagnostic tool for Windows clients
2. **Troubleshooting Guide** (`802.1X-EAP-TLS-Troubleshooting-Guide.md`) - Comprehensive reference documentation

## Quick Start

```powershell
# Run as Administrator
.\Invoke-8021XDiagnostics.ps1

# Quick health check
.\Invoke-8021XDiagnostics.ps1 -Action QuickTriage

# ISE shows no EAP/certificate data? Run this:
.\Invoke-8021XDiagnostics.ps1 -Action PreISECheck
```

## PowerShell Script Actions

| Action | Description |
|--------|-------------|
| `FullDiagnostic` | Complete diagnostic suite (default) - certificates, config, events |
| `QuickTriage` | Fast 30-second health check with recommendations |
| `PreISECheck` | **Diagnose why ISE sees no EAP/certificate** - supplicant not sending |
| `CertCheck` | Deep certificate analysis - validity, chain, private key, EKU |
| `ConfigAudit` | 802.1X profile and service configuration audit |
| `EventAnalysis` | Windows event log analysis for auth events |
| `ExportForISE` | Create ZIP package for ISE team correlation |
| `MonitorMode` | Live monitoring for authentication failures |
| `CertExpiration` | Check for expiring certificates |
| `NetworkCapture` | Start/stop network trace capture |

## Common Scenarios

### Scenario 1: ISE Shows No EAP/Certificate Data

**Symptom:** ISE Live Logs show authentication attempts but no EAP exchange or certificate information.

**Diagnosis:** The Windows supplicant is not sending authentication requests.

```powershell
.\Invoke-8021XDiagnostics.ps1 -Action PreISECheck
```

This checks 8 phases:
1. Windows supplicant services (dot3svc, EapHost)
2. 802.1X profile configuration
3. Certificate availability and usability
4. Certificate selection criteria in profile
5. Network interface state
6. Recent 802.1X events
7. Group Policy interference
8. Switch-side verification commands

### Scenario 2: Certificate Issues

**Symptom:** ISE rejects with certificate-related errors (12305, 12306, 12307, etc.)

```powershell
.\Invoke-8021XDiagnostics.ps1 -Action CertCheck
```

Validates:
- Certificate validity dates
- Private key accessibility
- Client Authentication EKU (1.3.6.1.5.5.7.3.2)
- Certificate chain
- Subject Alternative Name
- ISE serial number format conversion

### Scenario 3: Intermittent Failures

**Symptom:** Authentication works sometimes, fails other times.

```powershell
# Start monitoring
.\Invoke-8021XDiagnostics.ps1 -Action MonitorMode -MonitorInterval 30

# Or analyze recent events
.\Invoke-8021XDiagnostics.ps1 -Action EventAnalysis -Hours 48
```

### Scenario 4: Preparing Data for ISE Team

**Need:** Provide certificate and configuration data to ISE administrators.

```powershell
.\Invoke-8021XDiagnostics.ps1 -Action ExportForISE -OutputPath C:\Support
```

Creates a ZIP with:
- Certificate details (CSV/JSON)
- Exported certificates (.cer files)
- 802.1X profiles (XML)
- Event logs
- MAC addresses for ISE search
- ISE correlation instructions

### Scenario 5: Packet Capture

**Need:** Capture EAPOL frames for Wireshark analysis.

```powershell
# Start capture
.\Invoke-8021XDiagnostics.ps1 -Action NetworkCapture

# Reproduce the issue...

# Stop and convert to pcapng
.\Invoke-8021XDiagnostics.ps1 -Action NetworkCapture -StopCapture
```

## Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `-Action` | Diagnostic action to perform | `FullDiagnostic` |
| `-Interface` | Network interface name | Auto-detected |
| `-Thumbprint` | Specific certificate to analyze | Auto-detected |
| `-Hours` | Hours to look back in event logs | `24` |
| `-OutputPath` | Directory for output files | `C:\Temp\8021X-Diagnostics` |
| `-ExpirationWarningDays` | Days before expiration to warn | `30` |
| `-MonitorInterval` | Seconds between checks in monitor mode | `60` |
| `-StopCapture` | Stop an active network capture | - |

## Requirements

- Windows 10 or Windows 11
- PowerShell 5.1 or later
- Administrator privileges
- Wired AutoConfig service (dot3svc) for wired 802.1X
- WLAN AutoConfig service (wlansvc) for wireless 802.1X

## ISE Correlation

The script converts Windows certificate serial numbers to ISE format:

| Windows Format | ISE Format |
|----------------|------------|
| `1A00000012345678901234560001` | `1a:00:00:00:12:34:56:78:90:12:34:56:00:01` |

Use the ISE format to search in:
- Operations > RADIUS > Live Logs
- Filter by Endpoint ID (MAC) or Identity (hostname)

## Troubleshooting Guide

See [802.1X-EAP-TLS-Troubleshooting-Guide.md](802.1X-EAP-TLS-Troubleshooting-Guide.md) for:

- Detailed CLI commands for Windows, Cisco switches, and ISE
- Decision tree for quick triage
- Top 10 common root causes with fixes
- Packet capture analysis guide
- Proactive monitoring recommendations

## Common ISE Failure Codes

| Code | Meaning | Likely Cause |
|------|---------|--------------|
| 12304 | Certificate not found | Windows not sending certificate |
| 12305 | Chain error | Missing CA in ISE trust store |
| 12306 | Revoked | Certificate on CRL |
| 12307 | Expired | Certificate past validity date |
| 12320 | EKU failed | Missing Client Authentication EKU |
| 12321 | Subject mismatch | CN/SAN doesn't match ISE policy |

## Contributing

Contributions welcome! Please submit issues and pull requests.
