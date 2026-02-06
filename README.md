# Chrysalis IOC Scanner

PowerShell script to detect indicators of compromise (IOCs) from the **Chrysalis backdoor**, deployed by the Chinese APT group **Lotus Blossom** through a supply chain attack on [Notepad++](https://notepad-plus-plus.org/) (June–December 2025).

## Background

In February 2026, [Rapid7 Labs](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit/) published a detailed analysis of a sophisticated backdoor dubbed *Chrysalis*, delivered through a compromised Notepad++ update infrastructure. The attackers gained access to the hosting provider's server and selectively redirected update traffic to malicious servers, delivering a full-featured backdoor with remote shell, file exfiltration, and persistence capabilities.

**Timeline:** The hosting provider was compromised from June to September 2025, with residual access maintained until December 2, 2025.

**Who is at risk:** Anyone who updated Notepad++ via the built-in updater (GUP.exe) between June and December 2025 — particularly users in Southeast Asia and Central America (government, telecom, aviation, critical infrastructure, and media sectors).

More information:
- [Rapid7 — The Chrysalis Backdoor: A Deep Dive into Lotus Blossom's toolkit](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit/)
- [Notepad++ — Hijacked Incident Info Update](https://notepad-plus-plus.org/news/hijacked-incident-info-update/)
- [Kaspersky — Notepad++ Supply Chain Attack](https://securelist.com/notepad-supply-chain-attack/118708/)

## What This Script Does

The scanner performs **12 read-only checks** — it does not modify, delete, or create anything on your system (unless you explicitly request an HTML report).

| # | Check | What it looks for |
|---|-------|-------------------|
| 1 | File System | Malicious paths: `%AppData%\Bluetooth\*`, `ProgramData\USOShared\*` |
| 1b | Cleanup Script | `u.bat` — self-deletion artifact left by the backdoor |
| 2 | Hash Scan | SHA256 matches against 11 known malicious file hashes |
| 3 | Registry | Persistence via Run/RunOnce keys (with whitelist for known apps) |
| 4 | Services | Windows services with suspicious paths (with whitelist) |
| 5 | Mutex | `Global\Jdhfv_1.0.1` — active backdoor indicator |
| 6 | Network | Active TCP connections to known C2 IP addresses |
| 7 | DNS Cache | Recent lookups for C2 domains |
| 8 | Processes | Running processes matching backdoor names/paths |
| 9 | Notepad++ | Version check — versions below 8.8.9 are vulnerable |
| 10 | Event Logs | Security (4688) and Sysmon (Events 1, 3, 22) for IOC patterns |
| 11 | Scheduled Tasks | Task actions referencing malicious paths |
| 12 | Hosts File | Whether C2 domains are already blocked |

## Known IOCs

### C2 Infrastructure

| Type | Value | Context |
|------|-------|---------|
| Domain | `api.skycloudcenter.com` | Chrysalis C2 (mimics DeepSeek API format) |
| Domain | `api.wiresguard.com` | Cobalt Strike beacon |
| IP | `61.4.102.97` | skycloudcenter.com — Malaysia |
| IP | `95.179.213.0` | Initial `update.exe` download |
| IP | `59.110.7.32` | Cobalt Strike beacon (Loader 1) |
| IP | `124.222.137.114` | Cobalt Strike beacon (Loader 2) |
| Ports | `443`, `8880`, `9999` | C2 communication |

### File Hashes (SHA256)

| File | Hash |
|------|------|
| `log.dll` (sideloaded) | `3bdc4c0637591533f1d4198a72a33426c01f69bd2e15ceee547866f65e26b7ad` |
| `BluetoothService.exe` (renamed Bitdefender) | `2da00de67720f5f13b17e9d985fe70f10f153da60c9ab1086fe58f069a156924` |
| `BluetoothService` (encrypted shellcode) | `77bfea78def679aa1117f569a35e8fd1542df21f7e00e27f192c907e61d63a2e` |
| Loader 1 | `0a9b8df968df41920b6ff07785cbfebe8bda29e6b512c94a3b2a83d10014d2fd` |
| Loader 2 | `e7cd605568c38bd6e0aba31045e1633205d0598c607a855e2e1bca4cca1c6eda` |
| Loader 3 (`ConsoleApplication2.exe`) | `b4169a831292e245ebdffedd5820584d73b129411546e7d3eccf4663d5fc5be3` |
| Loader 4 | `fcc2765305bcd213b7558025b2039df2265c3e0b6401e4833123c461df2de51a` |

### Other Indicators

| Type | Value |
|------|-------|
| Mutex | `Global\Jdhfv_1.0.1` |
| Hidden directory | `%AppData%\Bluetooth` |
| DLL sideloading | `log.dll` loaded by renamed Bitdefender binary |
| Tiny C Compiler | `svchost.exe` in `ProgramData\USOShared` (renamed `tcc.exe`) |

## Usage

### Basic scan (console output)

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Invoke-ChrysalisScan.ps1
```

### With HTML report

```powershell
.\Invoke-ChrysalisScan.ps1 -ReportPath "$env:USERPROFILE\Desktop\chrysalis_report.html"
```

### Quick scan (skip event logs)

```powershell
.\Invoke-ChrysalisScan.ps1 -SkipEventLogs
```

> **Note:** Run as Administrator for full access to Security event logs and service details.

## Output

The scanner uses color-coded output:

- 🟢 `[OK]` — Clean, no issues
- 🔵 `[i]` — Informational (known safe apps, recommendations)
- 🟡 `[!]` — Warning (e.g., vulnerable Notepad++ version)
- 🔴 `[!!!]` — Critical finding (potential compromise indicator)

The summary includes specific IOCs for firewall/router log checks:

```
CHECK FIREWALL/MIKROTIK LOGS FOR THESE IOCs:
   C2 IPs:     61.4.102.97 | 95.179.213.0 | 59.110.7.32 | 124.222.137.114
   C2 Domains: api.skycloudcenter.com | api.wiresguard.com
   Ports:      443 (HTTPS), 8880, 9999
```

## MikroTik Firewall Rules

If you use MikroTik routers, you can proactively block C2 traffic:

```routeros
/ip firewall address-list
add list=chrysalis_c2 address=61.4.102.97 comment="Chrysalis C2 - skycloudcenter"
add list=chrysalis_c2 address=95.179.213.0 comment="Chrysalis - update.exe source"
add list=chrysalis_c2 address=59.110.7.32 comment="Cobalt Strike beacon"
add list=chrysalis_c2 address=124.222.137.114 comment="Cobalt Strike beacon"

/ip firewall filter
add chain=forward dst-address-list=chrysalis_c2 action=drop log=yes log-prefix="CHRYSALIS_C2" comment="Block Chrysalis C2"

/ip dns static
add name=api.skycloudcenter.com address=0.0.0.0 comment="Block Chrysalis C2 domain"
add name=api.wiresguard.com address=0.0.0.0 comment="Block Cobalt Strike domain"
```

## Immediate Response

If the scanner detects critical findings:

1. **Disconnect** the machine from the network immediately
2. **Do NOT shut down** — preserve volatile evidence (RAM, network state)
3. **Capture a memory dump** using tools like [winpmem](https://github.com/Velocidex/WinPmem)
4. **Check firewall logs** for connections to the C2 IPs/domains listed above
5. **Engage incident response** — this is a state-sponsored APT, not commodity malware

## Limitations

- The scanner checks for **known IOCs only** — a customized or updated variant may not be detected
- Locked files (in use by other processes) are silently skipped during hash scanning
- DNS cache entries are volatile and may have been flushed
- Without Sysmon installed, event log coverage is limited to Security log process creation events (4688)
- The attack was **highly targeted** — most Notepad++ users were not affected

## Requirements

- Windows 10/11 or Windows Server 2016+
- PowerShell 5.1 or later
- Administrator privileges recommended (for full event log and service access)

## License

MIT License — free to use, modify, and distribute.

## Credits

- **Rapid7 Labs** and **Rapid7 MDR** — original Chrysalis backdoor analysis
- **Kaspersky** — additional IOCs and analysis
- **Notepad++ / Don Ho** — incident disclosure and transparency
- Scanner generated with assistance from **Claude** (Anthropic)
