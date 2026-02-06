#Requires -Version 5.1
<#
.SYNOPSIS
    Chrysalis Backdoor IOC Scanner v1.4
    Based on Rapid7 research: Lotus Blossom APT / Notepad++ supply chain attack (Jun-Dec 2025)

.DESCRIPTION
    Checks for indicators of compromise related to the Chrysalis backdoor.

.NOTES
    Author:  Generated with Claude (Anthropic)
    Date:    2026-02-06
    Sources: https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit/
             https://notepad-plus-plus.org/news/hijacked-incident-info-update/

.EXAMPLE
    .\Invoke-ChrysalisScan.ps1
    .\Invoke-ChrysalisScan.ps1 -ReportPath "$env:USERPROFILE\Desktop\chrysalis_report.html"
    .\Invoke-ChrysalisScan.ps1 -SkipEventLogs
#>

[CmdletBinding()]
param(
    [string]$ReportPath,
    [switch]$SkipEventLogs,
    [int]$EventLogMaxEvents = 5000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

# ── Known IOCs ───────────────────────────────────────────────────────────────
$C2_Domains = @(
    'api.skycloudcenter.com'
    'api.wiresguard.com'
)

$C2_IPs = @(
    '61.4.102.97'
    '95.179.213.0'
    '59.110.7.32'
    '124.222.137.114'
)

$MaliciousHashes = @{
    'log.dll (sideloaded DLL)'                     = '3bdc4c0637591533f1d4198a72a33426c01f69bd2e15ceee547866f65e26b7ad'
    'BluetoothService.exe (renamed Bitdefender)'    = '2da00de67720f5f13b17e9d985fe70f10f153da60c9ab1086fe58f069a156924'
    'BluetoothService (encrypted shellcode)'        = '77bfea78def679aa1117f569a35e8fd1542df21f7e00e27f192c907e61d63a2e'
    'NSIS script'                                   = '8ea8b83645fba6e23d48075a0d3fc73ad2ba515b4536710cda4f1f232718f53e'
    'Loader 1'                                      = '0a9b8df968df41920b6ff07785cbfebe8bda29e6b512c94a3b2a83d10014d2fd'
    'Loader 2'                                      = 'e7cd605568c38bd6e0aba31045e1633205d0598c607a855e2e1bca4cca1c6eda'
    'Loader 3 (ConsoleApplication2.exe)'            = 'b4169a831292e245ebdffedd5820584d73b129411546e7d3eccf4663d5fc5be3'
    'Loader 4'                                      = 'fcc2765305bcd213b7558025b2039df2265c3e0b6401e4833123c461df2de51a'
    'Shellcode (Loader 1)'                          = '4c2ea8193f4a5db63b897a2d3ce127cc5d89687f380b97a1d91e0c8db542e4f8'
    'Shellcode (Loader 3 and 4)'                    = '7add554a98d3a99b319f2127688356c1283ed073a084805f14e33b4f6a6126fd'
    'Shellcode (Loader 2)'                          = '078a9e5c6c787e5532a7e728720cbafee9021bfec4a30e3c2be110748d7c43c5'
}

$MutexName = 'Global\Jdhfv_1.0.1'

$SuspiciousPaths = @(
    "$env:APPDATA\Bluetooth"
    "$env:APPDATA\Bluetooth\BluetoothService.exe"
    "$env:APPDATA\Bluetooth\log.dll"
    "$env:APPDATA\Bluetooth\BluetoothService"
    "$env:ProgramData\USOShared\svchost.exe"
    "$env:ProgramData\USOShared\libtcc.dll"
    "$env:ProgramData\USOShared\conf.c"
)

# ── Helpers ──────────────────────────────────────────────────────────────────
$Findings = [System.Collections.ArrayList]::new()

function Add-Finding {
    param(
        [string]$Category,
        [ValidateSet('CRITICAL','WARNING','INFO','CLEAN')]
        [string]$Severity,
        [string]$Message,
        [string]$Detail = ''
    )
    $null = $script:Findings.Add([PSCustomObject]@{
        Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Category  = $Category
        Severity  = $Severity
        Message   = $Message
        Detail    = $Detail
    })

    $color = switch ($Severity) {
        'CRITICAL' { 'Red' }
        'WARNING'  { 'Yellow' }
        'INFO'     { 'Cyan' }
        'CLEAN'    { 'Green' }
    }
    $icon = switch ($Severity) {
        'CRITICAL' { '[!!!]' }
        'WARNING'  { '[!]  ' }
        'INFO'     { '[i]  ' }
        'CLEAN'    { '[OK] ' }
    }
    Write-Host "$icon " -ForegroundColor $color -NoNewline
    Write-Host "$Category - " -ForegroundColor White -NoNewline
    Write-Host $Message -ForegroundColor $color
    if ($Detail) {
        Write-Host "      $Detail" -ForegroundColor DarkGray
    }
}

function Write-Banner {
    param([string]$Text)
    $line = '-' * 70
    Write-Host ""
    Write-Host $line -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host $line -ForegroundColor DarkCyan
}

# ── Start ────────────────────────────────────────────────────────────────────
Clear-Host
Write-Host ''
Write-Host '   +================================================================+' -ForegroundColor Cyan
Write-Host '   |        Chrysalis Backdoor - IOC Scanner v1.4                   |' -ForegroundColor Cyan
Write-Host '   |        Lotus Blossom APT / Notepad++ Supply Chain              |' -ForegroundColor Cyan
Write-Host '   |        Based on Rapid7 Labs and Kaspersky research             |' -ForegroundColor Cyan
Write-Host '   +================================================================+' -ForegroundColor Cyan
Write-Host ''
Write-Host "  Scan started: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
Write-Host "  Hostname:     $env:COMPUTERNAME" -ForegroundColor DarkGray
Write-Host "  User:         $env:USERNAME" -ForegroundColor DarkGray
Write-Host ""

# ═══════════════════════════════════════════════════════════════════════════════
# 1. FILE SYSTEM CHECKS
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '1. File System - Known Malicious Paths'

foreach ($path in $SuspiciousPaths) {
    if (Test-Path $path) {
        $item = Get-Item $path -Force
        $hash = ''
        if (-not $item.PSIsContainer) {
            $hash = (Get-FileHash $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        }
        $detail = ''
        if ($hash) {
            $detail = "SHA256: $hash | Size: $($item.Length) bytes | Modified: $($item.LastWriteTime)"
        } else {
            $isHidden = [bool]($item.Attributes -band [IO.FileAttributes]::Hidden)
            $detail = "Directory exists (hidden: $isHidden)"
        }
        Add-Finding -Category 'FileSystem' -Severity 'CRITICAL' -Message "FOUND: $path" -Detail $detail
    }
    else {
        Add-Finding -Category 'FileSystem' -Severity 'CLEAN' -Message "Not found: $path"
    }
}

# Scan for u.bat (self-cleanup script)
Write-Banner '1b. File System - Cleanup Script (u.bat)'
$ubat = Get-ChildItem -Path "$env:SystemDrive\" -Filter 'u.bat' -Recurse -Force -Depth 3 -ErrorAction SilentlyContinue
if ($ubat) {
    foreach ($f in $ubat) {
        $preview = Get-Content $f.FullName -First 3 -ErrorAction SilentlyContinue
        $previewStr = ($preview | Out-String).Trim()
        Add-Finding -Category 'FileSystem' -Severity 'WARNING' `
            -Message "Found u.bat at: $($f.FullName)" `
            -Detail "Content preview: $previewStr"
    }
}
else {
    Add-Finding -Category 'FileSystem' -Severity 'CLEAN' -Message 'No u.bat cleanup scripts found'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 2. HASH MATCHING
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '2. Hash Scan - Common Directories'

$scanDirs = @(
    "$env:APPDATA\Bluetooth"
    "$env:ProgramData\USOShared"
    "$env:USERPROFILE\Downloads"
    "$env:TEMP"
    "$env:ProgramData"
)

$knownHashSet = [System.Collections.Generic.HashSet[string]]::new(
    [StringComparer]::OrdinalIgnoreCase
)
foreach ($v in $MaliciousHashes.Values) { $null = $knownHashSet.Add($v) }

$hashMatches = 0
$totalScanned = 0
$totalSkipped = 0

foreach ($dir in $scanDirs) {
    if (-not (Test-Path $dir)) { continue }

    $dirName = $dir
    # Shorten display name for readability
    if ($dir -eq $env:TEMP) { $dirName = '%TEMP%' }
    elseif ($dir -eq "$env:USERPROFILE\Downloads") { $dirName = 'Downloads' }
    elseif ($dir -eq "$env:ProgramData\USOShared") { $dirName = 'ProgramData\USOShared' }
    elseif ($dir -eq "$env:ProgramData") { $dirName = 'ProgramData' }
    elseif ($dir -eq "$env:APPDATA\Bluetooth") { $dirName = 'AppData\Bluetooth' }

    $files = @(Get-ChildItem $dir -File -Recurse -Force -Depth 2 -ErrorAction SilentlyContinue)
    $fileCount = $files.Count
    $dirScanned = 0
    $dirSkipped = 0

    Write-Host "  Scanning $dirName ($fileCount files)... " -ForegroundColor DarkGray -NoNewline

    foreach ($file in $files) {
        # Get hash silently - no error output for locked files
        $hashResult = Get-FileHash $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
        if ($hashResult) {
            $dirScanned++
            if ($knownHashSet.Contains($hashResult.Hash)) {
                $label = ($MaliciousHashes.GetEnumerator() | Where-Object { $_.Value -eq $hashResult.Hash }).Key
                Write-Host '' # newline after progress
                Add-Finding -Category 'HashMatch' -Severity 'CRITICAL' `
                    -Message "HASH MATCH: $($file.FullName)" `
                    -Detail "Matches: $label | SHA256: $($hashResult.Hash)"
                $hashMatches++
            }
        }
        else {
            $dirSkipped++
        }
    }

    $totalScanned += $dirScanned
    $totalSkipped += $dirSkipped
    Write-Host "$dirScanned scanned, $dirSkipped skipped (locked)" -ForegroundColor DarkGray
}

Write-Host ''
if ($hashMatches -eq 0) {
    Add-Finding -Category 'HashMatch' -Severity 'CLEAN' `
        -Message "No known malicious hashes found ($totalScanned files scanned, $totalSkipped skipped)"
}

# ═══════════════════════════════════════════════════════════════════════════════
# 3. REGISTRY PERSISTENCE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '3. Registry Persistence - Run Keys'

$regPaths = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)

$suspiciousKeywords = @('Bluetooth', 'BluetoothService', 'AppData', 'USOShared', 'update.exe')

# Known legitimate apps that use AppData paths - not indicators of compromise
$knownSafeApps = @(
    '*Viber*', '*Microsoft\WindowsApps*', '*MSTeams*', '*ms-teams*',
    '*Spotify*', '*Discord*', '*Slack*', '*Telegram*', '*WhatsApp*',
    '*Signal*', '*OneDrive*', '*Dropbox*', '*Google\Chrome*',
    '*Mozilla\Firefox*', '*Opera*', '*Brave*', '*Edge*',
    '*Steam*', '*Epic Games*', '*Zoom*', '*Skype*',
    '*Visual Studio Code*', '*VSCode*', '*GitHubDesktop*',
    '*1Password*', '*Bitwarden*', '*KeePass*', '*NordVPN*',
    '*ExpressVPN*', '*WireGuard*', '*OpenVPN*'
)

foreach ($regPath in $regPaths) {
    $props = Get-ItemProperty $regPath -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
        $val = $_.Value
        $matched = $suspiciousKeywords | Where-Object { $val -like "*$_*" }
        if ($matched) {
            # Check if this is a known safe application
            $isSafe = $false
            foreach ($safePattern in $knownSafeApps) {
                if ($val -like $safePattern) { $isSafe = $true; break }
            }
            $matchStr = $matched -join ', '
            if ($isSafe) {
                Add-Finding -Category 'Registry' -Severity 'INFO' `
                    -Message "Known app in Run key (safe): $($_.Name)" `
                    -Detail "$val"
            }
            else {
                Add-Finding -Category 'Registry' -Severity 'CRITICAL' `
                    -Message "Suspicious Run key in $regPath" `
                    -Detail "$($_.Name) = $val (matched: $matchStr)"
            }
        }
    }
}
Add-Finding -Category 'Registry' -Severity 'INFO' -Message 'Registry persistence check complete'

# ═══════════════════════════════════════════════════════════════════════════════
# 4. WINDOWS SERVICES
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '4. Windows Services - Suspicious Paths'

$services = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue |
    Where-Object {
        $_.PathName -like '*Bluetooth*' -or
        $_.PathName -like '*AppData*' -or
        $_.PathName -like '*USOShared*' -or
        $_.PathName -like '*BluetoothService*'
    }

if ($services) {
    # Known legitimate services that reference AppData/Bluetooth paths
    $knownSafeServices = @(
        '*Zoom*', '*ZoomCptService*', '*Spotify*', '*Discord*',
        '*Slack*', '*Teams*', '*Viber*', '*Telegram*',
        '*OneDrive*', '*Dropbox*', '*Google*', '*Adobe*',
        '*Steam*', '*Epic*', '*Skype*', '*NordVPN*',
        '*ExpressVPN*', '*Brave*', '*Opera*',
        '*bthserv*', '*BluetoothUserService*', '*BTAGService*'
    )
    foreach ($svc in $services) {
        $isSafe = $false
        foreach ($safePattern in $knownSafeServices) {
            if ($svc.Name -like $safePattern -or $svc.PathName -like $safePattern) {
                $isSafe = $true; break
            }
        }
        if ($isSafe) {
            Add-Finding -Category 'Services' -Severity 'INFO' `
                -Message "Known service (safe): $($svc.Name) [$($svc.State)]" `
                -Detail "Path: $($svc.PathName)"
        }
        else {
            Add-Finding -Category 'Services' -Severity 'CRITICAL' `
                -Message "Suspicious service: $($svc.Name) [$($svc.State)]" `
                -Detail "Path: $($svc.PathName)"
        }
    }
}
else {
    Add-Finding -Category 'Services' -Severity 'CLEAN' -Message 'No suspicious services found'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 5. MUTEX CHECK
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '5. Mutex - Global\Jdhfv_1.0.1'

try {
    $mutexExists = $false
    $mutex = [System.Threading.Mutex]::OpenExisting($MutexName)
    if ($mutex) {
        $mutexExists = $true
        $mutex.Close()
    }
}
catch [System.Threading.WaitHandleCannotBeOpenedException] {
    $mutexExists = $false
}
catch {
    if ($_.Exception.InnerException -is [System.UnauthorizedAccessException]) {
        $mutexExists = $true
    }
}

if ($mutexExists) {
    Add-Finding -Category 'Mutex' -Severity 'CRITICAL' `
        -Message "ACTIVE MUTEX DETECTED: $MutexName" `
        -Detail 'The Chrysalis backdoor appears to be RUNNING right now!'
}
else {
    Add-Finding -Category 'Mutex' -Severity 'CLEAN' -Message "Mutex not found: $MutexName"
}

# ═══════════════════════════════════════════════════════════════════════════════
# 6. NETWORK - Active Connections to C2
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '6. Network - Active Connections to Known C2'

$tcpConnections = Get-NetTCPConnection -ErrorAction SilentlyContinue
$c2Connections = $tcpConnections | Where-Object {
    $ip = $_.RemoteAddress
    $C2_IPs -contains $ip
}

if ($c2Connections) {
    foreach ($conn in $c2Connections) {
        $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        Add-Finding -Category 'Network' -Severity 'CRITICAL' `
            -Message "ACTIVE C2 CONNECTION: $($conn.RemoteAddress):$($conn.RemotePort)" `
            -Detail "State: $($conn.State) | PID: $($conn.OwningProcess) | Process: $($proc.ProcessName)"
    }
}
else {
    Add-Finding -Category 'Network' -Severity 'CLEAN' -Message 'No active connections to known C2 IPs'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 7. DNS CACHE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '7. DNS Cache - C2 Domain Lookups'

$dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue
$c2DnsHits = $dnsCache | Where-Object {
    foreach ($d in $C2_Domains) {
        if ($_.Entry -like "*$d*") { return $true }
    }
    return $false
}

if ($c2DnsHits) {
    foreach ($hit in $c2DnsHits) {
        Add-Finding -Category 'DNS' -Severity 'CRITICAL' `
            -Message "C2 domain in DNS cache: $($hit.Entry)" `
            -Detail "Data: $($hit.Data) | TTL: $($hit.TimeToLive)"
    }
}
else {
    Add-Finding -Category 'DNS' -Severity 'CLEAN' -Message 'No C2 domains found in DNS cache'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 8. RUNNING PROCESSES
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '8. Running Processes - Suspicious Names and Paths'

$suspiciousProcesses = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $p = $_
    ($p.ProcessName -eq 'BluetoothService') -or
    ($p.Path -like "*$env:APPDATA\Bluetooth*") -or
    ($p.Path -like '*USOShared*') -or
    ($p.ProcessName -eq 'tcc' -and $p.Path -like '*ProgramData*')
}

if ($suspiciousProcesses) {
    foreach ($p in $suspiciousProcesses) {
        Add-Finding -Category 'Processes' -Severity 'CRITICAL' `
            -Message "Suspicious process: $($p.ProcessName) (PID $($p.Id))" `
            -Detail "Path: $($p.Path) | Start: $($p.StartTime)"
    }
}
else {
    Add-Finding -Category 'Processes' -Severity 'CLEAN' -Message 'No suspicious processes detected'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 9. NOTEPAD++ VERSION CHECK
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '9. Notepad++ Version Check'

$nppPaths = @(
    "$env:ProgramFiles\Notepad++\notepad++.exe"
    "${env:ProgramFiles(x86)}\Notepad++\notepad++.exe"
    "$env:LOCALAPPDATA\Notepad++\notepad++.exe"
)

$nppFound = $false
foreach ($nppPath in $nppPaths) {
    if (Test-Path $nppPath) {
        $nppFound = $true
        $ver = (Get-Item $nppPath).VersionInfo
        $verStr = "$($ver.FileMajorPart).$($ver.FileMinorPart).$($ver.FileBuildPart)"
        $hash = (Get-FileHash $nppPath -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash

        $major = $ver.FileMajorPart
        $minor = $ver.FileMinorPart
        $build = $ver.FileBuildPart
        $isPatched = ($major -gt 8) -or ($major -eq 8 -and $minor -gt 8) -or ($major -eq 8 -and $minor -eq 8 -and $build -ge 9)

        if ($isPatched) {
            Add-Finding -Category 'Notepad++' -Severity 'INFO' `
                -Message "Version $verStr - updater security fixes present" `
                -Detail "Path: $nppPath | SHA256: $hash"
        }
        else {
            Add-Finding -Category 'Notepad++' -Severity 'WARNING' `
                -Message "Version $verStr - VULNERABLE to supply chain attack" `
                -Detail "Update to v8.9.1+ immediately! Path: $nppPath"
        }
    }
}
if (-not $nppFound) {
    Add-Finding -Category 'Notepad++' -Severity 'INFO' -Message 'Notepad++ not found on this system'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 9b. NOTEPAD++ AUTHENTICODE SIGNATURE
# ═══════════════════════════════════════════════════════════════════════════════
if ($nppFound) {
    Write-Banner '9b. Notepad++ Digital Signature Verification'

    # Check all relevant Notepad++ binaries
    $nppDir = Split-Path (($nppPaths | Where-Object { Test-Path $_ }) | Select-Object -First 1)
    $binariesToCheck = @(
        @{ Name = 'notepad++.exe'; Path = Join-Path $nppDir 'notepad++.exe' }
        @{ Name = 'GUP.exe (updater)'; Path = Join-Path $nppDir 'updater\GUP.exe' }
    )

    foreach ($bin in $binariesToCheck) {
        if (-not (Test-Path $bin.Path)) {
            Add-Finding -Category 'Signature' -Severity 'INFO' `
                -Message "$($bin.Name) not found at expected path" `
                -Detail $bin.Path
            continue
        }

        $sig = Get-AuthenticodeSignature $bin.Path -ErrorAction SilentlyContinue
        if (-not $sig) {
            Add-Finding -Category 'Signature' -Severity 'WARNING' `
                -Message "Could not check signature: $($bin.Name)" `
                -Detail $bin.Path
            continue
        }

        $status = $sig.Status
        $signer = $sig.SignerCertificate.Subject
        $issuer = $sig.SignerCertificate.Issuer
        $thumbprint = $sig.SignerCertificate.Thumbprint

        switch ($status) {
            'Valid' {
                # Check if signed by the expected publisher (Don Ho / Notepad++)
                if ($signer -match 'Don Ho|Notepad\+\+') {
                    Add-Finding -Category 'Signature' -Severity 'CLEAN' `
                        -Message "$($bin.Name) - Valid signature from legitimate publisher" `
                        -Detail "Signer: $signer | Thumbprint: $thumbprint"
                }
                else {
                    Add-Finding -Category 'Signature' -Severity 'CRITICAL' `
                        -Message "$($bin.Name) - Signed by UNEXPECTED publisher!" `
                        -Detail "Signer: $signer | Issuer: $issuer | Thumbprint: $thumbprint"
                }
            }
            'NotSigned' {
                Add-Finding -Category 'Signature' -Severity 'WARNING' `
                    -Message "$($bin.Name) - NOT digitally signed" `
                    -Detail "Path: $($bin.Path) - legitimate Notepad++ binaries should be signed"
            }
            'HashMismatch' {
                Add-Finding -Category 'Signature' -Severity 'CRITICAL' `
                    -Message "$($bin.Name) - SIGNATURE HASH MISMATCH! File may be tampered!" `
                    -Detail "Path: $($bin.Path) | Status: $status"
            }
            default {
                Add-Finding -Category 'Signature' -Severity 'WARNING' `
                    -Message "$($bin.Name) - Signature status: $status" `
                    -Detail "Signer: $signer | Path: $($bin.Path)"
            }
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════════
# 10. WINDOWS EVENT LOGS
# ═══════════════════════════════════════════════════════════════════════════════
if (-not $SkipEventLogs) {
    Write-Banner '10. Event Logs - Suspicious Process Execution'

    $keywords = @('BluetoothService', 'update\.exe.*95\.179', 'USOShared', 'svchost.*-nostdlib',
                   'conf\.c', 'log\.dll', 'skycloudcenter', 'wiresguard', 'GUP\.exe.*update')

    $pattern = ($keywords | ForEach-Object { "($_)" }) -join '|'

    Write-Host "  Scanning Security log (Event 4688)..." -ForegroundColor DarkGray
    $secEvents = Get-WinEvent -FilterHashtable @{
        LogName = 'Security'; Id = 4688
    } -MaxEvents $EventLogMaxEvents -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match $pattern }

    Write-Host "  Scanning Sysmon log (Event 1)..." -ForegroundColor DarkGray
    $sysmonEvents = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1
    } -MaxEvents $EventLogMaxEvents -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match $pattern }

    Write-Host "  Scanning Sysmon DNS queries (Event 22)..." -ForegroundColor DarkGray
    $sysmonDns = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 22
    } -MaxEvents $EventLogMaxEvents -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'skycloudcenter|wiresguard' }

    Write-Host "  Scanning Sysmon network connections (Event 3)..." -ForegroundColor DarkGray
    $c2Pattern = ($C2_IPs | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $sysmonNet = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3
    } -MaxEvents $EventLogMaxEvents -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match $c2Pattern }

    $allEvents = @()
    if ($secEvents)    { $allEvents += $secEvents }
    if ($sysmonEvents) { $allEvents += $sysmonEvents }
    if ($sysmonDns)    { $allEvents += $sysmonDns }
    if ($sysmonNet)    { $allEvents += $sysmonNet }

    if ($allEvents.Count -gt 0) {
        foreach ($evt in ($allEvents | Select-Object -First 20)) {
            $msgLine = ($evt.Message -split "`n")[0]
            Add-Finding -Category 'EventLog' -Severity 'WARNING' `
                -Message "Suspicious event: ID $($evt.Id) at $($evt.TimeCreated)" `
                -Detail $msgLine
        }
        if ($allEvents.Count -gt 20) {
            $remaining = $allEvents.Count - 20
            Add-Finding -Category 'EventLog' -Severity 'INFO' `
                -Message "... and $remaining more events found"
        }
    }
    else {
        Add-Finding -Category 'EventLog' -Severity 'CLEAN' -Message 'No suspicious events found in logs'
    }
}
else {
    Write-Banner '10. Event Logs - SKIPPED (-SkipEventLogs)'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 11. SCHEDULED TASKS
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '11. Scheduled Tasks - Suspicious Entries'

$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    $actions = $_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }
    $actionStr = $actions -join ' '
    $actionStr -like '*Bluetooth*' -or $actionStr -like '*USOShared*' -or
    $actionStr -like '*AppData*update*' -or $actionStr -like '*BluetoothService*'
}

if ($tasks) {
    foreach ($t in $tasks) {
        Add-Finding -Category 'ScheduledTask' -Severity 'CRITICAL' `
            -Message "Suspicious task: $($t.TaskName)" `
            -Detail "Path: $($t.TaskPath) | State: $($t.State)"
    }
}
else {
    Add-Finding -Category 'ScheduledTask' -Severity 'CLEAN' -Message 'No suspicious scheduled tasks found'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 12. HOSTS FILE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '12. Hosts File - C2 Domain Blocks'

$hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
$hostsContent = Get-Content $hostsFile -ErrorAction SilentlyContinue
$blocked = @()
foreach ($d in $C2_Domains) {
    $escapedD = [regex]::Escape($d)
    if ($hostsContent -match $escapedD) {
        $blocked += $d
    }
}

if ($blocked.Count -gt 0) {
    $blockedStr = $blocked -join ', '
    Add-Finding -Category 'HostsFile' -Severity 'INFO' `
        -Message "C2 domains already blocked in hosts file: $blockedStr"
}
else {
    Add-Finding -Category 'HostsFile' -Severity 'INFO' `
        -Message 'C2 domains are NOT blocked in hosts file. Consider adding them.' `
        -Detail 'Add lines: 0.0.0.0 api.skycloudcenter.com and 0.0.0.0 api.wiresguard.com'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 13. STARTUP FOLDERS
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '13. Startup Folders - Suspicious Entries'

$startupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
)

$startupSuspicious = $false
foreach ($startupDir in $startupPaths) {
    if (-not (Test-Path $startupDir)) { continue }
    $startupFiles = Get-ChildItem $startupDir -File -Force -ErrorAction SilentlyContinue
    foreach ($sf in $startupFiles) {
        # Skip common safe files
        if ($sf.Name -match '^\.(ini|desktop)$|^desktop\.ini$') { continue }

        $sfHash = (Get-FileHash $sf.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        $sfSig = Get-AuthenticodeSignature $sf.FullName -ErrorAction SilentlyContinue

        $sigInfo = 'N/A'
        if ($sfSig -and $sfSig.SignerCertificate) {
            $sigInfo = "$($sfSig.Status) - $($sfSig.SignerCertificate.Subject)"
        }
        elseif ($sfSig) {
            $sigInfo = "$($sfSig.Status)"
        }

        # Check if it matches known Chrysalis artifacts
        $isMalicious = $false
        if ($knownHashSet.Contains($sfHash)) { $isMalicious = $true }
        if ($sf.Name -match 'BluetoothService|log\.dll|update\.exe') { $isMalicious = $true }

        if ($isMalicious) {
            Add-Finding -Category 'Startup' -Severity 'CRITICAL' `
                -Message "Malicious file in Startup: $($sf.FullName)" `
                -Detail "SHA256: $sfHash | Signature: $sigInfo"
            $startupSuspicious = $true
        }
        else {
            Add-Finding -Category 'Startup' -Severity 'INFO' `
                -Message "Startup item: $($sf.Name)" `
                -Detail "Path: $($sf.FullName) | Signature: $sigInfo"
        }
    }
}
if (-not $startupSuspicious) {
    Add-Finding -Category 'Startup' -Severity 'CLEAN' -Message 'No suspicious files in Startup folders'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 14. WMI PERSISTENCE
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '14. WMI Event Subscriptions - Persistence Check'

$wmiSuspicious = $false

# Check EventFilter objects
$eventFilters = Get-WmiObject -Namespace 'root\subscription' -Class '__EventFilter' -ErrorAction SilentlyContinue
if ($eventFilters) {
    foreach ($ef in $eventFilters) {
        $query = $ef.Query
        $filterName = $ef.Name

        # Check if query references known Chrysalis IOCs
        $isMalicious = $false
        $matchedIOC = ''
        if ($query -match 'BluetoothService|USOShared|skycloudcenter|wiresguard|log\.dll|Jdhfv') {
            $isMalicious = $true
            $matchedIOC = $Matches[0]
        }

        if ($isMalicious) {
            Add-Finding -Category 'WMI' -Severity 'CRITICAL' `
                -Message "Malicious WMI EventFilter: $filterName" `
                -Detail "Query: $query (matched: $matchedIOC)"
            $wmiSuspicious = $true
        }
        else {
            Add-Finding -Category 'WMI' -Severity 'INFO' `
                -Message "WMI EventFilter found: $filterName" `
                -Detail "Query: $query"
        }
    }
}

# Check CommandLineEventConsumer objects (most common for APT persistence)
$cmdConsumers = Get-WmiObject -Namespace 'root\subscription' -Class 'CommandLineEventConsumer' -ErrorAction SilentlyContinue
if ($cmdConsumers) {
    foreach ($cc in $cmdConsumers) {
        $cmdLine = "$($cc.ExecutablePath) $($cc.CommandLineTemplate)"

        $isMalicious = $false
        if ($cmdLine -match 'BluetoothService|USOShared|AppData\\Bluetooth|log\.dll|skycloudcenter|wiresguard') {
            $isMalicious = $true
        }

        if ($isMalicious) {
            Add-Finding -Category 'WMI' -Severity 'CRITICAL' `
                -Message "Malicious WMI CommandLineEventConsumer: $($cc.Name)" `
                -Detail "Command: $cmdLine"
            $wmiSuspicious = $true
        }
        else {
            Add-Finding -Category 'WMI' -Severity 'INFO' `
                -Message "WMI CommandLineEventConsumer: $($cc.Name)" `
                -Detail "Command: $cmdLine"
        }
    }
}

# Check ActiveScriptEventConsumer objects
$scriptConsumers = Get-WmiObject -Namespace 'root\subscription' -Class 'ActiveScriptEventConsumer' -ErrorAction SilentlyContinue
if ($scriptConsumers) {
    foreach ($sc in $scriptConsumers) {
        $scriptText = $sc.ScriptText
        if ($scriptText.Length -gt 200) { $scriptText = $scriptText.Substring(0, 200) + '...' }

        $isMalicious = $false
        if ($scriptText -match 'BluetoothService|USOShared|skycloudcenter|wiresguard') {
            $isMalicious = $true
        }

        if ($isMalicious) {
            Add-Finding -Category 'WMI' -Severity 'CRITICAL' `
                -Message "Malicious WMI ActiveScriptEventConsumer: $($sc.Name)" `
                -Detail "Script: $scriptText"
            $wmiSuspicious = $true
        }
        else {
            Add-Finding -Category 'WMI' -Severity 'INFO' `
                -Message "WMI ActiveScriptEventConsumer: $($sc.Name)" `
                -Detail "Script: $scriptText"
        }
    }
}

if (-not $wmiSuspicious -and -not $eventFilters -and -not $cmdConsumers -and -not $scriptConsumers) {
    Add-Finding -Category 'WMI' -Severity 'CLEAN' -Message 'No WMI event subscriptions found'
}
elseif (-not $wmiSuspicious) {
    Add-Finding -Category 'WMI' -Severity 'CLEAN' -Message 'WMI subscriptions found but none match Chrysalis IOCs'
}

# ═══════════════════════════════════════════════════════════════════════════════
# 15. WINDOWS FIREWALL LOG
# ═══════════════════════════════════════════════════════════════════════════════
Write-Banner '15. Windows Firewall Log - Historical C2 Connections'

$fwLogPaths = @(
    "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
    "$env:SystemRoot\System32\LogFiles\Firewall\domainfw.log"
    "$env:SystemRoot\System32\LogFiles\Firewall\publicfw.log"
    "$env:SystemRoot\System32\LogFiles\Firewall\privatefw.log"
)

$fwLogFound = $false
$fwC2Hits = 0

foreach ($fwLog in $fwLogPaths) {
    if (-not (Test-Path $fwLog)) { continue }

    $fwLogFound = $true
    $logSize = (Get-Item $fwLog -Force -ErrorAction SilentlyContinue).Length

    if ($logSize -eq 0) { continue }

    Write-Host "  Scanning $(Split-Path $fwLog -Leaf) ($([math]::Round($logSize/1KB)) KB)..." -ForegroundColor DarkGray

    # Read log and search for C2 IPs
    $fwContent = Get-Content $fwLog -ErrorAction SilentlyContinue
    foreach ($c2ip in $C2_IPs) {
        $hits = $fwContent | Select-String -Pattern $c2ip -SimpleMatch
        if ($hits) {
            foreach ($hit in ($hits | Select-Object -First 10)) {
                Add-Finding -Category 'FirewallLog' -Severity 'CRITICAL' `
                    -Message "C2 IP found in firewall log: $c2ip" `
                    -Detail "$($hit.Line)"
                $fwC2Hits++
            }
            if ($hits.Count -gt 10) {
                Add-Finding -Category 'FirewallLog' -Severity 'INFO' `
                    -Message "... and $($hits.Count - 10) more entries for $c2ip"
            }
        }
    }
}

if (-not $fwLogFound) {
    Add-Finding -Category 'FirewallLog' -Severity 'INFO' `
        -Message 'Windows Firewall logging is not enabled or no log files found' `
        -Detail 'Enable via: netsh advfirewall set allprofiles logging filename %SystemRoot%\System32\LogFiles\Firewall\pfirewall.log'
}
elseif ($fwC2Hits -eq 0) {
    Add-Finding -Category 'FirewallLog' -Severity 'CLEAN' -Message 'No C2 IPs found in firewall logs'
}

# ═══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════════════
Write-Host ''
Write-Host ('=' * 70) -ForegroundColor White
Write-Host '  SCAN SUMMARY' -ForegroundColor White
Write-Host ('=' * 70) -ForegroundColor White

$critical = @($Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
$warnings = @($Findings | Where-Object { $_.Severity -eq 'WARNING' }).Count
$clean    = @($Findings | Where-Object { $_.Severity -eq 'CLEAN' }).Count

Write-Host ''
if ($critical -gt 0) {
    Write-Host '  !!! CRITICAL FINDINGS: ' -NoNewline -ForegroundColor White -BackgroundColor DarkRed
    Write-Host " $critical " -ForegroundColor Red
    Write-Host ''
    Write-Host '  IMMEDIATE ACTIONS REQUIRED:' -ForegroundColor Red
    Write-Host '     1. DISCONNECT this machine from the network' -ForegroundColor Yellow
    Write-Host '     2. Do NOT shut down - preserve volatile evidence' -ForegroundColor Yellow
    Write-Host '     3. Capture a full memory dump (e.g. winpmem)' -ForegroundColor Yellow
    Write-Host '     4. Engage your incident response team' -ForegroundColor Yellow
    Write-Host '' 
    Write-Host '  CHECK FIREWALL/MIKROTIK LOGS FOR THESE IOCs:' -ForegroundColor Red
    Write-Host '     C2 IPs:     61.4.102.97 | 95.179.213.0 | 59.110.7.32 | 124.222.137.114' -ForegroundColor Yellow
    Write-Host '     C2 Domains: api.skycloudcenter.com | api.wiresguard.com' -ForegroundColor Yellow
    Write-Host '     Ports:      443 (HTTPS), 8880, 9999' -ForegroundColor Yellow
    Write-Host ''
}
elseif ($warnings -gt 0) {
    Write-Host "  WARNINGS: $warnings - Review findings above" -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  RECOMMENDED: Check firewall/MikroTik logs for these C2 indicators:' -ForegroundColor Yellow
    Write-Host '     IPs:     61.4.102.97 | 95.179.213.0 | 59.110.7.32 | 124.222.137.114' -ForegroundColor DarkGray
    Write-Host '     Domains: api.skycloudcenter.com | api.wiresguard.com' -ForegroundColor DarkGray
    Write-Host ''
}
else {
    Write-Host '  [OK] No indicators of compromise detected' -ForegroundColor Green
}

Write-Host ''
Write-Host "  Critical: $critical | Warnings: $warnings | Clean: $clean | Total checks: $($Findings.Count)" -ForegroundColor DarkGray
Write-Host "  Scan completed: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
Write-Host ''

# ═══════════════════════════════════════════════════════════════════════════════
# HTML REPORT (optional)
# ═══════════════════════════════════════════════════════════════════════════════
if ($ReportPath) {
    Write-Host '  Generating HTML report...' -ForegroundColor DarkGray

    Add-Type -AssemblyName System.Web

    $tableRows = New-Object System.Text.StringBuilder
    foreach ($f in $Findings) {
        $bg = switch ($f.Severity) {
            'CRITICAL' { '#dc3545' }
            'WARNING'  { '#ffc107' }
            'INFO'     { '#17a2b8' }
            'CLEAN'    { '#28a745' }
        }
        $safeMsg = [System.Web.HttpUtility]::HtmlEncode($f.Message)
        $safeDet = [System.Web.HttpUtility]::HtmlEncode($f.Detail)
        $null = $tableRows.AppendLine("<tr>")
        $null = $tableRows.AppendLine("  <td>$($f.Timestamp)</td>")
        $null = $tableRows.AppendLine("  <td><span style=`"background:$bg;color:#fff;padding:2px 8px;border-radius:3px;font-size:0.85em;`">$($f.Severity)</span></td>")
        $null = $tableRows.AppendLine("  <td>$($f.Category)</td>")
        $null = $tableRows.AppendLine("  <td>$safeMsg</td>")
        $null = $tableRows.AppendLine("  <td style=`"font-family:monospace;font-size:0.85em;`">$safeDet</td>")
        $null = $tableRows.AppendLine("</tr>")
    }

    if ($critical -gt 0) {
        $statusBanner = '<div style="background:#dc3545;color:#fff;padding:20px;text-align:center;font-size:1.4em;border-radius:6px;">COMPROMISE INDICATORS DETECTED - IMMEDIATE ACTION REQUIRED</div>'
    }
    elseif ($warnings -gt 0) {
        $statusBanner = '<div style="background:#ffc107;color:#000;padding:20px;text-align:center;font-size:1.4em;border-radius:6px;">Warnings Found - Review Required</div>'
    }
    else {
        $statusBanner = '<div style="background:#28a745;color:#fff;padding:20px;text-align:center;font-size:1.4em;border-radius:6px;">No Indicators of Compromise Detected</div>'
    }

    $domainsStr = ($C2_Domains | ForEach-Object { "<code>$_</code>" }) -join ', '
    $ipsStr = ($C2_IPs | ForEach-Object { "<code>$_</code>" }) -join ', '
    $scanTime = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $rowsHtml = $tableRows.ToString()

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Chrysalis IOC Scan Report - $env:COMPUTERNAME</title>
<style>
    body { font-family: -apple-system, Segoe UI, sans-serif; margin: 40px; background: #1a1a2e; color: #e0e0e0; }
    h1 { color: #00d4ff; }
    h2 { color: #aaa; font-weight: normal; margin-top: 0; }
    table { border-collapse: collapse; width: 100%; margin-top: 20px; }
    th { background: #16213e; color: #00d4ff; padding: 12px; text-align: left; position: sticky; top: 0; }
    td { padding: 10px 12px; border-bottom: 1px solid #2a2a4a; }
    tr:hover { background: #16213e; }
    .meta { color: #888; margin-bottom: 20px; }
    .ioc-section { background: #16213e; padding: 20px; border-radius: 8px; margin: 20px 0; }
    .ioc-section h3 { color: #00d4ff; margin-top: 0; }
    code { background: #0d1117; padding: 2px 6px; border-radius: 3px; color: #ff6b6b; }
    a { color: #00d4ff; }
</style>
</head>
<body>
<h1>Chrysalis Backdoor - IOC Scan Report</h1>
<h2>Lotus Blossom APT / Notepad++ Supply Chain Attack</h2>
<div class="meta">
    Host: <strong>$env:COMPUTERNAME</strong> |
    User: <strong>$env:USERNAME</strong> |
    Scan: <strong>$scanTime</strong> |
    Critical: <strong>$critical</strong> | Warnings: <strong>$warnings</strong> | Clean: <strong>$clean</strong>
</div>

$statusBanner

<div class="ioc-section">
<h3>Reference IOCs</h3>
<p><strong>C2 Domains:</strong> $domainsStr</p>
<p><strong>C2 IPs:</strong> $ipsStr</p>
<p><strong>Mutex:</strong> <code>$MutexName</code></p>
<p><strong>Sources:</strong>
    <a href="https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit/">Rapid7</a> |
    <a href="https://notepad-plus-plus.org/news/hijacked-incident-info-update/">Notepad++</a>
</p>
</div>

<table>
<thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr></thead>
<tbody>
$rowsHtml
</tbody>
</table>

<p style="color:#555;margin-top:40px;text-align:center;">Generated by Chrysalis IOC Scanner v1.4</p>
</body>
</html>
"@

    $html | Out-File -FilePath $ReportPath -Encoding UTF8 -Force
    Write-Host "  [OK] Report saved: $ReportPath" -ForegroundColor Green
}

Write-Host ''

# Return findings only when output is piped or captured (e.g. $results = .\Check-ChrysalisIOC.ps1)
# This prevents the ugly raw object dump when running interactively
if ([Console]::IsOutputRedirected -or $MyInvocation.CommandOrigin -eq 'Internal') {
    return $Findings
}