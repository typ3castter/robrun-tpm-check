#Requires -Version 5.1
<#
.SYNOPSIS
  ROB RUN / EasyAntiCheat-EOS TPM attestation diagnostic.

  Reproduces the four server-side checks that produce
    E-0511 TpmBootSecureBootUnverified     "Unable to verify Secure boot"
    E-0512 TpmBootValidationFailed         "Boot validation failed"
    E-0521 TpmCertificateIdentityFailed    "TPM identity verification failed"
    E-0522 TpmCertificateEkVerificationFailed  "Failed to verify EK certificate"
  and reports which, if any, your machine would trip right now.

  Read-only. Nothing is changed. Writes a full report to the Desktop.

.PARAMETER OutFile
  Where to write the report. Default: Desktop\robrun-tpm-report.txt

.PARAMETER NoElevate
  Skip the automatic UAC prompt. Several checks degrade to WARN without admin.
#>

[CmdletBinding()]
param(
    [string]$OutFile = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'robrun-tpm-report.txt'),
    [switch]$NoElevate
)

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Elevation
# ---------------------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin  = $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

if (-not $IsAdmin -and -not $NoElevate) {
    Write-Host "Not elevated. Relaunching as admin so Secure Boot / TPM WMI checks can run." -ForegroundColor Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-OutFile', "`"$OutFile`"")
    try {
        Start-Process powershell -Verb RunAs -ArgumentList $argList | Out-Null
        exit 0
    } catch {
        Write-Host "Elevation refused; continuing without admin. Some rows will show WARN(no-admin)." -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
if (Test-Path $OutFile) { Remove-Item $OutFile -Force }
$global:__log = New-Object System.Collections.Generic.List[string]
$global:__verdict = [ordered]@{ 'E-0511'='unknown'; 'E-0512'='unknown'; 'E-0521'='unknown'; 'E-0522'='unknown' }
$global:__reasons = [ordered]@{ 'E-0511'=@(); 'E-0512'=@(); 'E-0521'=@(); 'E-0522'=@() }

function Say([string]$text, [string]$color = 'Gray') {
    Write-Host $text -ForegroundColor $color
    $global:__log.Add($text)
}
function Hdr([string]$text) {
    $bar = ('=' * 78)
    Say ''
    Say $bar Cyan
    Say "== $text" Cyan
    Say $bar Cyan
}
function Sub([string]$text) {
    Say ''
    Say "-- $text --" Yellow
}
function Row {
    param(
        [string]$Code,         # E-05xx this row relates to, or '' for info-only
        [string]$Name,
        [ValidateSet('PASS','FAIL','WARN','INFO')]
        [string]$Result,
        [string]$Detail = ''
    )
    $tag = switch ($Result) { 'PASS' {'[ OK ]'} 'FAIL' {'[FAIL]'} 'WARN' {'[WARN]'} 'INFO' {'[info]'} }
    $color = switch ($Result) { 'PASS' {'Green'} 'FAIL' {'Red'} 'WARN' {'Yellow'} 'INFO' {'Gray'} }
    $line = "{0} {1,-52} {2}" -f $tag, $Name, $Detail
    Say $line $color

    if ($Code -and $global:__verdict.Contains($Code)) {
        switch ($Result) {
            'FAIL' {
                $global:__verdict[$Code] = 'WOULD-FAIL'
                $global:__reasons[$Code] += "$Name :: $Detail"
            }
            'WARN' {
                if ($global:__verdict[$Code] -eq 'unknown') { $global:__verdict[$Code] = 'SUSPECT' }
                $global:__reasons[$Code] += "$Name :: $Detail"
            }
            'PASS' {
                if ($global:__verdict[$Code] -eq 'unknown') { $global:__verdict[$Code] = 'LOOKS-OK' }
            }
        }
    }
}
function Dump([string]$label, $obj) {
    if ($null -eq $obj) { Say ("    {0,-28}: <null>" -f $label); return }
    # Flatten common scalar-ish types so Out-String doesn't spray properties across lines.
    $s =
        if ($obj -is [string])                     { $obj }
        elseif ($obj -is [datetime])               { $obj.ToString('yyyy-MM-dd HH:mm:ss zzz') }
        elseif ($obj -is [timespan])               { $obj.ToString() }
        elseif ($obj -is [System.Array])           { ($obj -join ', ') }
        elseif ($obj.GetType().IsPrimitive)        { $obj.ToString() }
        else                                       { ($obj | Out-String).TrimEnd() }
    foreach ($ln in ($s -split "`r?`n")) { Say ("    {0,-28}: {1}" -f $label, $ln) }
}

# ---------------------------------------------------------------------------
# Section 0 - Preamble
# ---------------------------------------------------------------------------
Hdr "ROB RUN / EAC-EOS TPM attestation diagnostic"
Say ("Generated: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Say ("Script:    {0}" -f $PSCommandPath)
Say ("Admin:     {0}" -f $IsAdmin)
Say ("Host PS:   {0}" -f $PSVersionTable.PSVersion)

# ---------------------------------------------------------------------------
# Section 1 - System identity
# ---------------------------------------------------------------------------
Hdr "System identity (paste this in any bug report)"
try {
    $cs  = Get-CimInstance Win32_ComputerSystem    -ErrorAction Stop
    $os  = Get-CimInstance Win32_OperatingSystem   -ErrorAction Stop
    $bios= Get-CimInstance Win32_BIOS              -ErrorAction Stop
    $bb  = Get-CimInstance Win32_BaseBoard         -ErrorAction Stop
    $cpu = Get-CimInstance Win32_Processor         -ErrorAction Stop | Select-Object -First 1

    Dump 'Manufacturer'       $cs.Manufacturer
    Dump 'Model'              $cs.Model
    Dump 'SystemFamily'       $cs.SystemFamily
    Dump 'SystemSkuNumber'    $cs.SystemSKUNumber
    Dump 'Baseboard'          ("{0} / {1}" -f $bb.Manufacturer, $bb.Product)
    Dump 'CPU'                ("{0}  (family={1} model={2} stepping={3})" -f $cpu.Name, $cpu.Family, $cpu.Description, $cpu.Stepping)
    Dump 'BIOS vendor'        $bios.Manufacturer
    Dump 'BIOS version'       ($bios.BIOSVersion -join ' | ')
    Dump 'BIOS SMBIOS ver'    $bios.SMBIOSBIOSVersion
    Dump 'BIOS release date'  $bios.ReleaseDate
    Dump 'OS'                 ("{0} {1} (build {2}.{3})" -f $os.Caption, $os.OSArchitecture, $os.BuildNumber, $os.ServicePackMajorVersion)
    Dump 'OS install date'    $os.InstallDate
    Dump 'Last boot'          $os.LastBootUpTime
    Dump 'Uptime'             ((Get-Date) - $os.LastBootUpTime)
    Dump 'TimeZone'           (Get-TimeZone).Id
} catch {
    Say ("    identity probe failed: {0}" -f $_.Exception.Message) Red
}

# Firmware type (needed by several sections below)
$firmware = 'unknown'
# Windows sets firmware_type=UEFI|Legacy as a process env var; most reliable, no admin needed.
if ($env:firmware_type) {
    $firmware = if ($env:firmware_type -eq 'UEFI') { 'UEFI' }
                elseif ($env:firmware_type -eq 'Legacy') { 'BIOS/Legacy' }
                else { $env:firmware_type }
} else {
    try {
        $bcd = (bcdedit /enum '{current}' 2>$null) -join "`n"
        if ($bcd -match 'path\s+\\Windows\\system32\\winload\.efi')     { $firmware = 'UEFI' }
        elseif ($bcd -match 'path\s+\\Windows\\system32\\winload\.exe') { $firmware = 'BIOS/Legacy' }
    } catch {}
}
Dump 'Firmware type' $firmware

# SMBIOS sanity check: real OEM strings have vowels, spaces, "Inc"/"Ltd"/"Corp" etc.
# Scrambled strings (random alphanumerics 30+ chars, no spaces, few vowels) show up when
# HWID-spoofing / "privacy" tools rewrite SMBIOS. EAC rejects obviously spoofed systems.
$smbiosFlags = @()
$smbiosFields = @{
    'Manufacturer' = $cs.Manufacturer
    'BIOS vendor'  = $bios.Manufacturer
    'Baseboard mfr'= $bb.Manufacturer
}
foreach ($k in $smbiosFields.Keys) {
    $v = $smbiosFields[$k]
    if ([string]::IsNullOrWhiteSpace($v)) { continue }
    $trimmed = $v.Trim()
    # Skip obviously-blank OEM placeholders - those get their own row below
    if ($trimmed -match '(?i)^(To be filled|Default|System manufacturer|O\.E\.M\.)') { continue }
    $isLong        = $trimmed.Length -ge 24
    $hasNoSpace    = -not ($trimmed -match '\s')
    $letters       = ($trimmed -replace '[^A-Za-z]','')
    $vowels        = ($letters -replace '[^AEIOUaeiou]','').Length
    $vowelRatio    = if ($letters.Length -gt 0) { [double]$vowels / [double]$letters.Length } else { 1.0 }
    $noLowercase   = -not ($trimmed -cmatch '[a-z]')
    # Scrambled: >=24 chars, no spaces, <15% vowels, and all-caps alphanumeric
    if ($isLong -and $hasNoSpace -and ($vowelRatio -lt 0.15) -and $noLowercase) {
        $smbiosFlags += "$k='$trimmed'"
    }
}
if ($smbiosFlags.Count -gt 0) {
    Row 'E-0522' 'SMBIOS identity strings look normal' 'WARN' ("Possible HWID/SMBIOS spoofing. EAC validates SMBIOS consistency. Remove any 'privacy' / 'anti-spy' / HWID-changer tools. Flagged: " + ($smbiosFlags -join ' | '))
}
# OEM-placeholder strings (whitebox / unconfigured ODM board) — not a bug, just noise in reports.
$placeholder = @()
foreach ($k in $smbiosFields.Keys) {
    if ($smbiosFields[$k] -match '(?i)^(To be filled|Default|System manufacturer)') {
        $placeholder += "$k='$($smbiosFields[$k])'"
    }
}
if ($placeholder.Count -gt 0) {
    Row '' 'SMBIOS OEM placeholders present' 'INFO' ("Whitebox/ODM board left default strings in firmware: " + ($placeholder -join ' | '))
}

# ---------------------------------------------------------------------------
# Section 2 - E-0511: Secure Boot verification
# ---------------------------------------------------------------------------
Hdr "E-0511 - TpmBootSecureBootUnverified  (TPM attestation failed: Unable to verify Secure boot)"
Say 'The EAC-EOS backend rebuilds Secure Boot state from PCR[7] + the TCG event log and checks that'
Say 'SecureBoot=1, PK/KEK/db are present, and the signing chain is a trusted UEFI CA.'

Row 'E-0511' 'Firmware is UEFI (not Legacy/CSM)' $(if ($firmware -eq 'UEFI') {'PASS'} elseif ($firmware -eq 'BIOS/Legacy') {'FAIL'} else {'WARN'}) "detected=$firmware"

# UEFISecureBootEnabled registry flag
$sbReg = $null
try { $sbReg = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop).UEFISecureBootEnabled } catch {}
Row 'E-0511' 'Registry UEFISecureBootEnabled=1' $(if ($sbReg -eq 1) {'PASS'} elseif ($sbReg -eq 0) {'FAIL'} else {'WARN'}) "value=$sbReg"

# Confirm-SecureBootUEFI (needs admin)
$sbCmd = $null
try { $sbCmd = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $sbErr = $_.Exception.Message }
if ($null -ne $sbCmd) {
    Row 'E-0511' 'Confirm-SecureBootUEFI' $(if ($sbCmd) {'PASS'} else {'FAIL'}) "returned=$sbCmd"
} else {
    Row 'E-0511' 'Confirm-SecureBootUEFI' 'WARN' "could not call: $sbErr (needs admin on UEFI)"
}

# SetupMode (1 means Setup Mode active = Secure Boot *cannot* be enforced)
# Three sources tried, most authoritative first:
#   1. Get-SecureBootUEFI -Name SetupMode (the real UEFI variable)
#   2. Registry at HKLM\...\SecureBoot\State (only populated on some systems)
#   3. Infer from Confirm-SecureBootUEFI: if Secure Boot is in force, Setup Mode MUST be 0
$setupMode = $null
$setupModeSrc = ''
try {
    $sm = Get-SecureBootUEFI -Name SetupMode -ErrorAction Stop
    # NOTE: do NOT write `if ($sm.Bytes)` — PowerShell unwraps a 1-element array in boolean
    # context, so Bytes=@(0) tests as $false and the whole branch was being skipped on every
    # healthy machine (SetupMode=0 is the normal, good value).
    if ($null -ne $sm -and $null -ne $sm.Bytes -and ([byte[]]$sm.Bytes).Length -ge 1) {
        $setupMode = [int]([byte[]]$sm.Bytes)[0]
        $setupModeSrc = 'UEFI var'
    }
} catch {}
if ($null -eq $setupMode) {
    try {
        $rv = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop).SetupMode
        if ($null -ne $rv) { $setupMode = [int]$rv; $setupModeSrc = 'registry' }
    } catch {}
}
if ($null -eq $setupMode -and $sbCmd -eq $true) {
    # Confirm-SecureBootUEFI returning True is only possible when SetupMode=0 and SB is enforced.
    $setupMode = 0; $setupModeSrc = 'inferred from Confirm-SecureBootUEFI=True'
}
# Final fallback: if PK is populated, firmware is in User Mode (SetupMode=0 by definition).
# Setup Mode means PK is empty/absent. We rely on the PK Get-SecureBootUEFI call below.
if ($null -eq $setupMode) {
    try {
        $pkVar = Get-SecureBootUEFI -Name PK -ErrorAction Stop
        if ($null -ne $pkVar -and $null -ne $pkVar.Bytes -and ([byte[]]$pkVar.Bytes).Length -gt 0) {
            $setupMode = 0; $setupModeSrc = 'inferred from PK present'
        }
    } catch {}
}
$smDetail = if ($setupModeSrc) { "value=$setupMode source=$setupModeSrc" } else { "value=$setupMode (unavailable; run from an elevated PowerShell)" }
Row 'E-0511' 'Not in Setup Mode (SetupMode=0)' $(if ($setupMode -eq 0) {'PASS'} elseif ($setupMode -eq 1) {'FAIL'} else {'WARN'}) $smDetail

# Boot disk partition style: UEFI + Secure Boot requires the Windows boot disk to be GPT.
# MBR system disk == Legacy/CSM boot, Secure Boot cannot be in effect regardless of registry.
try {
    $sysDrive = $env:SystemDrive.TrimEnd(':')   # 'C'
    $part = Get-Partition -DriveLetter $sysDrive -ErrorAction Stop | Select-Object -First 1
    $disk = Get-Disk -Number $part.DiskNumber -ErrorAction Stop
    $ps   = $disk.PartitionStyle
    Row 'E-0511' 'System disk uses GPT (required for Secure Boot)' $(if ($ps -eq 'GPT') {'PASS'} elseif ($ps -eq 'MBR') {'FAIL'} else {'WARN'}) "disk=$($disk.Number) style=$ps"
} catch {
    Row 'E-0511' 'System disk uses GPT (required for Secure Boot)' 'WARN' "could not probe: $($_.Exception.Message)"
}

# PK / KEK / db presence
foreach ($var in @('PK','KEK','db','dbx')) {
    try {
        $v = Get-SecureBootUEFI -Name $var -ErrorAction Stop
        $size = if ($v.Bytes) { $v.Bytes.Length } else { 0 }
        Row 'E-0511' "$var variable present" $(if ($size -gt 0) {'PASS'} else {'FAIL'}) "bytes=$size"
    } catch {
        Row 'E-0511' "$var variable present" 'WARN' "could not read: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# Section 3 - E-0512: Measured boot log validation
# ---------------------------------------------------------------------------
Hdr "E-0512 - TpmBootValidationFailed  (TPM attestation failed: Boot validation failed)"
Say 'The backend reads the newest log in C:\Windows\Logs\MeasuredBoot and replays it against the live'
Say 'TPM PCRs. Mismatch -> E-0512. Known triggers on real hardware: Fast Startup, hiberfil resume,'
Say 'cleanup tools nuking the folder, OEM security agents extending PCRs after boot.'

$mb = 'C:\Windows\Logs\MeasuredBoot'
Row 'E-0512' "MeasuredBoot folder exists ($mb)" $(if (Test-Path $mb) {'PASS'} else {'FAIL'}) ''
if (Test-Path $mb) {
    $allLogs  = Get-ChildItem $mb -Filter *.log -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    $bootLogs = $allLogs | Where-Object { $_.Name -notmatch 'DRTM' }   # DRTM logs are post-boot, expected to skew
    $drtmLogs = $allLogs | Where-Object { $_.Name -match 'DRTM' }
    Row 'E-0512' 'Log file count > 0' $(if ($allLogs.Count -gt 0) {'PASS'} else {'FAIL'}) "boot-logs=$($bootLogs.Count) DRTM-logs=$($drtmLogs.Count)"
    if ($bootLogs.Count -gt 0) {
        $newest = $bootLogs[0]
        Dump 'newest boot log' ("{0}  {1:yyyy-MM-dd HH:mm:ss}  {2} bytes" -f $newest.Name, $newest.LastWriteTime, $newest.Length)
        if ($drtmLogs.Count -gt 0) {
            $nd = $drtmLogs[0]
            Dump 'newest DRTM log' ("{0}  {1:yyyy-MM-dd HH:mm:ss}  {2} bytes  (post-boot by Credential Guard/HVCI - expected)" -f $nd.Name, $nd.LastWriteTime, $nd.Length)
        }
        try {
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            $delta = $boot - $newest.LastWriteTime
            $skewSec = [math]::Abs($delta.TotalSeconds)
            Row 'E-0512' 'Newest boot-log timestamp aligns with last boot' $(if ($skewSec -lt 600) {'PASS'} elseif ($skewSec -lt 3600) {'WARN'} else {'FAIL'}) ("skew={0:n0}s (boot={1:yyyy-MM-dd HH:mm:ss}, log={2:yyyy-MM-dd HH:mm:ss})" -f $skewSec, $boot, $newest.LastWriteTime)
        } catch {}
    }
}

# Fast Startup (HiberbootEnabled)
$fs = $null
try { $fs = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction Stop).HiberbootEnabled } catch {}
Row 'E-0512' 'Fast Startup disabled (HiberbootEnabled=0)' $(if ($fs -eq 0) {'PASS'} elseif ($fs -eq 1) {'FAIL'} else {'WARN'}) "HiberbootEnabled=$fs  (powercfg /h off; or Control Panel > Power > What the power buttons do)"

# Hibernation
$hibOut = ''
try { $hibOut = (powercfg /a 2>&1) -join "`n" } catch {}
$hibEnabled = $hibOut -match 'Hibernate.*available' -or $hibOut -match 'The following sleep states are available on this system:.*Hibernate' -or $hibOut -match 'Hibernate:\s*Available'
$hibFile = Test-Path 'C:\hiberfil.sys'
Row 'E-0512' 'Hibernation disabled' $(if (-not $hibFile) {'PASS'} else {'WARN'}) "hiberfil.sys present=$hibFile; powercfg says: $(($hibOut -split "`n")[0..2] -join ' / ')"

# Unexpected shutdown / dirty boot?
try {
    $k41 = Get-WinEvent -FilterHashtable @{LogName='System'; Id=41; StartTime=(Get-Date).AddDays(-14)} -MaxEvents 3 -ErrorAction SilentlyContinue
    if ($k41) {
        Row 'E-0512' 'No recent Kernel-Power 41 (unclean shutdown)' 'WARN' ("found {0} in last 14d, newest={1:yyyy-MM-dd HH:mm}" -f $k41.Count, $k41[0].TimeCreated)
    } else {
        Row 'E-0512' 'No recent Kernel-Power 41 (unclean shutdown)' 'PASS' 'none in last 14d'
    }
} catch {}

# Known MeasuredBoot cleanup tools
Sub 'Cleanup tools known to delete MeasuredBoot logs'
$cleanupHits = @()
$cleanupProbes = @(
    @{Name='CCleaner';          Path='C:\Program Files\CCleaner\CCleaner64.exe'},
    @{Name='CCleaner (x86)';    Path='C:\Program Files (x86)\CCleaner\CCleaner.exe'},
    @{Name='BleachBit';         Path='C:\Program Files (x86)\BleachBit\bleachbit.exe'},
    @{Name='BleachBit (x64)';   Path='C:\Program Files\BleachBit\bleachbit.exe'},
    @{Name='Dism++';            Path='C:\Program Files\Dism++\Dism++x64.exe'},
    @{Name='Wise Disk Cleaner'; Path='C:\Program Files (x86)\Wise\Wise Disk Cleaner\WiseDiskCleaner.exe'},
    @{Name='Glary Utilities';   Path='C:\Program Files (x86)\Glary Utilities 5\Integrator.exe'},
    @{Name='PrivaZer';          Path='C:\Program Files\PrivaZer\PrivaZer.exe'},
    @{Name='Advanced SystemCare';Path='C:\Program Files (x86)\IObit\Advanced SystemCare\ASCService.exe'}
)
foreach ($p in $cleanupProbes) {
    if (Test-Path $p.Path) {
        $cleanupHits += $p.Name
        Row 'E-0512' ("Cleanup tool present: {0}" -f $p.Name) 'WARN' $p.Path
    }
}
if (-not $cleanupHits) { Row 'E-0512' 'No well-known cleanup tools installed' 'PASS' '' }

# Known OEM security agents that re-measure after boot
Sub 'OEM security agents that can extend PCRs after boot'
$oemProbes = @(
    @{Name='HP Wolf Security';        Path='C:\Program Files\HP\HP Wolf Security'},
    @{Name='Lenovo Vantage';          Path='C:\ProgramData\Lenovo\ImController'},
    @{Name='Dell Trusted Device';     Path='C:\Program Files\Dell\TrustedDevice'},
    @{Name='Absolute (Computrace)';   Path='C:\Program Files (x86)\Absolute'}
)
$oemHit = $false
foreach ($p in $oemProbes) {
    if (Test-Path $p.Path) { Row 'E-0512' ("OEM agent present: {0}" -f $p.Name) 'WARN' $p.Path; $oemHit = $true }
}
if (-not $oemHit) { Row 'E-0512' 'No well-known OEM post-boot measurement agent' 'PASS' '' }

# ---------------------------------------------------------------------------
# Section 4 - E-0521: TPM identity (AIK) verification
# ---------------------------------------------------------------------------
Hdr "E-0521 - TpmCertificateIdentityFailed  (TPM identity verification failed)"
Say 'The server issues a make-credential/activate-credential challenge bound to the EK and the AIK.'
Say 'If the TPM cannot sign it (recent clear, AMD fTPM resume bug, cached stale AIK) -> E-0521.'
Say ''
Say '*** REQUIREMENT: TPM 2.0 or newer. TPM 1.2 fails attestation outright - EAC-EOS has no code' Yellow
Say '*** path to build an EK cert chain or run make/activate-credential against a 1.2 chip.' Yellow

# Resolve the spec version FIRST so the presence row below can factor it in.
# SpecVersion from Win32_Tpm is a comma-separated string like "2.0, 0, 1.59" - the leading field
# is the TPM family spec. "1.3" on the PhysicalPresence line is a different spec (PPI) - ignore it.
$wTpm      = $null
$wTpmErr   = $null
$specHead  = ''
$specMajor = 0.0
$specParsed = $false
try   { $wTpm = Get-CimInstance -Namespace 'Root\CIMV2\Security\MicrosoftTPM' -ClassName Win32_Tpm -ErrorAction Stop }
catch { $wTpmErr = $_.Exception.Message }
if ($wTpm -and $wTpm.SpecVersion) {
    $specHead  = ($wTpm.SpecVersion -split ',')[0].Trim()
    $specParsed = [double]::TryParse($specHead, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$specMajor)
}
$isTpm20 = $specParsed -and $specMajor -ge 2.0

try {
    $tpm = Get-Tpm -ErrorAction Stop
    # Gate row: "a TPM chip EAC-EOS can use is present". Presence alone is not enough; must be 2.0+.
    if (-not $tpm.TpmPresent) {
        Row 'E-0521' 'TPM 2.0+ chip present' 'FAIL' 'TpmPresent=False  (no TPM at all)'
    } elseif ($specParsed -and -not $isTpm20) {
        Row 'E-0521' 'TPM 2.0+ chip present' 'FAIL' ("TpmPresent=True but SpecVersion={0} -- EAC-EOS REQUIRES 2.0+" -f $wTpm.SpecVersion)
    } elseif (-not $specParsed) {
        Row 'E-0521' 'TPM 2.0+ chip present' 'WARN' ("TpmPresent=True; SpecVersion unknown -- cannot confirm 2.0+ ({0})" -f ($(if ($wTpmErr) {"WMI: $wTpmErr"} else {'no SpecVersion from WMI'})))
    } else {
        Row 'E-0521' 'TPM 2.0+ chip present' 'PASS' ("TpmPresent=True  SpecVersion={0}" -f $wTpm.SpecVersion)
    }
    Row 'E-0521' 'TPM ready'           $(if ($tpm.TpmReady)   {'PASS'} else {'FAIL'}) "TpmReady=$($tpm.TpmReady)"
    Row 'E-0521' 'TPM enabled'         $(if ($tpm.TpmEnabled) {'PASS'} else {'FAIL'}) "TpmEnabled=$($tpm.TpmEnabled)"
    Row 'E-0521' 'TPM activated'       $(if ($tpm.TpmActivated) {'PASS'} else {'FAIL'}) "TpmActivated=$($tpm.TpmActivated)"
    Row 'E-0521' 'TPM owned'           $(if ($tpm.TpmOwned)   {'PASS'} else {'WARN'}) "TpmOwned=$($tpm.TpmOwned)"
    Row 'E-0521' 'Auto-provisioning on' $(if ($tpm.AutoProvisioning -match 'Enabled') {'PASS'} else {'WARN'}) "AutoProvisioning=$($tpm.AutoProvisioning)"
    Row 'E-0521' 'No restart pending'   $(if (-not $tpm.RestartPending) {'PASS'} else {'FAIL'}) "RestartPending=$($tpm.RestartPending)"
    Row 'E-0521' 'ManagedAuthLevel=Full' $(if ($tpm.ManagedAuthLevel -eq 'Full') {'PASS'} else {'INFO'}) "ManagedAuthLevel=$($tpm.ManagedAuthLevel)"
    Dump 'LockoutCount'         $tpm.LockoutCount
    Dump 'LockoutMax'           $tpm.LockoutMax
    Dump 'LockoutHealTime'      $tpm.LockoutHealTime
} catch {
    Row 'E-0521' 'Get-Tpm callable'  'WARN' "failed: $($_.Exception.Message)  (needs admin)"
}

# Detailed WMI dump + standalone version row (keep both for the full report).
if ($wTpm) {
    Dump 'TPM SpecVersion'      $wTpm.SpecVersion
    Dump 'TPM ManufacturerId'   $wTpm.ManufacturerId
    Dump 'TPM ManufacturerIdTxt' $wTpm.ManufacturerIdTxt
    Dump 'TPM ManufacturerVer'  $wTpm.ManufacturerVersion
    Dump 'TPM PhysicalPresence' ("{0}   (NOTE: this is the PPI spec version, NOT the TPM chip version; ignore for the 2.0 check)" -f $wTpm.PhysicalPresenceVersionInfo)
    if ($isTpm20) {
        Row 'E-0521' 'TPM is spec 2.0 or newer' 'PASS' "SpecVersion=$($wTpm.SpecVersion)"
    } elseif ($specParsed) {
        Row 'E-0521' 'TPM is spec 2.0 or newer' 'FAIL' "SpecVersion=$($wTpm.SpecVersion)  <-- EAC-EOS REJECTS TPM < 2.0; your chip will never attest"
    } else {
        Row 'E-0521' 'TPM is spec 2.0 or newer' 'WARN' "could not parse SpecVersion='$($wTpm.SpecVersion)' - cannot confirm 2.0+"
    }
} else {
    Row 'E-0521' 'TPM is spec 2.0 or newer' 'WARN' "Win32_Tpm WMI failed: $wTpmErr  (needs admin; cannot confirm 2.0+ without this)"
}

# Recent TPM clear / provisioning events
try {
    $tpmEvents = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-TPM-WMI'; StartTime=(Get-Date).AddDays(-30)} -MaxEvents 20 -ErrorAction SilentlyContinue
    if ($tpmEvents) {
        $clearish = $tpmEvents | Where-Object { $_.Id -in 1026,1033,513,769,1793 }
        if ($clearish) {
            Row 'E-0521' 'No TPM clear/owner-change in last 30d' 'WARN' ("{0} events; newest={1} id={2}" -f $clearish.Count, $clearish[0].TimeCreated, $clearish[0].Id)
        } else {
            Row 'E-0521' 'No TPM clear/owner-change in last 30d' 'PASS' "$($tpmEvents.Count) TPM-WMI events, none indicate clear"
        }
    } else {
        Row 'E-0521' 'TPM-WMI event log readable' 'INFO' 'no events'
    }
} catch {}

# AMD fTPM heads-up
if ($cpu -and $cpu.Name -match 'AMD') {
    $afflicted = $cpu.Name -match 'Ryzen (5|7|9) (5\d{3}|7\d{3})'
    Row 'E-0521' 'Not on known fTPM-stutter CPU' $(if ($afflicted) {'WARN'} else {'INFO'}) ("CPU={0}; if stutter during attestation, update AGESA to 1.2.0.7 or later" -f $cpu.Name)
}

# ---------------------------------------------------------------------------
# Section 5 - E-0522: EK certificate verification
# ---------------------------------------------------------------------------
Hdr "E-0522 - TpmCertificateEkVerificationFailed  (Failed to verify EK certificate)"
Say 'The server builds an X.509 chain from the TPM endorsement key cert up to a trusted TPM-maker'
Say 'root (Intel PTT / Infineon / Nuvoton / STMicro / AMD fTPM / etc.). Chain is fetched from an EOS'
Say 'endpoint with CRL/OCSP. Fails: blocked outbound HTTPS, stale EOS root list, VM vTPM, expired cert.'

# EK info
# IMPORTANT: Modern Intel PTT (ME 15+), AMD fTPM, and many discrete chips return their EK cert
# in $ek.AdditionalCertificates, NOT $ek.ManufacturerCertificates. The old check flagged 100% of
# newer hardware as "EkCert missing" when the cert was actually present. We now check both.
$ek = $null
try { $ek = Get-TpmEndorsementKeyInfo -ErrorAction Stop } catch {}
if ($ek) {
    Row 'E-0522' 'EK readable via Get-TpmEndorsementKeyInfo' 'PASS' ''
    Dump 'EK IsPresent'        $ek.IsPresent
    $pkHashHex = ''
    if ($ek.PublicKeyHash) { $pkHashHex = ($ek.PublicKeyHash | ForEach-Object { $_.ToString('x2') }) -join '' }
    Dump 'EK PublicKeyHash (SHA-256 hex)' $pkHashHex

    $mfrCerts = @(); if ($ek.ManufacturerCertificates) { $mfrCerts = @($ek.ManufacturerCertificates) }
    $addCerts = @(); if ($ek.AdditionalCertificates)   { $addCerts = @($ek.AdditionalCertificates) }
    Dump 'EK ManufacturerCerts count' $mfrCerts.Count
    Dump 'EK AdditionalCerts   count' $addCerts.Count

    # Dump every cert we can see so a central allowlist can be assembled from many reports.
    # Includes Subject/Issuer/Serial/Thumbprint/key info. These never contain user-identifying
    # info - they identify the TPM chip or OEM, so it is safe to paste in a bug report.
    $allEkCerts = @()
    foreach ($c in $mfrCerts) { $allEkCerts += [pscustomobject]@{ Bucket='Manufacturer'; Cert=$c } }
    foreach ($c in $addCerts) { $allEkCerts += [pscustomobject]@{ Bucket='Additional';   Cert=$c } }
    $i = 0
    foreach ($row in $allEkCerts) {
        $c = $row.Cert; $i++
        $keyAlg = $null; $keyBits = $null
        try {
            $pk = $c.PublicKey
            if ($pk -and $pk.Oid) { $keyAlg = $pk.Oid.FriendlyName }
            if ($pk -and $pk.Key) { $keyBits = $pk.Key.KeySize }
        } catch {}
        Dump ("EkCert[{0}] bucket" -f $i) $row.Bucket
        Dump ("EkCert[{0}] Subject" -f $i) $c.Subject
        Dump ("EkCert[{0}] Issuer" -f $i) $c.Issuer
        Dump ("EkCert[{0}] Serial" -f $i) $c.SerialNumber
        Dump ("EkCert[{0}] Thumbprint" -f $i) $c.Thumbprint
        Dump ("EkCert[{0}] NotBefore" -f $i) $c.NotBefore
        Dump ("EkCert[{0}] NotAfter" -f $i) $c.NotAfter
        Dump ("EkCert[{0}] KeyAlg/Bits" -f $i) ("{0} / {1}" -f $keyAlg, $keyBits)
        if ($c.NotAfter -lt (Get-Date)) {
            Row 'E-0522' ("EkCert[{0}] still valid" -f $i) 'FAIL' "expired=$($c.NotAfter)"
        }
        if ($c.NotBefore -gt (Get-Date)) {
            Row 'E-0522' ("EkCert[{0}] NotBefore in the past" -f $i) 'WARN' "notBefore=$($c.NotBefore) (clock wrong?)"
        }
    }

    # Decision tree:
    #   mfr >= 1                     -> PASS, legacy path EAC server builds chain from mfr bucket
    #   mfr = 0 AND additional >= 1  -> INFO, cert is present but in the newer bucket. EAC should
    #                                   still build a chain from it; note it so we can confirm
    #                                   whether failing users here cluster by issuer/manufacturer.
    #   mfr = 0 AND additional = 0   -> FAIL, no EK cert anywhere -> genuine E-0523 territory
    if ($mfrCerts.Count -ge 1) {
        Row 'E-0522' 'TPM has at least one EK cert (any bucket)' 'PASS' "ManufacturerCerts=$($mfrCerts.Count) AdditionalCerts=$($addCerts.Count)"
    } elseif ($addCerts.Count -ge 1) {
        # IMPORTANT: this is the common case on modern Intel PTT / AMD fTPM. Old script said FAIL.
        $issuers = ($addCerts | ForEach-Object { $_.Issuer }) -join ' ; '
        Row 'E-0522' 'TPM has at least one EK cert (any bucket)' 'INFO' "ManufacturerCerts=0 but AdditionalCerts=$($addCerts.Count) - EK cert is present in the AdditionalCertificates bucket (common on modern Intel PTT / AMD fTPM). EAC should be able to build a chain from this. Issuers: $issuers"
    } else {
        Row 'E-0522' 'TPM has at least one EK cert (any bucket)' 'FAIL' 'No EK cert in any bucket - E-0523 territory (EkCert missing). Try: Disable-TpmAutoProvisioning; Clear-Tpm; cold reboot; Enable-TpmAutoProvisioning; Initialize-Tpm; cold reboot.'
    }
} else {
    Row 'E-0522' 'EK readable via Get-TpmEndorsementKeyInfo' 'WARN' 'call failed (needs admin and a provisioned TPM)'
}

# Virtualization detection
Sub 'VM / hypervisor detection (EAC rejects vTPM EKs on principle)'
$biosVendor = $bios.Manufacturer
$sysMfr     = $cs.Manufacturer
$sysModel   = $cs.Model
$hyperv     = $cs.HypervisorPresent
$vmSignals = @()
if ($sysMfr -match 'VMware|innotek|QEMU|Microsoft Corporation|Parallels|Xen')  { $vmSignals += "Mfr=$sysMfr" }
if ($sysModel -match 'VMware|Virtual|VirtualBox|KVM|Bochs')                    { $vmSignals += "Model=$sysModel" }
if ($biosVendor -match 'VMware|innotek|QEMU|American Megatrends.*VirtualBox|Bochs') { $vmSignals += "BiosVendor=$biosVendor" }
Row 'E-0522' 'Not running under a VM' $(if ($vmSignals.Count -eq 0) {'PASS'} else {'FAIL'}) ($vmSignals -join ' ; ')
# HypervisorPresent=True on bare metal just means VBS/HVCI/Hyper-V platform; NOT a cause of E-0522.
Row '' 'HypervisorPresent flag (info only)' 'INFO' "value=$hyperv  (True on bare metal Win11 with VBS/HVCI; only matters if combined with VM manufacturer strings)"

# System HTTP proxy (local inspection only - nothing sent outbound).
# Read the registry directly; text output from `netsh winhttp` is localized and the old
# "match 'Direct access'" check broke on non-English Windows (pt-BR, es-ES, de-DE, fr-FR...).
try {
    $pxy = (netsh winhttp show proxy 2>&1) -join ' | '
    Dump 'netsh winhttp proxy (raw)' $pxy
    $hasProxy = $false; $pxyDetail = '(none)'
    try {
        $wpKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -Name WinHttpSettings -ErrorAction Stop
        $raw = $wpKey.WinHttpSettings
        if ($raw -and $raw.Length -ge 8) {
            # WinHttpSettings is a WINHTTP_PROXY_INFO-ish blob.
            # DWORD at offset 4 is access_type: 0=default, 1=NO_PROXY, 3=NAMED_PROXY.
            # If named-proxy, a proxy string length and the UTF-16 string follow.
            $flag = [BitConverter]::ToUInt32($raw, 4)
            switch ($flag) {
                0 { $hasProxy = $false; $pxyDetail = 'direct (default)' }
                1 { $hasProxy = $false; $pxyDetail = 'direct (explicit)' }
                3 {
                    $hasProxy = $true
                    $pxyDetail = 'named proxy'
                    if ($raw.Length -ge 12) {
                        $proxyLen = [BitConverter]::ToUInt32($raw, 8)
                        if ($proxyLen -gt 0 -and $raw.Length -ge (12 + $proxyLen * 2)) {
                            try {
                                $proxyStr = [System.Text.Encoding]::Unicode.GetString($raw, 12, $proxyLen * 2)
                                $pxyDetail = "named proxy: $proxyStr"
                            } catch {}
                        }
                    }
                }
                default { $hasProxy = $false; $pxyDetail = "flag=$flag (unknown)" }
            }
        }
    } catch {}
    Row 'E-0522' 'WinHTTP proxy = Direct' $(if (-not $hasProxy) {'PASS'} else {'WARN'}) "detected=$pxyDetail"
} catch {}
try {
    $ieProxy = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    Row 'E-0522' 'User-level IE/Edge ProxyEnable=0' $(if (-not $ieProxy.ProxyEnable) {'PASS'} else {'WARN'}) ("ProxyServer={0}" -f $ieProxy.ProxyServer)
} catch {}

# ---------------------------------------------------------------------------
# Section 6 - EAC-EOS install state
# ---------------------------------------------------------------------------
Hdr "EAC-EOS install state"

$eacPaths = @(
    'C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe',
    'C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys'
)
foreach ($p in $eacPaths) {
    if (Test-Path $p) {
        $fi = Get-Item $p
        Row '' ("EAC file present: {0}" -f (Split-Path $p -Leaf)) 'PASS' ("{0} bytes, modified {1:yyyy-MM-dd}" -f $fi.Length, $fi.LastWriteTime)
    } else {
        Row '' ("EAC file present: {0}" -f (Split-Path $p -Leaf)) 'WARN' "missing - try 'fix_eac.bat' in the Rob Run folder"
    }
}
try {
    $svc = Get-Service -Name 'EasyAntiCheat_EOS' -ErrorAction Stop
    Row '' 'EasyAntiCheat_EOS service' 'INFO' ("Status={0} StartType={1}" -f $svc.Status, $svc.StartType)
} catch {
    Row '' 'EasyAntiCheat_EOS service' 'WARN' 'service not installed'
}

# Rob Run install dir
$robRun = @(
    "C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
    "C:\Program Files\Epic Games\RobRun\ROB RUN.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($robRun) {
    $fi = Get-Item $robRun
    Row '' 'Rob Run executable found' 'PASS' ("{0}  v{1}  built {2:yyyy-MM-dd}" -f $robRun, $fi.VersionInfo.FileVersion, $fi.LastWriteTime)
} else {
    Row '' 'Rob Run executable found' 'WARN' 'not at the usual Steam/Epic paths'
}

# ---------------------------------------------------------------------------
# Section 7 - Verdict
# ---------------------------------------------------------------------------
Hdr "Verdict"
foreach ($code in $global:__verdict.Keys) {
    $v = $global:__verdict[$code]
    $color = switch ($v) { 'WOULD-FAIL' {'Red'} 'SUSPECT' {'Yellow'} 'LOOKS-OK' {'Green'} default {'Gray'} }
    Say ("  {0}  =>  {1}" -f $code, $v) $color
    foreach ($r in $global:__reasons[$code]) {
        Say ("        - {0}" -f $r) $color
    }
}

Say ''
Say 'Legend:' Gray
Say '  LOOKS-OK   = every check this script knows about for this code passed on your machine.' Gray
Say '               If you still hit that code in-game, the failure is on the server side.' Gray
Say '  SUSPECT    = at least one check returned WARN (couldn''t verify, or non-fatal red flag).' Gray
Say '  WOULD-FAIL = at least one check that the backend relies on returned FAIL. Fix those first.' Gray

# ---------------------------------------------------------------------------
# Write report
# ---------------------------------------------------------------------------
try {
    $global:__log -join [Environment]::NewLine | Out-File -FilePath $OutFile -Encoding utf8 -Force
    Say ''
    Say ("Full report written to: {0}" -f $OutFile) Cyan
    Say 'Attach this file to the bug report. It has every detail needed to tell client-side from server-side.' Cyan
} catch {
    Say ("Could not write report: {0}" -f $_.Exception.Message) Red
}

if (-not $NoElevate -and $Host.Name -eq 'ConsoleHost') {
    Say ''
    Say 'Press Enter to close...' Gray
    [void][Console]::ReadLine()
}
