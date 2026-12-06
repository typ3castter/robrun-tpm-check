#Requires -Version 5.1
<#
.SYNOPSIS
  Deep dive on E-0511 (TpmBootSecureBootUnverified) for ROB RUN / EAC-EOS.

  The big script tells you if Secure Boot looks on. This one tells you WHY
  the backend might still reject it: key material that doesn't chain to
  Microsoft, incomplete CVE-2023-24932 rollout state, measured boot log
  disagreeing with live PCRs, dual-boot bootloaders, OEM post-boot
  measurement agents, pending reboots, and a bunch of other things that
  individually look fine in the registry but fail the server-side replay.

  Read-only. Self-elevates for things that need admin (Get-SecureBootUEFI,
  TPM WMI, Get-TpmEndorsementKeyInfo).

.PARAMETER OutFile
  Where to write the report. Default: Desktop\robrun-e0511-report.txt
.PARAMETER NoElevate
  Skip auto-elevation.
#>

[CmdletBinding()]
param(
    [string]$OutFile = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'robrun-e0511-report.txt'),
    [switch]$NoElevate
)

$ErrorActionPreference = 'Continue'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

if (-not $IsAdmin -and -not $NoElevate) {
    Write-Host 'Not elevated. Relaunching as admin.' -ForegroundColor Yellow
    $args2 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-OutFile', "`"$OutFile`"")
    try { Start-Process powershell -Verb RunAs -ArgumentList $args2 | Out-Null; exit 0 }
    catch { Write-Host 'Elevation refused. Continuing without admin.' -ForegroundColor Yellow }
}

if (Test-Path $OutFile) { Remove-Item $OutFile -Force }
$script:log     = New-Object System.Collections.Generic.List[string]
$script:fails   = New-Object System.Collections.Generic.List[string]
$script:warns   = New-Object System.Collections.Generic.List[string]

function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c; $script:log.Add($t) }
function Hdr([string]$t) { $b = ('=' * 78); Say ''; Say $b Cyan; Say "== $t" Cyan; Say $b Cyan }
function Sub([string]$t) { Say ''; Say "-- $t --" Yellow }
function Row {
    param(
        [string]$Name,
        [ValidateSet('PASS','FAIL','WARN','INFO')] [string]$Result,
        [string]$Detail = ''
    )
    $tag = switch ($Result) { 'PASS' {'[ OK ]'} 'FAIL' {'[FAIL]'} 'WARN' {'[WARN]'} 'INFO' {'[info]'} }
    $col = switch ($Result) { 'PASS' {'Green'}  'FAIL' {'Red'}    'WARN' {'Yellow'} 'INFO' {'Gray'} }
    Say ("{0} {1,-54} {2}" -f $tag, $Name, $Detail) $col
    if ($Result -eq 'FAIL') { $script:fails.Add("$Name :: $Detail") }
    if ($Result -eq 'WARN') { $script:warns.Add("$Name :: $Detail") }
}
function Dump([string]$label, $value) {
    if ($null -eq $value) { Say ("    {0,-28}: <null>" -f $label); return }
    $s =
        if ($value -is [string]) { $value }
        elseif ($value -is [datetime]) { $value.ToString('yyyy-MM-dd HH:mm:ss zzz') }
        elseif ($value -is [timespan]) { $value.ToString() }
        elseif ($value -is [System.Array]) { ($value -join ', ') }
        elseif ($value.GetType().IsPrimitive) { $value.ToString() }
        else { ($value | Out-String).TrimEnd() }
    foreach ($ln in ($s -split "`r?`n")) { Say ("    {0,-28}: {1}" -f $label, $ln) }
}

# --- Known certs we expect to see in Secure Boot variables ------------------
# Issuer or Subject substrings. We match loosely because formatting varies by
# cert format and locale.
$MicrosoftMarkers = @(
    'Microsoft Root Certificate Authority 2010',
    'Microsoft Root Certificate Authority 2011',
    'Microsoft Windows Production PCA 2011',
    'Microsoft Windows UEFI CA 2023',
    'Microsoft Corporation UEFI CA 2011',
    'Microsoft Corporation UEFI CA 2023',
    'Microsoft Corporation KEK CA 2011',
    'Microsoft Corporation KEK 2K CA 2023'
)
$OEMMarkers = @(
    'DellInc','Hewlett-Packard','HPInc','Lenovo','ASUSTeK','ASUS','Gigabyte',
    'MSI','Micro-Star','ASRock','Intel','AMI','Insyde','Phoenix','Acer',
    'Samsung','Toshiba','Sony','Fujitsu','Panasonic','Razer','Clevo','Framework'
)
$LinuxMarkers = @('Canonical','Red Hat','Debian','SUSE','Fedora','openSUSE','Ubuntu','MOK')

# ===========================================================================
Hdr 'E-0511 deep dive: Unable to verify Secure boot'
Say ("Generated: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
Say ("Admin:     {0}" -f $IsAdmin)

# ===========================================================================
Hdr 'Firmware and boot mode'

$firmware = if ($env:firmware_type) { $env:firmware_type } else { 'unknown' }
Row 'Firmware is UEFI' $(if ($firmware -eq 'UEFI') {'PASS'} elseif ($firmware -eq 'Legacy') {'FAIL'} else {'WARN'}) "detected=$firmware"

try {
    $sysDisk = Get-Disk | Where-Object { $_.IsBoot } | Select-Object -First 1
    Row 'System disk is GPT' $(if ($sysDisk.PartitionStyle -eq 'GPT') {'PASS'} else {'FAIL'}) ("PartitionStyle={0} Model={1}" -f $sysDisk.PartitionStyle, $sysDisk.Model)
} catch {
    Row 'System disk is GPT' 'WARN' "could not read: $($_.Exception.Message)"
}

try {
    $bcd = (bcdedit /enum '{current}' 2>&1) -join "`n"
    if ($bcd -match 'winload\.efi') { Row 'BCD current loader is winload.efi (UEFI path)' 'PASS' '' }
    elseif ($bcd -match 'winload\.exe') { Row 'BCD current loader is winload.efi (UEFI path)' 'FAIL' 'using winload.exe (legacy path)' }
    else { Row 'BCD current loader is winload.efi (UEFI path)' 'WARN' 'bcdedit output not parseable without admin' }
} catch {}

# ===========================================================================
Hdr 'Secure Boot active state'

$sbState = $null
try { $sbState = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop } catch {}
$ub = $sbState.UEFISecureBootEnabled
Row 'UEFISecureBootEnabled=1' $(if ($ub -eq 1) {'PASS'} elseif ($ub -eq 0) {'FAIL'} else {'WARN'}) "value=$(if ($null -eq $ub) {'<not set>'} else {$ub})"
$sm = $sbState.SetupMode
Row 'SetupMode=0 (PK enrolled)' $(if ($sm -eq 0) {'PASS'} elseif ($sm -eq 1) {'FAIL'} else {'WARN'}) "value=$(if ($null -eq $sm) {'<not set, usually means SB is off at firmware level>'} else {$sm})"
if ($sbState -and $sbState.PSObject.Properties['AuditMode'] -and $null -ne $sbState.AuditMode) {
    Row 'AuditMode=0'    $(if ($sbState.AuditMode    -eq 0) {'PASS'} else {'FAIL'}) "value=$($sbState.AuditMode)  (1 means log-only, no enforcement)"
}
if ($sbState -and $sbState.PSObject.Properties['DeployedMode'] -and $null -ne $sbState.DeployedMode) {
    Row 'DeployedMode=1' $(if ($sbState.DeployedMode -eq 1) {'PASS'} else {'WARN'}) "value=$($sbState.DeployedMode)"
}

try {
    $sbCmd = Confirm-SecureBootUEFI -ErrorAction Stop
    Row 'Confirm-SecureBootUEFI' $(if ($sbCmd) {'PASS'} else {'FAIL'}) "returned=$sbCmd"
} catch { Row 'Confirm-SecureBootUEFI' 'WARN' "could not call: $($_.Exception.Message)" }

# ===========================================================================
Hdr 'Secure Boot key material (PK, KEK, db, dbx)'

function Get-SbVarDigest {
    param([string]$Name)
    try {
        $v = Get-SecureBootUEFI -Name $Name -ErrorAction Stop
        [PSCustomObject]@{ Name = $Name; Bytes = $v.Bytes; Size = $v.Bytes.Length }
    } catch {
        [PSCustomObject]@{ Name = $Name; Bytes = $null; Size = 0; Error = $_.Exception.Message }
    }
}

# Parses an EFI_SIGNATURE_LIST concatenation and returns PSObjects with the
# individual EFI_SIGNATURE_DATA entries and (for x509 entries) a parsed cert.
# Slice casts are critical on PS 5.1: $bytes[$a..$b] returns Object[], not byte[].
function Parse-EfiSigList {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -lt 28) { return @() }
    $result = New-Object System.Collections.Generic.List[object]
    $idx = 0
    while ($idx -le ($Bytes.Length - 28)) {
        $sigType  = [Guid]::new([byte[]]($Bytes[$idx..($idx+15)]))
        $listSize = [BitConverter]::ToUInt32($Bytes, $idx + 16)
        $hdrSize  = [BitConverter]::ToUInt32($Bytes, $idx + 20)
        $sigSize  = [BitConverter]::ToUInt32($Bytes, $idx + 24)
        if ($listSize -lt 28 -or ($idx + $listSize) -gt $Bytes.Length -or $sigSize -eq 0) { break }
        $sigsStart = $idx + 28 + $hdrSize
        $count = [int](($listSize - 28 - $hdrSize) / $sigSize)
        for ($i = 0; $i -lt $count; $i++) {
            $o = $sigsStart + ($i * $sigSize)
            if (($o + $sigSize) -gt $Bytes.Length) { break }
            $owner   = [Guid]::new([byte[]]($Bytes[$o..($o+15)]))
            $dataLen = $sigSize - 16
            $data    = [byte[]]($Bytes[($o+16)..($o+16+$dataLen-1)])
            $parsed  = $null
            # x509 cert: a5c059a1-94e4-4aa7-87b5-ab155c2bf072
            if ($sigType -eq [Guid]'a5c059a1-94e4-4aa7-87b5-ab155c2bf072') {
                try { $parsed = [Security.Cryptography.X509Certificates.X509Certificate2]::new($data) } catch {}
            }
            $result.Add([PSCustomObject]@{
                SignatureType  = $sigType.ToString()
                SignatureOwner = $owner.ToString()
                DataLength     = $dataLen
                Certificate    = $parsed
            }) | Out-Null
        }
        $idx += [int]$listSize
    }
    $result
}

function Describe-Cert {
    param($cert)
    if (-not $cert) { return '(hash entry, no X.509)' }
    $subj = ($cert.Subject -replace '^.*CN=([^,]+).*$','$1').Trim()
    $iss  = ($cert.Issuer  -replace '^.*CN=([^,]+).*$','$1').Trim()
    "Subject='$subj' Issuer='$iss' NotAfter=$($cert.NotAfter.ToString('yyyy-MM-dd'))"
}

function Classify-Cert {
    param($cert)
    if (-not $cert) { return 'hash' }
    $s = "$($cert.Subject) $($cert.Issuer)"
    foreach ($m in $MicrosoftMarkers) { if ($s -match [regex]::Escape($m)) { return 'Microsoft' } }
    foreach ($m in $OEMMarkers)       { if ($s -match [regex]::Escape($m)) { return "OEM:$m" } }
    foreach ($m in $LinuxMarkers)     { if ($s -match [regex]::Escape($m)) { return "Linux:$m" } }
    return 'Unknown'
}

foreach ($var in @('PK','KEK','db','dbx')) {
    Sub "$var"
    $v = Get-SbVarDigest -Name $var
    if (-not $v.Bytes) {
        Row "$var readable" 'WARN' "cannot read: $($v.Error)  (needs admin on UEFI)"
        continue
    }
    Row "$var present" 'PASS' "$($v.Size) bytes"
    $entries = Parse-EfiSigList -Bytes $v.Bytes
    Row "$var entry count > 0" $(if ($entries.Count -gt 0) {'PASS'} else {'FAIL'}) "entries=$($entries.Count)"
    $buckets = @{ Microsoft = 0; 'OEM:*' = 0; 'Linux:*' = 0; Unknown = 0; Hash = 0 }
    foreach ($e in $entries) {
        $cls = Classify-Cert -cert $e.Certificate
        switch -regex ($cls) {
            '^Microsoft$' { $buckets['Microsoft']++ }
            '^OEM:'       { $buckets['OEM:*']++ }
            '^Linux:'     { $buckets['Linux:*']++ }
            'hash'        { $buckets['Hash']++ }
            default       { $buckets['Unknown']++ }
        }
        if ($var -in 'PK','KEK' -or $cls -ne 'Microsoft') {
            Dump "  entry" "owner=$($e.SignatureOwner) class=$cls $(Describe-Cert $e.Certificate)"
        }
    }
    Dump "  bucket counts" (($buckets.GetEnumerator() | Where-Object { $_.Value -gt 0 } | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')

    switch ($var) {
        'PK' {
            Row 'PK is Microsoft or OEM' $(if ($buckets['Microsoft'] -gt 0 -or $buckets['OEM:*'] -gt 0) {'PASS'} else {'FAIL'}) 'anything else means custom/enterprise PK, backend may not know this root'
        }
        'KEK' {
            Row 'KEK has at least one Microsoft entry' $(if ($buckets['Microsoft'] -gt 0) {'PASS'} else {'FAIL'}) 'Microsoft KEK is what lets Windows update db/dbx'
        }
        'db' {
            Row 'db has at least one Microsoft entry' $(if ($buckets['Microsoft'] -gt 0) {'PASS'} else {'FAIL'}) ''
            if ($buckets['Linux:*'] -gt 0) { Row 'db contains Linux/MOK entries' 'INFO' "count=$($buckets['Linux:*']) (dual-boot setups can look odd to EAC)" }
            if ($buckets['Unknown']  -gt 0) { Row 'db contains unknown entries' 'WARN' "count=$($buckets['Unknown'])" }
        }
        'dbx' {
            # dbx overflow: Microsoft warned that pushing more revocations can exceed firmware variable size.
            # Typical NV size caps are 32-64 KiB per variable on most mainboards.
            Row 'dbx size under typical 32 KiB cap' $(if ($v.Size -lt 32768) {'PASS'} elseif ($v.Size -lt 65536) {'WARN'} else {'FAIL'}) "size=$($v.Size) bytes  (overflow blocks future CVE revocations)"
        }
    }
}

# ===========================================================================
Hdr 'CVE-2023-24932 / KB5025885 rollout state'
Say 'Microsoft is rotating Windows UEFI boot certs. Partial rollouts can present'
Say 'as 0511 on the backend even though SB is "on" in the registry.'

try {
    $sbUpd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot' -ErrorAction Stop
    $avail = $sbUpd.AvailableUpdates
    # Documented bits (KB5025885):
    #   0x10  Revocations applied to dbx
    #   0x40  2023 certs added to db
    #   0x80  Old 2011 CA revoked in dbx
    #   0x100 Boot Manager updated (SVN bump)
    #   0x200 Code Integrity Boot Policy updated
    #   0x400 SKUSiPolicy.p7b updated
    $bits = @{
        0x10  = 'dbx revocations applied'
        0x40  = '2023 certs added to db'
        0x80  = '2011 CA revoked in dbx'
        0x100 = 'Boot Manager SVN updated'
        0x200 = 'CI Boot Policy updated'
        0x400 = 'SKUSiPolicy.p7b updated'
    }
    Dump 'AvailableUpdates raw' ("0x{0:X} ({0})" -f $avail)
    foreach ($b in $bits.Keys | Sort-Object) {
        $set = ($avail -band $b) -ne 0
        Row ("  stage bit 0x{0:X3}: {1}" -f $b, $bits[$b]) $(if ($set) {'PASS'} else {'WARN'}) $(if ($set) {'applied'} else {'pending'})
    }
    $fullyRolled = ($avail -band 0x7F0) -eq 0x7F0
    Row 'CVE-2023-24932 rollout fully applied' $(if ($fullyRolled) {'PASS'} else {'WARN'}) "AvailableUpdates=0x$($avail.ToString('X'))"
} catch {
    Row 'SecureBoot AvailableUpdates readable' 'WARN' "failed: $($_.Exception.Message)"
}

# ===========================================================================
Hdr 'TCG log replay (what Microsoft thinks of this machine)'
Say 'The JSON sidecar under C:\Windows\Logs\MeasuredBoot is Microsoft''s own'
Say 'attestation health verdict. These three fields map almost 1:1 to 0511.'

try {
    $jf = Get-ChildItem C:\Windows\Logs\MeasuredBoot\*.json -ErrorAction Stop |
          Where-Object { $_.Name -notmatch 'DRTM' } |
          Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $jf) { Row 'JSON sidecar present' 'WARN' 'no non-DRTM json found' }
    else {
        $jtxt = [IO.File]::ReadAllText($jf.FullName, [Text.Encoding]::Unicode)
        $jobj = $jtxt | ConvertFrom-Json
        Dump 'JSON file' $jf.Name
        Dump 'HealthStatus' $jobj.HealthStatus
        Row 'HealthStatus is Attestable' $(if ($jobj.HealthStatus -eq 'Attestable') {'PASS'} else {'FAIL'}) "value=$($jobj.HealthStatus)"

        $get = { param($field) foreach ($s in 'Required','Expected','Informational') { foreach ($r in $jobj.$s) { if ($r.Field -eq $field) { return $r } } } }
        $pcrsOk = & $get 'PcrsMatchTcgLog'
        if ($pcrsOk) { Row 'PcrsMatchTcgLog' $(if ($pcrsOk.Value -eq $true) {'PASS'} else {'FAIL'}) "value=$($pcrsOk.Value)  (this is the live PCR replay of the log)" }
        $sb = & $get 'SecureBootEnabled'
        if ($sb) {
            Row 'SecureBootEnabled (firmware)' $(if ($sb.ValueFromComputer -eq $true) {'PASS'} else {'FAIL'}) "ValueFromComputer=$($sb.ValueFromComputer)"
            Row 'SecureBootEnabled (TcgLog)'   $(if ($sb.ValueFromTcgLog   -eq $true) {'PASS'} else {'FAIL'}) "ValueFromTcgLog=$($sb.ValueFromTcgLog)"
        }
        $tcgFound = & $get 'TcgLogFound'
        if ($tcgFound) { Row 'TcgLogFound' $(if ($tcgFound.Value -eq $true) {'PASS'} else {'FAIL'}) "value=$($tcgFound.Value)" }
        $curFs = & $get 'CurrentTcgLogFoundInFileSystem'
        if ($curFs) { Row 'CurrentTcgLogFoundInFileSystem' $(if ($curFs.Value -eq $true) {'PASS'} else {'FAIL'}) "value=$($curFs.Value)" }
    }
} catch {
    Row 'JSON sidecar readable' 'WARN' "failed: $($_.Exception.Message)"
}

# ===========================================================================
Hdr 'Measured boot log sanity'

$mb = 'C:\Windows\Logs\MeasuredBoot'
Row 'MeasuredBoot folder exists' $(if (Test-Path $mb) {'PASS'} else {'FAIL'}) $mb
if (Test-Path $mb) {
    $all = Get-ChildItem $mb -Filter *.log -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    $boot = $all | Where-Object { $_.Name -notmatch 'DRTM' }
    Row 'At least one boot log file' $(if ($boot.Count -gt 0) {'PASS'} else {'FAIL'}) "count=$($boot.Count)"
    if ($boot.Count -gt 0) {
        $n = $boot[0]
        try {
            $boottime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            $skewSec  = [math]::Abs(($boottime - $n.LastWriteTime).TotalSeconds)
            Row 'Newest boot log aligns with last boot' $(if ($skewSec -lt 600) {'PASS'} elseif ($skewSec -lt 3600) {'WARN'} else {'FAIL'}) ("skew={0:n0}s" -f $skewSec)
        } catch {}
        Row 'Newest boot log size > 1 KB' $(if ($n.Length -gt 1024) {'PASS'} else {'FAIL'}) "size=$($n.Length)"
    }
    # Registry-cached WBCL copy should also exist
    try {
        $wbcl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\IntegrityServices' -Name WBCL -ErrorAction Stop).WBCL
        Row 'Registry WBCL cached copy present' 'PASS' "$($wbcl.Length) bytes"
    } catch { Row 'Registry WBCL cached copy present' 'WARN' 'not found' }
}

# ===========================================================================
Hdr 'State drift signals (pending reboot, TPM clear, unclean shutdowns)'

$pending = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending = $true }
try { if ((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop).GetValue('PendingFileRenameOperations')) { $pending = $true } } catch {}
Row 'No pending reboot' $(if (-not $pending) {'PASS'} else {'FAIL'}) "pending=$pending  (a pending reboot means the running firmware state and the next boot measurements will differ)"

try {
    $tpmEv = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-TPM-WMI'; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue
    $clears = $tpmEv | Where-Object { $_.Id -in 1026,1033,513 }
    if ($clears) { Row 'No TPM clear in last 7 days' 'FAIL' ("found {0}; newest={1} id={2}" -f $clears.Count, $clears[0].TimeCreated, $clears[0].Id) }
    else { Row 'No TPM clear in last 7 days' 'PASS' '' }
} catch {}

try {
    $k41 = Get-WinEvent -FilterHashtable @{LogName='System'; Id=41; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue
    if ($k41) { Row 'No Kernel-Power 41 in last 7 days' 'WARN' ("count={0}; newest={1}" -f $k41.Count, $k41[0].TimeCreated) }
    else { Row 'No Kernel-Power 41 in last 7 days' 'PASS' '' }
} catch {}

try {
    $fs = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction Stop).HiberbootEnabled
    Row 'Fast Startup disabled' $(if ($fs -eq 0) {'PASS'} else {'FAIL'}) "HiberbootEnabled=$fs"
} catch {}

# ===========================================================================
Hdr 'Bootloader identity (shim / GRUB / third-party)'

$esp = $null
try { $esp = Get-Partition | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } | Select-Object -First 1 } catch {}
if (-not $esp) { Row 'EFI System Partition found' 'WARN' 'could not enumerate' }
else {
    Row 'EFI System Partition found' 'PASS' ("disk={0} partition={1}" -f $esp.DiskNumber, $esp.PartitionNumber)
    $tempMount = "$env:TEMP\espmount_$([Guid]::NewGuid().ToString('N'))"
    try {
        $esp | Add-PartitionAccessPath -AccessPath $tempMount -ErrorAction SilentlyContinue
        if (Test-Path $tempMount) {
            $msBoot = Test-Path (Join-Path $tempMount 'EFI\Microsoft\Boot\bootmgfw.efi')
            Row 'Microsoft bootmgfw.efi present on ESP' $(if ($msBoot) {'PASS'} else {'WARN'}) ''
            $shim = Get-ChildItem $tempMount -Recurse -Include 'shim*.efi','grub*.efi' -ErrorAction SilentlyContinue
            if ($shim) {
                Row 'Linux shim/GRUB present on ESP' 'WARN' (($shim | ForEach-Object { $_.Name }) -join ', ')
            } else {
                Row 'No Linux shim/GRUB on ESP' 'PASS' ''
            }
            $other = Get-ChildItem (Join-Path $tempMount 'EFI') -Directory -ErrorAction SilentlyContinue |
                     Where-Object { $_.Name -notin 'Microsoft','Boot' }
            if ($other) { Row 'Non-Microsoft EFI vendor folders' 'INFO' (($other | ForEach-Object { $_.Name }) -join ', ') }
            $esp | Remove-PartitionAccessPath -AccessPath $tempMount -ErrorAction SilentlyContinue
            Remove-Item $tempMount -Force -Recurse -ErrorAction SilentlyContinue
        }
    } catch { Row 'ESP inspection' 'WARN' $_.Exception.Message }
}

try {
    $firmwareEntries = (bcdedit /enum firmware 2>&1) -join "`n"
    $hasShim = $firmwareEntries -match 'shim' -or $firmwareEntries -match 'grub' -or $firmwareEntries -match 'ubuntu'
    Row 'No Linux UEFI boot entries' $(if (-not $hasShim) {'PASS'} else {'WARN'}) $(if ($hasShim) {'bcdedit found shim/grub/ubuntu entries'} else {''})
} catch {}

# ===========================================================================
Hdr 'Virtualization-based security (can extend PCRs post-boot)'

try {
    $dg = Get-CimInstance -Namespace 'Root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    Dump 'VBS running'                 $dg.VirtualizationBasedSecurityStatus
    Dump 'CodeIntegrityPolicyEnforced' $dg.CodeIntegrityPolicyEnforcementStatus
    Dump 'HVCI running'                $dg.SecurityServicesRunning
    Dump 'HVCI configured'             $dg.SecurityServicesConfigured
    Row 'VBS state (informational only)' 'INFO' "status=$($dg.VirtualizationBasedSecurityStatus)"
} catch {
    Row 'Win32_DeviceGuard readable' 'WARN' "failed: $($_.Exception.Message)"
}

# ===========================================================================
Hdr 'OEM post-boot measurement agents (add events EAC can''t predict)'

$oemProbes = @(
    @{Name='HP Wolf Security';     Path='C:\Program Files\HP\HP Wolf Security'},
    @{Name='HP Sure Start';        Path='C:\Program Files (x86)\Hewlett-Packard\HP SureStart'},
    @{Name='Lenovo Vantage';       Path='C:\ProgramData\Lenovo\ImController'},
    @{Name='Lenovo ThinkShield';   Path='C:\Program Files\Lenovo\ThinkShield'},
    @{Name='Dell Trusted Device';  Path='C:\Program Files\Dell\TrustedDevice'},
    @{Name='Dell SupportAssist';   Path='C:\Program Files\Dell\SupportAssistAgent'},
    @{Name='Absolute Computrace';  Path='C:\Program Files (x86)\Absolute'},
    @{Name='Samsung Knox (PC)';    Path='C:\Program Files\Samsung\Knox'}
)
$oemHit = $false
foreach ($p in $oemProbes) {
    if (Test-Path $p.Path) { Row ("OEM agent present: {0}" -f $p.Name) 'WARN' $p.Path; $oemHit = $true }
}
if (-not $oemHit) { Row 'No known OEM post-boot agent' 'PASS' '' }

# ===========================================================================
Hdr 'Cleanup tools that delete MeasuredBoot logs'

$cleanupProbes = @(
    @{Name='CCleaner';            Path='C:\Program Files\CCleaner\CCleaner64.exe'},
    @{Name='CCleaner (x86)';      Path='C:\Program Files (x86)\CCleaner\CCleaner.exe'},
    @{Name='BleachBit';           Path='C:\Program Files (x86)\BleachBit\bleachbit.exe'},
    @{Name='BleachBit (x64)';     Path='C:\Program Files\BleachBit\bleachbit.exe'},
    @{Name='Dism++';              Path='C:\Program Files\Dism++\Dism++x64.exe'},
    @{Name='Wise Disk Cleaner';   Path='C:\Program Files (x86)\Wise\Wise Disk Cleaner\WiseDiskCleaner.exe'},
    @{Name='Glary Utilities';     Path='C:\Program Files (x86)\Glary Utilities 5\Integrator.exe'},
    @{Name='PrivaZer';            Path='C:\Program Files\PrivaZer\PrivaZer.exe'},
    @{Name='Advanced SystemCare'; Path='C:\Program Files (x86)\IObit\Advanced SystemCare\ASCService.exe'},
    @{Name='O&O ShutUp10';        Path='C:\Program Files\O&O Software\OOShutUp10\OOSU10.exe'}
)
$cHit = $false
foreach ($p in $cleanupProbes) {
    if (Test-Path $p.Path) { Row ("Cleanup tool: {0}" -f $p.Name) 'WARN' $p.Path; $cHit = $true }
}
if (-not $cHit) { Row 'No known cleanup tools installed' 'PASS' '' }

# ===========================================================================
Hdr 'Boot image signatures (bootmgfw.efi, winload.efi)'
Say 'Verifies the on-disk Windows loader binaries are Microsoft-signed. A'
Say 'tampered loader is uncommon but produces a very clean 0511 when it hits.'

foreach ($img in @(
    'C:\Windows\Boot\EFI\bootmgfw.efi',
    'C:\Windows\Boot\EFI\winload.efi',
    'C:\Windows\System32\winload.efi'
)) {
    if (-not (Test-Path $img)) { Row ("$img") 'INFO' 'not present'; continue }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $img -ErrorAction Stop
        $signer = ($sig.SignerCertificate.Subject -replace '^.*CN=([^,]+).*$','$1').Trim()
        $ok = ($sig.Status -eq 'Valid') -and ($signer -match 'Microsoft Windows')
        Row ("Signature valid + Microsoft: $(Split-Path $img -Leaf)") $(if ($ok) {'PASS'} else {'FAIL'}) "status=$($sig.Status) signer='$signer'"
    } catch { Row ("Signature check: $img") 'WARN' $_.Exception.Message }
}

# ===========================================================================
Hdr 'Verdict'

if ($script:fails.Count -eq 0 -and $script:warns.Count -eq 0) {
    Say 'Nothing stood out. If the game still throws E-0511 on this machine,' Green
    Say 'the failure is on the EAC-EOS backend side (stale trusted-root list,'  Green
    Say 'backend regression, or a signal this script does not look at).'        Green
} else {
    if ($script:fails.Count -gt 0) {
        Say ("{0} hard failure(s):" -f $script:fails.Count) Red
        foreach ($f in $script:fails) { Say "  - $f" Red }
    }
    if ($script:warns.Count -gt 0) {
        Say ("{0} soft warning(s):" -f $script:warns.Count) Yellow
        foreach ($w in $script:warns) { Say "  - $w" Yellow }
    }
}

try {
    $script:log -join [Environment]::NewLine | Out-File -FilePath $OutFile -Encoding utf8 -Force
    Say ''
    Say ("Full report written to: {0}" -f $OutFile) Cyan
} catch { Say "Could not write report: $($_.Exception.Message)" Red }

if (-not $NoElevate -and $Host.Name -eq 'ConsoleHost') {
    Say ''
    Say 'Press Enter to close...' Gray
    [void][Console]::ReadLine()
}
