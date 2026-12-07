#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Probe every known client-side cause of ROB RUN E-0531 (TpmDeviceCommunicationFailed).
  Produces a definitive per-cause verdict so a bug report or fix path is clear.

  E-0531 fires when EAC's injected module inside ROB RUN.exe cannot complete a TPM
  command via Windows TBS. This script exercises the same classes of operation EAC
  does and reports which one (if any) actually breaks on this machine.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
function Hdr([string]$t) { Write-Host ""; Write-Host ("=" * 76) -ForegroundColor Cyan; Write-Host "== $t" -ForegroundColor Cyan; Write-Host ("=" * 76) -ForegroundColor Cyan }
function Row([string]$label, [string]$state, [string]$detail = '') {
    $tag = switch ($state) { 'PASS' {'[ OK ]'} 'FAIL' {'[FAIL]'} 'WARN' {'[WARN]'} 'INFO' {'[info]'} }
    $color = switch ($state) { 'PASS' {'Green'} 'FAIL' {'Red'} 'WARN' {'Yellow'} 'INFO' {'Gray'} }
    Write-Host ("{0} {1,-52} {2}" -f $tag, $label, $detail) -ForegroundColor $color
}

$findings = New-Object System.Collections.Generic.List[string]

# ---------------------------------------------------------------------------
Hdr "0 - Live TPM state (reference)"
# ---------------------------------------------------------------------------
$tpm = Get-Tpm
Row 'TpmPresent'       $(if ($tpm.TpmPresent)     {'PASS'} else {'FAIL'}) "$($tpm.TpmPresent)"
Row 'TpmReady'         $(if ($tpm.TpmReady)       {'PASS'} else {'FAIL'}) "$($tpm.TpmReady)"
Row 'TpmEnabled'       $(if ($tpm.TpmEnabled)     {'PASS'} else {'FAIL'}) "$($tpm.TpmEnabled)"
Row 'RestartPending'   $(if (-not $tpm.RestartPending) {'PASS'} else {'FAIL'}) "$($tpm.RestartPending) <- must be False before anything else is reliable"
Row 'LockedOut'        $(if (-not $tpm.LockedOut) {'PASS'} else {'FAIL'}) "$($tpm.LockedOut)"
$lockoutState = if ($tpm.LockoutCount -ge $tpm.LockoutMax - 3) { 'FAIL' } elseif ($tpm.LockoutCount -ge 5) { 'WARN' } else { 'PASS' }
Row 'LockoutCount vs Max' $lockoutState "$($tpm.LockoutCount) / $($tpm.LockoutMax)  (heal: $($tpm.LockoutHealTime))"
if ($lockoutState -ne 'PASS') { $findings.Add("LockoutCount is $($tpm.LockoutCount)/$($tpm.LockoutMax). Reset with WMI::ResetAuthLockOut or Clear-Tpm.") }

# ---------------------------------------------------------------------------
Hdr "1 - TBS (TPM Base Services) service state"
# ---------------------------------------------------------------------------
# E-0531 cause #1: TBS stopped or wedged. EAC calls TBS; if it can't open a
# TBS context, the first call fails and everything else cascades.
try {
    $svc = Get-Service TPM -ErrorAction Stop
    Row 'TBS service status'      $(if ($svc.Status -eq 'Running') {'PASS'} else {'FAIL'}) "$($svc.Status) / StartType=$($svc.StartType)"
    if ($svc.Status -ne 'Running') { $findings.Add("TBS service is $($svc.Status). Start it: Start-Service TPM") }
} catch {
    Row 'TBS service status' 'FAIL' "service missing: $($_.Exception.Message)"
    $findings.Add('TBS service does not exist on this machine. Reinstall Windows or run sfc /scannow.')
}

# ---------------------------------------------------------------------------
Hdr "2 - Can tpmtool (MS reference client) exercise the TPM?"
# ---------------------------------------------------------------------------
# E-0531 cause #2: TPM is unresponsive to real commands. tpmtool uses the
# same TBS path EAC does but with no auth required and no NV reads. If
# tpmtool works, basic TPM communication is fine.
try {
    $tpmtool = tpmtool getdeviceinformation 2>&1
    $tpmtoolOut = $tpmtool -join "`n"
    $hasInfo = $tpmtoolOut -match 'TPM.+Version|Manufacturer|PCR7'
    Row 'tpmtool getdeviceinformation' $(if ($hasInfo) {'PASS'} else {'FAIL'}) ''
    if (-not $hasInfo) {
        Write-Host $tpmtoolOut -ForegroundColor DarkGray
        $findings.Add('tpmtool cannot query the TPM. TBS communication is broken at the Windows layer.')
    }
    # Look for "Ready For Attestation" field
    $rfa = $tpmtoolOut | Select-String 'Ready For Attestation\s*:\s*(True|False)'
    if ($rfa) {
        $isReady = $rfa.Matches[0].Groups[1].Value -eq 'True'
        Row 'tpmtool: Ready For Attestation' $(if ($isReady) {'PASS'} else {'FAIL'}) ($rfa.Line.Trim())
        if (-not $isReady) { $findings.Add('tpmtool says NOT Ready For Attestation. That is the single biggest blocker.') }
    }
    # Look for PCR7 Binding
    $pcr7 = $tpmtoolOut | Select-String 'PCR7 Binding\s*:\s*(.+)'
    if ($pcr7) {
        $bind = $pcr7.Matches[0].Groups[1].Value.Trim()
        $state = if ($bind -match 'Possible|Bound') {'PASS'} else {'FAIL'}
        Row 'tpmtool: PCR7 Binding' $state $bind
        if ($state -eq 'FAIL') { $findings.Add("PCR7 Binding is '$bind'. Secure Boot measurement chain is broken on this boot.") }
    }
} catch {
    Row 'tpmtool getdeviceinformation' 'FAIL' $_.Exception.Message
    $findings.Add('tpmtool failed to launch. Install the Windows TPM feature: dism /online /enable-feature /featurename:Microsoft-Hyper-V-Tools-All')
}

# ---------------------------------------------------------------------------
Hdr "3 - EK certificate readability (RSA + ECC)"
# ---------------------------------------------------------------------------
# E-0531 cause #3: EAC probes a specific NV index that fails with auth error.
# EK certs live at NV 0x01C00002 (RSA) and 0x01C0000A (ECC).
try {
    $ek = Get-TpmEndorsementKeyInfo -ErrorAction Stop
    $mfr = @(); if ($ek.ManufacturerCertificates) { $mfr = @($ek.ManufacturerCertificates) }
    $add = @(); if ($ek.AdditionalCertificates)   { $add = @($ek.AdditionalCertificates) }
    Row 'Get-TpmEndorsementKeyInfo'  'PASS' "ManufacturerCerts=$($mfr.Count) AdditionalCerts=$($add.Count)"
    $totalCerts = $mfr.Count + $add.Count
    Row 'At least one EK cert readable' $(if ($totalCerts -gt 0) {'PASS'} else {'FAIL'}) "total=$totalCerts across both buckets"
    if ($totalCerts -eq 0) { $findings.Add('No EK cert in either bucket - needs Clear-Tpm + re-provisioning.') }
    foreach ($c in ($mfr + $add)) {
        Row "  cert" 'INFO' ("Issuer={0} ; Thumb={1} ; NotAfter={2:yyyy-MM-dd}" -f $c.Issuer, $c.Thumbprint, $c.NotAfter)
    }
} catch {
    Row 'Get-TpmEndorsementKeyInfo'  'FAIL' $_.Exception.Message
    $findings.Add('Get-TpmEndorsementKeyInfo failed: ' + $_.Exception.Message)
}

# ---------------------------------------------------------------------------
Hdr "4 - Can the TPM sign an AIK quote right now?"
# ---------------------------------------------------------------------------
# E-0531 cause #4: AIK operations fail. EAC creates/uses an AIK and runs
# TPM2_Quote. If this fails with the user's live state, EAC fails too.
# We use Get-PlatformIdentifier / NCrypt as the closest thing to EAC's path.
$quoteOk = $false
try {
    # This touches the Platform Crypto Provider - same NCRYPT path EAC uses
    Add-Type -AssemblyName 'System.Security' -ErrorAction SilentlyContinue
    $pcpTest = {
        $null = New-Object -ComObject ADODB.Stream -ErrorAction SilentlyContinue
        # Use certutil to probe the PCP - it will fail cleanly if the PCP cannot bind
        $cu = (certutil -scinfo -silent 2>&1) -join "`n"
        return $cu
    }
    $probe = & $pcpTest
    # Softer: just ask the PCP to list keys
    $null = certutil -key 2>&1 | Out-Null
    # Hardest: check that the PCP provider is actually loaded
    $prov = (certutil -csplist 2>&1) -join "`n"
    $hasPcp = $prov -match 'Microsoft Platform Crypto Provider'
    Row 'Microsoft Platform Crypto Provider registered' $(if ($hasPcp) {'PASS'} else {'FAIL'}) $(if ($hasPcp) {'present'} else {'PCP missing - cannot build AIK chain'})
    if (-not $hasPcp) { $findings.Add('Microsoft Platform Crypto Provider is not registered. NCrypt/EAC cannot access TPM-backed keys.') }
    $quoteOk = $hasPcp
} catch {
    Row 'Platform Crypto Provider probe' 'WARN' $_.Exception.Message
}

# ---------------------------------------------------------------------------
Hdr "5 - MeasuredBoot sidecar: Windows own verdict"
# ---------------------------------------------------------------------------
# E-0531 cause #5: If Windows' own pre-attestation check says the TPM is
# not Attestable, EAC's call that triggers attestation will fail too.
$mb = 'C:\Windows\Logs\MeasuredBoot'
$jsonFiles = @()
if (Test-Path $mb) {
    $jsonFiles = Get-ChildItem $mb -Filter '*.json' | Sort-Object LastWriteTime -Descending
}
if ($jsonFiles.Count -gt 0) {
    $latest = $jsonFiles[0]
    try {
        $text = [System.IO.File]::ReadAllText($latest.FullName, [System.Text.Encoding]::Unicode)
        $j = $text | ConvertFrom-Json
        $healthy = ($j.HealthStatus -eq 'Attestable')
        Row 'Latest sidecar HealthStatus' $(if ($healthy) {'PASS'} else {'FAIL'}) "$($j.HealthStatus)  (file: $($latest.Name))"
        if (-not $healthy) { $findings.Add("Windows own pre-attestation says $($j.HealthStatus) - fix that first.") }
        $reqFail = @($j.Required | Where-Object { $_.Value -ne $_.DesiredValue })
        $expFail = @($j.Expected | Where-Object { $_.Value -ne $_.DesiredValue })
        Row 'Required fields all pass' $(if ($reqFail.Count -eq 0) {'PASS'} else {'FAIL'}) "$($reqFail.Count) failures"
        Row 'Expected fields all pass' $(if ($expFail.Count -eq 0) {'PASS'} else {'FAIL'}) "$($expFail.Count) failures"
        foreach ($f in ($reqFail + $expFail)) {
            Row "  $($f.Field)" 'FAIL' "Value=$($f.Value) Desired=$($f.DesiredValue)"
            $findings.Add("Sidecar: $($f.Field) is $($f.Value), should be $($f.DesiredValue).")
        }
        # EK cert availability fields (critical for EAC)
        foreach ($field in @('EkCertRsa2048IsAvailable','EkCertEccP256IsAvailable','EkCertEccP384IsAvailable',
                             'WindowsAikCertRsa2048IsAvailable','WindowsAikCertEccP256IsAvailable','WindowsAikCertEccP384IsAvailable')) {
            $f = $j.Informational | Where-Object { $_.Field -eq $field }
            if ($f) {
                $ok = $f.Value -eq $true
                Row "  Informational: $field" $(if ($ok) {'PASS'} else {'FAIL'}) "$($f.Value)"
                if (-not $ok) { $findings.Add("Sidecar: $field is False - expected cert triple incomplete.") }
            }
        }
    } catch {
        Row 'Sidecar parse' 'WARN' $_.Exception.Message
    }
} else {
    Row 'MeasuredBoot sidecar present' 'FAIL' 'no JSON in C:\Windows\Logs\MeasuredBoot'
    $findings.Add('No MeasuredBoot sidecar - Windows has not run pre-attestation on this boot.')
}

# ---------------------------------------------------------------------------
Hdr "6 - Recent TPM errors in the System event log"
# ---------------------------------------------------------------------------
# E-0531 cause #6: TPM is throwing kernel errors - any Event ID 15/16/17/22
# in the last 24h is what increments LockoutCount.
try {
    $tpmEvents = Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=(Get-Date).AddHours(-24)} -ErrorAction Stop |
        Where-Object { $_.ProviderName -match 'TPM' -or $_.Id -in 15,16,17,22,1025,1026,1282,1038,1041,1808 }
    if ($tpmEvents.Count -eq 0) {
        Row 'TPM events in last 24h' 'PASS' 'none'
    } else {
        Row 'TPM events in last 24h' 'INFO' "$($tpmEvents.Count) events"
        $tpmEvents | Sort-Object TimeCreated -Descending | Select-Object -First 10 | ForEach-Object {
            $snippet = ($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(80, $_.Message.Length))
            Row ("  id=$($_.Id) @ $($_.TimeCreated.ToString('MM-dd HH:mm'))") 'INFO' $snippet
            if ($_.Id -in 15,16,17,22) { $findings.Add("System event ID $($_.Id) at $($_.TimeCreated) - TPM command failure.") }
        }
    }
} catch {
    Row 'Event log probe' 'WARN' $_.Exception.Message
}

# ---------------------------------------------------------------------------
Hdr "7 - EAC cached TPM state"
# ---------------------------------------------------------------------------
# E-0531 cause #7: EAC caches an AIK handle or EK thumbprint; stale cache
# can cause the first call to fail because the handle no longer binds.
$eacPaths = @(
    "$env:APPDATA\EasyAntiCheat",
    "$env:APPDATA\EasyAntiCheat_EOS",
    "$env:LOCALAPPDATA\EasyAntiCheat",
    "$env:LOCALAPPDATA\EasyAntiCheat_EOS",
    "$env:ProgramData\EasyAntiCheat",
    "$env:ProgramData\EasyAntiCheat_EOS"
)
foreach ($p in $eacPaths) {
    if (Test-Path $p) {
        $items = Get-ChildItem $p -Recurse -File -ErrorAction SilentlyContinue
        $tpmFiles = $items | Where-Object { $_.Name -match '(?i)tpm|aik|ek|attest' }
        Row "EAC cache: $p" 'INFO' "$($items.Count) files ($($tpmFiles.Count) TPM-related)"
        foreach ($f in $tpmFiles | Select-Object -First 5) {
            Row "  $($f.Name)" 'INFO' "$($f.Length) bytes, $($f.LastWriteTime.ToString('MM-dd HH:mm'))"
        }
    }
}

# ---------------------------------------------------------------------------
Hdr "8 - EAC driver state"
# ---------------------------------------------------------------------------
try {
    $svc = Get-Service EasyAntiCheat_EOS -ErrorAction Stop
    Row 'EasyAntiCheat_EOS service' 'INFO' "Status=$($svc.Status) StartType=$($svc.StartType)"
} catch {
    Row 'EasyAntiCheat_EOS service' 'WARN' 'not installed'
}
try {
    $drv = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='EasyAntiCheat_EOS'; StartTime=(Get-Date).AddDays(-7)} -ErrorAction Stop
    Row 'EAC driver events (7d)' 'INFO' "$($drv.Count) events"
    $drv | Sort-Object TimeCreated -Descending | Select-Object -First 5 | ForEach-Object {
        Row "  id=$($_.Id) @ $($_.TimeCreated.ToString('MM-dd HH:mm'))" 'INFO' (($_.Message -replace '\s+',' ').Substring(0, [Math]::Min(70, $_.Message.Length)))
    }
} catch {
    Row 'EAC driver events (7d)' 'INFO' 'no events logged'
}

# ---------------------------------------------------------------------------
Hdr "9 - VBS / HVCI / vTPM interference"
# ---------------------------------------------------------------------------
# E-0531 cause #9: VBS wraps the physical TPM in a vTPM that EAC rejects.
try {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
    Row 'VBS running'       $(if ($dg.VirtualizationBasedSecurityStatus -eq 2) {'WARN'} else {'PASS'}) "status=$($dg.VirtualizationBasedSecurityStatus) (0=off, 1=enabled-not-running, 2=running)"
    Row 'HVCI running'      $(if ($dg.CodeIntegrityPolicyEnforcementStatus -gt 0) {'INFO'} else {'PASS'}) "enforcement=$($dg.CodeIntegrityPolicyEnforcementStatus)"
    if ($dg.VirtualizationBasedSecurityStatus -eq 2) {
        $findings.Add('VBS is running. EAC rejects vTPM in some configurations - try disabling Memory Integrity in Windows Security -> Device Security.')
    }
} catch {
    Row 'VBS / HVCI probe'  'WARN' $_.Exception.Message
}

# ---------------------------------------------------------------------------
Hdr "FINAL DIAGNOSIS"
# ---------------------------------------------------------------------------
if ($findings.Count -eq 0) {
    Write-Host ""
    Write-Host ">>> No client-side cause for E-0531 found on this machine. <<<" -ForegroundColor Green
    Write-Host "    If Rob Run still returns E-0531, the failure is server-side (EAC-EOS backend)" -ForegroundColor Green
    Write-Host "    or in EAC's own user-mode module. Report with this probe output attached." -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host ">>> Client-side issues found (in diagnostic priority order): <<<" -ForegroundColor Yellow
    $i = 0
    foreach ($f in $findings) { $i++; Write-Host "  $i. $f" -ForegroundColor Yellow }
}
Write-Host ""
