#Requires -Version 5.1
<#
.SYNOPSIS
  Dumps which cert signed each boot component on this machine.

  Fetches mattifestation/TCGLogTools, patches a device-path bug in it, parses
  the newest non-DRTM measured boot log, and prints every PCR[7] authority
  event with its owner GUID. Anything not owned by Microsoft is flagged as an
  E-0513 candidate. Writes the whole parsed log to the Desktop as JSON for
  attaching to a bug report. No admin needed.
#>

param(
    [string]$ToolsPath = 'C:\tools\TCGLogTools',
    [string]$JsonOut   = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'tcg-boot-log.json')
)

$ErrorActionPreference = 'Stop'

# Owner GUIDs that Microsoft uses to sign Windows boot authorities.
$MsGuids = @(
    '77fa9abd-0359-4d32-bd60-28f4e78f784b'
)

if (-not (Test-Path (Join-Path $ToolsPath 'TCGLogTools.psd1'))) {
    Write-Host "Cloning TCGLogTools to $ToolsPath" -ForegroundColor Cyan
    New-Item -ItemType Directory -Path (Split-Path $ToolsPath) -Force | Out-Null
    git clone --depth 1 https://github.com/mattifestation/TCGLogTools.git $ToolsPath 2>&1 | Out-Host
}

# TCGLogTools' device-path walker over-reads by one node when the last byte of
# the buffer isn't a proper END node. Patch it in place, once.
$psm1 = Join-Path $ToolsPath 'TCGLogTools.psm1'
$txt  = [IO.File]::ReadAllText($psm1)
$buggy = '$MoreToParse = $null -ne $FilePathListBytes[$FilePathEntryIndex]'
$fixed = '$MoreToParse = ($FilePathEntryIndex + 4) -le $FilePathListBytes.Count'
if ($txt.Contains($buggy)) {
    Write-Host 'Patching device-path walker' -ForegroundColor Cyan
    [IO.File]::WriteAllText($psm1, $txt.Replace($buggy, $fixed))
}

Import-Module (Join-Path $ToolsPath 'TCGLogTools.psd1') -Force
$log = Get-ChildItem C:\Windows\Logs\MeasuredBoot\*.log |
       Where-Object { $_.Name -notmatch 'DRTM' } |
       Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $log) {
    Write-Host "No non-DRTM log under C:\Windows\Logs\MeasuredBoot. Nothing to parse." -ForegroundColor Red
    exit 1
}

Write-Host "`nParsing: $($log.FullName)" -ForegroundColor Cyan
$parsed = $log | ConvertTo-TCGEventLog
Write-Host "Events parsed: $($parsed.Events.Count)`n" -ForegroundColor Green

Write-Host 'PCR[7] variable authority events (this is what gates E-0513):' -ForegroundColor Cyan
$auth = @($parsed.Events | Where-Object { $_.EventType -eq 'EV_EFI_VARIABLE_AUTHORITY' -and $_.PCR -eq 7 })
Write-Host "$($auth.Count) found`n"

$flagged = @()
foreach ($e in $auth) {
    $ev   = $e.Event
    $sigs = @($ev.VariableData)
    if (-not $sigs) { $sigs = @($ev) }
    foreach ($s in $sigs) {
        $owner = ($s.SignatureOwner -as [string])
        if (-not $owner) { $owner = '<unknown>' }
        $isMs  = $MsGuids -contains $owner.ToLower()
        $hash  = if ($s.SignatureData -is [byte[]]) {
                    ($s.SignatureData[0..([Math]::Min(31, $s.SignatureData.Length - 1))] |
                        ForEach-Object { $_.ToString('X2') }) -join ''
                 } else { "$($s.SignatureData)" }
        $tag   = if ($isMs) { ' MS ' } else { 'FLAG' }
        $color = if ($isMs) { 'Green' } else { 'Red' }
        Write-Host ("  [{0}] var={1,-12} owner={2} data={3}" -f $tag, $ev.UnicodeName, $owner, $hash) -ForegroundColor $color
        if (-not $isMs) {
            $flagged += ,[PSCustomObject]@{ Variable = $ev.UnicodeName; Owner = $owner; Data = $hash }
        }
    }
}

Write-Host "`nImages loaded during this boot:" -ForegroundColor Cyan
$apps = @($parsed.Events | Where-Object EventType -eq 'EV_EFI_BOOT_SERVICES_APPLICATION')
Write-Host "$($apps.Count) found`n"
foreach ($a in $apps) {
    $path = ($a.Event | ConvertTo-Json -Compress -Depth 6)
    if ($path.Length -gt 200) { $path = $path.Substring(0, 200) + '...' }
    Write-Host ("  PCR[{0}]  {1}" -f $a.PCR, $path)
}

$parsed | ConvertTo-Json -Depth 12 | Out-File $JsonOut -Encoding utf8
Write-Host "`nFull parse saved to: $JsonOut" -ForegroundColor Cyan

Write-Host ''
if ($flagged.Count -eq 0) {
    Write-Host 'Every PCR[7] authority is Microsoft-owned. Nothing stands out client-side.' -ForegroundColor Green
    Write-Host 'If the game still throws E-0513, EAC is rejecting the issuer chain itself.' -ForegroundColor Green
    Write-Host 'Attach the JSON to the bug report.' -ForegroundColor Green
} else {
    Write-Host ("Found {0} non-Microsoft authority owner(s). Those are your E-0513 candidates:" -f $flagged.Count) -ForegroundColor Red
    $flagged | Format-Table -AutoSize | Out-Host
    Write-Host 'Attach the JSON to the bug report.' -ForegroundColor Yellow
}
