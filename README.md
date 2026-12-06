# robrun-tpm-check

A client-side diagnostic for the TPM attestation errors that ROB RUN's anti-cheat
(EasyAntiCheat for Epic Online Services) throws at players who actually have a
working TPM 2.0 and Secure Boot.

It runs the four checks that EAC-EOS does on its end, as close as Windows will
let you get to them from user-space, and tells you which ones your machine would
trip right now. It also dumps a detailed report you can attach to a bug report.

| Code | Enum | What this script checks |
|---|---|---|
| **E-0511** | `TpmBootSecureBootUnverified` | UEFI firmware, `UEFISecureBootEnabled`, `Confirm-SecureBootUEFI`, SetupMode, PK/KEK/db/dbx variables |
| **E-0512** | `TpmBootValidationFailed` | MeasuredBoot folder, newest boot-log skew vs last-boot time, Fast Startup, hibernation, recent unclean shutdowns, known log-wiping cleanup tools, OEM post-boot measurement agents |
| **E-0521** | `TpmCertificateIdentityFailed` | `Get-Tpm` state, spec version, manufacturer, lockout state, recent TPM clear/owner-change events, AMD fTPM-stutter CPU check |
| **E-0522** | `TpmCertificateEkVerificationFailed` | `Get-TpmEndorsementKeyInfo` EK manufacturer certs and validity, VM detection, WinHTTP/IE proxy settings |

What each check means, and why it trips on perfectly fine hardware, is written
up in the comment at the top of the script.

## How to run it

Double-click `run-check.cmd`. UAC will prompt you; say yes, because several of
the checks need admin to read Secure Boot variables and TPM WMI. The report
shows up on your Desktop as `robrun-tpm-report.txt`.

If you'd rather run it from a terminal:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\check-tpm-attestation.ps1
```

Flags:

- `-NoElevate` skips the UAC prompt. Several rows will come back as `[WARN]`
  saying "needs admin" instead of actual pass/fail. The output is still useful,
  just incomplete.
- `-OutFile <path>` writes the report somewhere other than the Desktop.

## Reading the output

Each row is tagged `[ OK ]`, `[FAIL]`, `[WARN]`, or `[info]`. At the bottom
there's a summary that rolls those up per error code:

- `LOOKS-OK` means every check for that code passed on your machine. If you
  still hit the same code in-game, the failure is on Epic's side (stale
  trusted-root list, backend regression, something the script can't see), and
  there's nothing you can fix locally. Attach the report to a bug report.
- `SUSPECT` means at least one check came back `[WARN]`. Something couldn't be
  verified, or there's a soft red flag like a known cleanup tool sitting
  installed on the machine.
- `WOULD-FAIL` means at least one check that the backend actually relies on
  came back `[FAIL]`. Fix those first. The report shows you which rows tripped
  it.

## Limitations

The real check runs on Epic's servers against measurements and certificates
that the EAC kernel driver collected at boot. All this script can do is
reconstruct what Windows will tell you from user-space (`Get-Tpm`,
`Get-TpmEndorsementKeyInfo`, `Get-SecureBootUEFI`, the MeasuredBoot folder,
event logs). Everything below follows from that.

- `LOOKS-OK` doesn't guarantee the game will work. The server's trusted-root
  list may not include your TPM manufacturer yet, the handshake may hit a
  transient network error, or the backend may be rejecting on a signal the
  script doesn't look at.
- `WOULD-FAIL` doesn't guarantee it's the only or primary cause. Some rows
  (recent cleanup-tool install, old AGESA on an AMD box) are probabilistic.
- The script makes no outbound network connections. It only reads local
  state (WMI, event logs, filesystem, registry). Reachability to Epic's
  EOS endpoints is not tested from here.
- The AMD fTPM / AGESA check is a heuristic from the CPU model. Windows
  doesn't reliably expose the actual AGESA string.
- The cleanup-tool detection looks at default install paths of a handful of
  known offenders. A custom install location or a less common tool slips
  past it.

## What's in the report

Hardware identity: motherboard make/model, CPU model, BIOS vendor/version/date,
OS build, timezone, TPM manufacturer, and the TPM public-key hash. If your
TPM has an EK manufacturer certificate, the subject, issuer, validity dates
and thumbprint are in there too. No user accounts, no email, no Windows
product key, no hostname, no local IP.

Everything in the report is something any Windows admin tool can already
read, so there's nothing new being exposed. Still: read the file before you
paste it somewhere public, and cut any line you don't want to share. The
devs probably don't need every single row.

## Why those four codes

ROB RUN's managed code maps strings from the EAC-EOS backend to
`Game.Start.StartGameErrorCode` values. The `E-0NNN` you see on screen is
just the decimal value of the enum. Pulled from the IL2CPP dump:

| Code | Enum | EOS detail string |
|---:|---|---|
| 510 | TpmBootUnverified | *(generic boot bucket)* |
| 511 | TpmBootSecureBootUnverified | `TPM attestation failed: Unable to verify Secure boot` |
| 512 | TpmBootValidationFailed | `TPM attestation failed: Boot validation failed` |
| 513 | TpmBootUntrustedCertificate | `TPM attestation failed: Untrusted Secure Boot certificate used to verify a boot component` |
| 514 | TpmBootHashAuthority | `TPM attestation failed: SB variable authority` |
| 520 | TpmCertificateUnverified | *(generic cert bucket)* |
| 521 | TpmCertificateIdentityFailed | `TPM attestation failed: TPM identity verification failed` |
| 522 | TpmCertificateEkVerificationFailed | `TPM verification failed: Failed to verify EK certificate` |
| 523 | TpmCertificateEkMissing | `TPM verification failed: Missing EkCert` |
| 524 | TpmCertificateLoadFailed | `TPM verification failed: Failed to load player's TPM certificate` |
| 530 | TpmDeviceUnverified | *(generic device bucket)* |
| 531 | TpmDeviceCommunicationFailed | `TPM verification failed: Unable to communicate with tpm` |
| 532 | TpmDeviceChallengeFailed | `TPM verification failed: Failed to create TPM challenge` |

The script covers the four codes people actually hit in the wild (511, 512,
521, 522). A few of the others get picked up anyway as a side effect. For
example, if `Get-TpmEndorsementKeyInfo` returns zero manufacturer certs,
that's really an E-0523 condition, and the script says so under the E-0522
row.

## Going deeper on E-0511

The main script answers "is Secure Boot on." The backend check is a lot
pickier than that. `check-e0511-deep.ps1` runs around 40 checks covering:

- Firmware mode, partition style, BCD loader path
- Registry `UEFISecureBootEnabled`, `SetupMode`, `AuditMode`, `DeployedMode`
- PK / KEK / db / dbx bytes, parsed into individual EFI_SIGNATURE_DATA
  entries with X.509 certs decoded. Each entry is classified as Microsoft,
  OEM, Linux, hash-only, or unknown.
- CVE-2023-24932 / KB5025885 rollout state, decoded bit by bit out of
  `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\AvailableUpdates`.
- Microsoft's own attestation health JSON under `C:\Windows\Logs\MeasuredBoot`,
  including the authoritative `PcrsMatchTcgLog` and the dual-source
  `SecureBootEnabled` (firmware vs TCG log).
- Measured boot log file sanity and the registry WBCL cached copy.
- Pending reboot, recent TPM clears, unclean shutdowns, Fast Startup state.
- EFI System Partition inspection: Microsoft loader, Linux shim/GRUB,
  other vendor folders.
- VBS / HVCI state.
- OEM post-boot measurement agents (HP Sure Start, Lenovo ThinkShield,
  Dell Trusted Device, Absolute, Samsung Knox).
- Cleanup tools that wipe MeasuredBoot logs.
- Authenticode signatures on `bootmgfw.efi` and `winload.efi`.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\check-e0511-deep.ps1
```

Self-elevates for admin-only probes (`Get-SecureBootUEFI`, TPM WMI, EK cert).
Writes the full report to the Desktop as `robrun-e0511-report.txt`.

## Going deeper on E-0513

The main script tells you if your machine would trip one of the four big
codes. For E-0513 ("untrusted cert verified a boot component") the answer
you usually want is *which* cert verified *which* image, and nothing in
`Get-Tpm` or the JSON sidecar gives you that. It lives in the binary TCG
event log under `C:\Windows\Logs\MeasuredBoot\`.

`inspect-boot-authorities.ps1` does the whole thing in one shot. It clones
`mattifestation/TCGLogTools`, patches a small walker bug in it, parses the
newest boot log, and prints every PCR[7] variable-authority event with its
owner GUID. Anything not owned by Microsoft (GUID
`77fa9abd-0359-4d32-bd60-28f4e78f784b`) gets flagged as an E-0513 candidate.
The full parsed log gets saved to the Desktop as JSON so you can attach it
to a bug report.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\inspect-boot-authorities.ps1
```

No admin needed. First run clones TCGLogTools into `C:\tools\TCGLogTools`.
Later runs skip the clone and the patch if they're already in place.

## Disclaimer

Not an official ROB RUN or Epic/EasyAntiCheat tool. Community diagnostic,
no warranty. It's PowerShell; read it before you run it, you can see exactly
what it does. It's read-only. It doesn't change any system setting, doesn't
install anything, and doesn't talk to the network at all.
