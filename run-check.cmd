@echo off
rem Double-click launcher for check-tpm-attestation.ps1.
rem Bypasses the default execution policy for this one run only.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-tpm-attestation.ps1" %*
