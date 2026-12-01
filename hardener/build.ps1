# build.ps1 - Package WangShao Sentinel 2.0 into a single windowed exe
# Requirements: Python 3.11+ on PATH, then:
#   pip install -r requirements.txt pyinstaller
$py = "python"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

& $py -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name "WangShaoSentinel" `
  --add-data "web;web" `
  --add-data "rules;rules" `
  --collect-all sentinel `
  --collect-all webview `
  server.py

$exe = Join-Path $here "dist\WangShaoSentinel.exe"
if (Test-Path $exe) {
  $mb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
  Write-Output "[OK] exe created: $exe ($mb MB)"
} else {
  Write-Output "[FAIL] output exe not found"
}
