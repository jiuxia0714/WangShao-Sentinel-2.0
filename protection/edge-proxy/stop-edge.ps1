# 文件名: stop-edge.ps1
# 停止 望哨 边缘反向代理(Caddy)
$p = Get-Process -Name caddy -ErrorAction SilentlyContinue
if ($p) {
    $p | Stop-Process -Force
    Write-Host "[OK] 已停止 Caddy (PID $($p.Id -join ','))" -ForegroundColor Green
} else {
    Write-Host "[=] Caddy 当前未运行" -ForegroundColor Yellow
}
