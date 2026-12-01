# 文件名: start-edge.ps1
# 望哨 宿主边缘反向代理(Caddy)启动脚本
# 监听 :80 -> 转发到 L1 容器 127.0.0.1:8088，并透传真实访客 IP。
# 需先启动三层容器(docker compose up -d)，再启动本代理。

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$caddy = Join-Path $here 'caddy.exe'
$cfg   = Join-Path $here 'Caddyfile'

if (-not (Test-Path $caddy)) {
    Write-Host "[X] 未找到 caddy.exe：请先运行 get-caddy 下载，或重新获取离线包。" -ForegroundColor Red
    exit 1
}

$running = Get-Process -Name caddy -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "[=] Caddy 已在运行 (PID $($running.Id -join ','))，无需重复启动。" -ForegroundColor Yellow
} else {
    Start-Process -FilePath $caddy `
        -ArgumentList @('run', '--config', $cfg, '--adapter', 'caddyfile') `
        -WorkingDirectory $here -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $running = Get-Process -Name caddy -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host "[OK] 边缘反向代理 Caddy 已启动 (PID $($running.Id -join ','))，监听 :80 -> 127.0.0.1:8088" -ForegroundColor Green
    } else {
        Write-Host "[X] Caddy 启动失败，请在本目录手动执行: .\caddy.exe run --config Caddyfile 查看报错" -ForegroundColor Red
        exit 1
    }
}

# 自检
Start-Sleep -Seconds 1
$code = curl.exe -s -o NUL -w '%{http_code}' --max-time 5 'http://127.0.0.1/'
Write-Host "[i] 本机自测 http://127.0.0.1/ -> HTTP $code"
$lan = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.InterfaceAlias -notmatch 'VMware|vEthernet|Loopback' -and $_.IPAddress -notmatch '^(127|169\.254|172)\.'
} | Select-Object -First 1).IPAddress
if ($lan) { Write-Host "[i] 局域网他人访问地址: http://$lan/  (需同一网络且防火墙已放行80)" -ForegroundColor Cyan }
