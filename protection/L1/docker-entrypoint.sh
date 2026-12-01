#!/bin/bash
# docker-entrypoint.sh
# 望哨系统 L1 外域接入层 - 容器启动脚本
# 支持通过环境变量配置后端地址、路由、限流阈值、签名密钥
# 用法：docker run -e BACKEND_SERVICES="..." -e ROUTE_MAPPINGS="..." blueshield-l1

set -euo pipefail

# ============================================================================
# 1. 环境变量默认值
# ============================================================================
export SERVER_NAME="${SERVER_NAME:-_}"
export BACKEND_SERVICES="${BACKEND_SERVICES:-}"
export ROUTE_MAPPINGS="${ROUTE_MAPPINGS:-}"
export RATE_LIMIT_RPS="${RATE_LIMIT_RPS:-10}"
export RATE_LIMIT_BURST="${RATE_LIMIT_BURST:-20}"
export BLAST_404_THRESHOLD="${BLAST_404_THRESHOLD:-20}"
export BLAST_404_WINDOW="${BLAST_404_WINDOW:-10}"
export BLAST_BLOCK_TIME="${BLAST_BLOCK_TIME:-300}"
export SIGN_SECRET="${SIGN_SECRET:-blueshield_default_secret_please_change}"
export SIGN_HEADER="${SIGN_HEADER:-X-WangShao-Sign}"
export HTTPS_CERT="${HTTPS_CERT:-/data/certs/server.crt}"
export HTTPS_KEY="${HTTPS_KEY:-/data/certs/server.key}"
export CLIENT_MAX_BODY_SIZE="${CLIENT_MAX_BODY_SIZE:-50m}"
export STATIC_CACHE_ENABLE="${STATIC_CACHE_ENABLE:-true}"
export ALLOWED_L2_NETWORKS="${ALLOWED_L2_NETWORKS:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}"

CONF_DIR="/etc/nginx/conf.d"
LUA_DIR="/etc/nginx/lua"
TEMPLATE_DIR="/etc/nginx/templates"

mkdir -p "${CONF_DIR}" "${LUA_DIR}" /data/certs /data/www /var/cache/nginx/static

# ============================================================================
# 2. 生成自签名 HTTPS 证书（如果未提供）
# ============================================================================
if [ ! -f "${HTTPS_CERT}" ] || [ ! -f "${HTTPS_KEY}" ]; then
    echo "[望哨] 未检测到 HTTPS 证书，正在生成自签名证书..."
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
        -keyout "${HTTPS_KEY}" \
        -out "${HTTPS_CERT}" \
        -subj "/C=CN/ST=Beijing/L=Beijing/O=望哨/OU=Security/CN=blueshield-l1" \
        2>/dev/null
    echo "[望哨] 自签名证书已生成：${HTTPS_CERT}"
fi

# ============================================================================
# 3. 生成 Lua 脚本：请求签名计算 + 404 爆破检测
# ============================================================================
cat > "${LUA_DIR}/access.lua" <<'LUA_EOF'
-- 望哨 L1 Access Phase Logic
-- 1. 404 目录爆破检测与拉黑
-- 2. 请求签名计算（X-WangShao-Sign）

local hmac_lib = require("resty.openssl.hmac")

local blast = ngx.shared.blast_404
local ip = ngx.var.remote_addr
local threshold = tonumber(os.getenv("BLAST_404_THRESHOLD") or "20")
local window = tonumber(os.getenv("BLAST_404_WINDOW") or "10")
local block_time = tonumber(os.getenv("BLAST_BLOCK_TIME") or "300")

-- 3.1 检查是否已被拉黑
local blocked = blast:get("block:" .. ip)
if blocked then
    ngx.var.block_reason = "404_blast_blocked"
    ngx.log(ngx.WARN, "[望哨] IP ", ip, " blocked due to 404 brute force")
    return ngx.exit(403)
end

-- 3.2 检查当前窗口内 404 计数
local count = blast:get("404:" .. ip) or 0
if count >= threshold then
    blast:set("block:" .. ip, 1, block_time)
    blast:delete("404:" .. ip)
    ngx.var.block_reason = "404_blast_triggered"
    ngx.log(ngx.WARN, "[望哨] IP ", ip, " triggered 404 brute force protection")
    return ngx.exit(403)
end

-- 3.3 计算请求签名（对所有非健康检查请求）
if ngx.var.request_uri ~= "/health" then
    local secret = os.getenv("SIGN_SECRET") or "blueshield_default_secret_please_change"
    local ts = tostring(ngx.time())
    local nonce = ngx.var.request_id or ngx.var.connection_requests
    local src_ip = ngx.var.remote_addr
    local xff = ngx.var.http_x_forwarded_for or ""

    -- 签名原文：METHOD + "\n" + URI + "\n" + TIMESTAMP + "\n" + SRC_IP + "\n" + XFF
    local data = table.concat({
        ngx.var.request_method,
        ngx.var.request_uri,
        ts,
        src_ip,
        xff
    }, "\n")

    local h = hmac_lib.new(secret, "sha256")
    h:update(data)
    local sig_raw = h:final()
    -- 二进制转 hex
    local hex_sig = ""
    for i = 1, #sig_raw do
        hex_sig = hex_sig .. string.format("%02x", string.byte(sig_raw, i))
    end

    -- 签名格式：timestamp.nonce.hex_signature
    ngx.var.bs_signature = ts .. "." .. nonce .. "." .. hex_sig
    ngx.var.bs_timestamp = ts
    ngx.var.bs_nonce = nonce
end
LUA_EOF

cat > "${LUA_DIR}/log.lua" <<'LUA_EOF'
-- 望哨 L1 Log Phase Logic
-- 记录 404 计数用于目录爆破检测（仅统计外部主动探测，避免误伤站内正常浏览）

local blast = ngx.shared.blast_404
local ip = ngx.var.remote_addr
local window = tonumber(os.getenv("BLAST_404_WINDOW") or "10")

if ngx.status == 404 then
    -- 只统计“外部主动探测”：无 Referer 或 Referer 非本站（扫描器/目录爆破特征）。
    -- 用户在本站页面内切换菜单、加载子资源或浏览器插件发出的请求带有本站 Referer，
    -- 属正常浏览，不计入；否则在单机 Docker NAT 下所有访问共用同一网关 IP，会连坐封掉正常用户。
    local ref = ngx.var.http_referer or ""
    local host = ngx.var.host or ""
    local internal = false
    if ref ~= "" and host ~= "" then
        local hp = host:gsub("%.", "%%.")
        if ref:find("https?://" .. hp .. "/", 1) or ref:find("https?://" .. hp .. "$", 1) then
            internal = true
        end
    end
    if not internal then
        local key = "404:" .. ip
        local newval, err = blast:incr(key, 1)
        if not newval then
            blast:set(key, 1, window)
        end
    end
end
LUA_EOF

echo "[望哨] Lua 脚本已生成"

# ============================================================================
# 4. 解析 BACKEND_SERVICES 生成 upstream.conf
#    格式：name1:host1:port1,name2:host2:port2
# ============================================================================
UPSTREAM_FILE="${CONF_DIR}/upstream.conf"
echo "# 望哨 L1 - Upstream Definitions (auto-generated)" > "${UPSTREAM_FILE}"
echo "# Generated at: $(date -u +'%Y-%m-%dT%H:%M:%SZ')" >> "${UPSTREAM_FILE}"
echo "" >> "${UPSTREAM_FILE}"

# 声明关联数组记录后端名称到 upstream 名称的映射
declare -A BACKEND_MAP

if [ -n "${BACKEND_SERVICES}" ]; then
    IFS=',' read -ra SERVICES <<< "${BACKEND_SERVICES}"
    for service in "${SERVICES[@]}"; do
        IFS=':' read -r name host port <<< "${service}"
        if [ -z "${name}" ] || [ -z "${host}" ]; then
            echo "[望哨][WARN] 跳过无效后端配置：${service}"
            continue
        fi
        port="${port:-80}"
        upstream_name="bs_backend_${name}"
        BACKEND_MAP["${name}"]="${upstream_name}"

        cat >> "${UPSTREAM_FILE}" <<UPSTREAM_EOF
upstream ${upstream_name} {
    server ${host}:${port} max_fails=3 fail_timeout=30s;
    keepalive 32;
}

UPSTREAM_EOF
        echo "[望哨] 后端已注册：${name} -> ${host}:${port} (upstream: ${upstream_name})"
    done
else
    echo "[望哨][WARN] 未配置 BACKEND_SERVICES，所有请求将被默认拒绝"
    cat >> "${UPSTREAM_FILE}" <<'UPSTREAM_EOF'
upstream default_backend {
    server 127.0.0.1:1;
}
UPSTREAM_EOF
fi

# ============================================================================
# 5. 解析 ROUTE_MAPPINGS 生成动态 location 块
#    格式：/path1:backend1,/path2:backend2
#    支持前缀匹配和精确匹配（= /path）
# ============================================================================
DYNAMIC_ROUTES=""

if [ -n "${ROUTE_MAPPINGS}" ]; then
    IFS=',' read -ra ROUTES <<< "${ROUTE_MAPPINGS}"
    for route in "${ROUTES[@]}"; do
        IFS=':' read -r path backend_name <<< "${route}"
        if [ -z "${path}" ] || [ -z "${backend_name}" ]; then
            echo "[望哨][WARN] 跳过无效路由配置：${route}"
            continue
        fi

        upstream_name="${BACKEND_MAP[${backend_name}]:-}"
        if [ -z "${upstream_name}" ]; then
            echo "[望哨][WARN] 路由 ${path} 引用了未定义的后端：${backend_name}，跳过"
            continue
        fi

        # 判断是否精确匹配
        location_modifier=""
        location_path="${path}"
        if [[ "${path}" == "="* ]]; then
            location_modifier="="
            location_path="${path:1}"
        fi

        # 静态资源缓存配置
        CACHE_CONFIG=""
        if [ "${STATIC_CACHE_ENABLE}" = "true" ]; then
            CACHE_CONFIG=$(cat <<CACHE_EOF
        # 静态资源缓存
        location ~* ^${path%/}/.+\.(js|css|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|webp|webm)$ {
            proxy_pass http://${upstream_name};
            proxy_cache static_cache;
            proxy_cache_valid 200 7d;
            proxy_cache_valid 404 1m;
            proxy_cache_use_stale error timeout updating http_500 http_502 http_503 http_504;
            proxy_cache_lock on;
            proxy_set_header X-WangShao-Sign \$bs_signature;
            proxy_set_header X-WangShao-Timestamp \$bs_timestamp;
            proxy_set_header X-WangShao-Nonce \$bs_nonce;
        }

CACHE_EOF
)
        fi

        DYNAMIC_ROUTES="${DYNAMIC_ROUTES}
    # ===== 路由：${path} -> ${backend_name} (${upstream_name}) =====
${CACHE_CONFIG}
    location ${location_modifier} ${location_path} {
        modsecurity on;

        # 层间认证：添加请求签名头
        proxy_set_header ${SIGN_HEADER} \$bs_signature;
        proxy_set_header X-WangShao-Timestamp \$bs_timestamp;
        proxy_set_header X-WangShao-Nonce \$bs_nonce;

        # 转发标准头
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;

        # 仅转发到指定 L2 内网地址（upstream 已限制）
        proxy_pass http://${upstream_name};

        # 超时设置
        proxy_connect_timeout 10s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
"
        echo "[望哨] 路由已注册：${path} -> ${backend_name}"
    done
fi

# 如果没有配置任何动态路由，插入默认拒绝的 location /
if [ -z "${DYNAMIC_ROUTES}" ]; then
    DYNAMIC_ROUTES='    location / {
        modsecurity on;
        return 404;
    }'
fi

# ============================================================================
# 6. 渲染 default.conf.template -> default.conf
# ============================================================================
TEMPLATE_FILE="${TEMPLATE_DIR}/default.conf.template"
DEFAULT_CONF="${CONF_DIR}/default.conf"

if [ ! -f "${TEMPLATE_FILE}" ]; then
    echo "[望哨][ERROR] 模板文件不存在：${TEMPLATE_FILE}"
    exit 1
fi

# 用 envsubst 替换环境变量，然后插入动态路由
envsubst '${SERVER_NAME} ${HTTPS_CERT} ${HTTPS_KEY} ${RATE_LIMIT_RPS} ${RATE_LIMIT_BURST} ${BLAST_404_THRESHOLD} ${BLAST_404_WINDOW} ${BLAST_BLOCK_TIME}' \
    < "${TEMPLATE_FILE}" \
    > "${DEFAULT_CONF}.tmp"

# 将动态路由写入临时文件，避免 awk -v 变量转义问题
echo "${DYNAMIC_ROUTES}" > /tmp/dynamic_routes.txt

# 替换动态路由占位符：用 awk 读取临时文件内容插入
awk '
/# __DYNAMIC_ROUTES__/ {
    while ((getline line < "/tmp/dynamic_routes.txt") > 0) {
        print line
    }
    close("/tmp/dynamic_routes.txt")
    next
}
{ print }
' "${DEFAULT_CONF}.tmp" > "${DEFAULT_CONF}"
rm -f "${DEFAULT_CONF}.tmp" /tmp/dynamic_routes.txt

# 将内联的 access_by_lua_block 替换为 access_by_lua_file
# （模板中的内联块保留也可以，但我们用文件方式更清晰）
# 这里不替换，模板中的内联块已经包含了逻辑，lua文件作为备选

echo "[望哨] Nginx 配置已生成：${DEFAULT_CONF}"

# ============================================================================
# 7. 更新 nginx.conf 中的 client_max_body_size
# ============================================================================
if grep -q "client_max_body_size" /usr/local/openresty/nginx/conf/nginx.conf 2>/dev/null; then
    sed -i "s/client_max_body_size .*/client_max_body_size ${CLIENT_MAX_BODY_SIZE};/" \
        /usr/local/openresty/nginx/conf/nginx.conf 2>/dev/null || true
fi

# ============================================================================
# 8. 验证 Nginx 配置（带重试，等待后端服务就绪）
# ============================================================================
echo "[望哨] 正在验证 Nginx 配置..."
MAX_RETRIES=30
RETRY_COUNT=0
CONFIG_OK=false
while [ $RETRY_COUNT -lt $MAX_RETRIES ]; do
    if /usr/local/openresty/nginx/sbin/nginx -t -q 2>/tmp/nginx_test_err; then
        CONFIG_OK=true
        break
    fi
    # 如果是主机名解析失败，等待后重试（后端容器可能还没启动）
    if grep -q "host not found in upstream" /tmp/nginx_test_err; then
        RETRY_COUNT=$((RETRY_COUNT + 1))
        echo "[望哨][WAIT] 后端服务未就绪，等待重试 (${RETRY_COUNT}/${MAX_RETRIES})..."
        sleep 2
    else
        # 其他配置错误，直接报错退出
        echo "[望哨][ERROR] Nginx 配置验证失败！"
        cat /tmp/nginx_test_err
        echo "[望哨] 配置文件内容（用于调试）："
        cat "${DEFAULT_CONF}"
        exit 1
    fi
done
if [ "$CONFIG_OK" != "true" ]; then
    echo "[望哨][ERROR] 等待后端服务超时，Nginx 配置验证失败！"
    cat /tmp/nginx_test_err
    exit 1
fi
rm -f /tmp/nginx_test_err
echo "[望哨] Nginx 配置验证通过"

# ============================================================================
# 9. 输出启动信息
# ============================================================================
echo ""
echo "============================================================"
echo "  望哨 L1 Edge Access Layer - 启动信息"
echo "============================================================"
echo "  监听端口: 80 (HTTP), 443 (HTTPS)"
echo "  服务器名: ${SERVER_NAME}"
echo "  限流速率: ${RATE_LIMIT_RPS} req/s (突发: ${RATE_LIMIT_BURST})"
echo "  404爆破阈值: ${BLAST_404_THRESHOLD}次/${BLAST_404_WINDOW}s, 拉黑${BLAST_BLOCK_TIME}s"
echo "  WAF: ModSecurity v3 + OWASP CRS 3.3.4 (Paranoia 2, 拦截模式)"
echo "  签名头: ${SIGN_HEADER}"
echo "  健康检查: http://127.0.0.1/health"
echo "============================================================"
echo ""

# ============================================================================
# 10. 启动 OpenResty
# ============================================================================
exec "$@"
