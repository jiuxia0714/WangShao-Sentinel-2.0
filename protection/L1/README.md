# README.md
# 望哨系统 L1 外域接入层 - 标准 Docker 镜像

基于 OpenResty + ModSecurity v3 + OWASP CRS 3.3.4 构建的企业级 WAF 反向代理网关，提供全功能 Web 应用防火墙、反侦察反爬虫、层间安全认证与统一审计日志。

---

## 一、镜像构建

```bash
# 构建镜像
docker build -t blueshield-l1:latest .

# 查看镜像
docker images blueshield-l1
```

---

## 二、环境变量说明

> **注意（Lua 读取的变量必须在 nginx.conf 用 `env` 声明）**：`BLAST_404_THRESHOLD/WINDOW/BLOCK_TIME` 由 OpenResty Lua（access.lua/log.lua）在 worker 阶段用 `os.getenv` 读取。nginx 默认不会把容器环境变量透传给 worker，若 nginx.conf main 段缺少对应的 `env XXX;` 声明，Lua 会读到 nil 并静默回落到脚本内默认值（阈值 20、拉黑 300s），导致 compose 调优不生效。本镜像已在 nginx.conf 声明这三个 `env`，修改阈值后重建容器即可真正生效。

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `SERVER_NAME` | `_` | 虚拟主机名，支持通配符和多域名（空格分隔） |
| `BACKEND_SERVICES` | `（空）` | 后端服务定义，格式：`name1:host1:port1,name2:host2:port2` |
| `ROUTE_MAPPINGS` | `（空）` | 路由映射，格式：`/path1:backend1,/path2:backend2`，支持 `=/exact:backend` 精确匹配 |
| `RATE_LIMIT_RPS` | `30` | 单 IP 每秒请求数上限（速率 zone 见 nginx.conf，本演示设为 30r/s） |
| `RATE_LIMIT_BURST` | `60` | 允许的突发请求数（nodelay 模式）；超限返回 **429** |
| `BLAST_404_THRESHOLD` | `60` | 目录爆破检测：时间窗口内“外部探测”404 次数阈值 |
| `BLAST_404_WINDOW` | `10` | 目录爆破检测：时间窗口（秒） |
| `BLAST_BLOCK_TIME` | `60` | 触发目录爆破后的拉黑时长（秒） |
| `SIGN_SECRET` | `blueshield_default_secret_please_change` | 层间请求签名 HMAC-SHA256 密钥，**生产环境必须修改** |
| `SIGN_HEADER` | `X-WangShao-Sign` | 请求签名头名称 |
| `HTTPS_CERT` | `/data/certs/server.crt` | HTTPS 证书路径，未提供时自动生成自签名证书 |
| `HTTPS_KEY` | `/data/certs/server.key` | HTTPS 私钥路径 |
| `CLIENT_MAX_BODY_SIZE` | `50m` | 最大请求体大小 |
| `STATIC_CACHE_ENABLE` | `true` | 是否启用静态资源缓存（js/css/图片/字体等） |
| `ALLOWED_L2_NETWORKS` | `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16` | 允许转发的 L2 内网网段（upstream 层面已限制） |

---

## 三、快速启动

### 3.1 最小启动（仅 WAF 防护，默认拒绝所有转发）

```bash
docker run -d \
  --name blueshield-l1 \
  -p 80:80 \
  -p 443:443 \
  blueshield-l1:latest
```

### 3.2 单后端服务

```bash
docker run -d \
  --name blueshield-l1 \
  -p 80:80 \
  -p 443:443 \
  -e BACKEND_SERVICES="webapp:10.0.1.10:8080" \
  -e ROUTE_MAPPINGS="/:webapp" \
  -e SIGN_SECRET="my_strong_secret_key_2024" \
  blueshield-l1:latest
```

### 3.3 多后端 + 多路由

```bash
docker run -d \
  --name blueshield-l1 \
  -p 80:80 \
  -p 443:443 \
  -e BACKEND_SERVICES="api:10.0.1.10:8080,admin:10.0.1.11:9090,static:10.0.1.12:80" \
  -e ROUTE_MAPPINGS="/api:api,/admin:admin,/static:static" \
  -e RATE_LIMIT_RPS=20 \
  -e RATE_LIMIT_BURST=40 \
  -e SIGN_SECRET="prod_sign_secret_xyz789" \
  -e SERVER_NAME="api.example.com admin.example.com" \
  blueshield-l1:latest
```

### 3.4 使用自定义 HTTPS 证书

```bash
docker run -d \
  --name blueshield-l1 \
  -p 80:80 \
  -p 443:443 \
  -v /path/to/certs:/data/certs:ro \
  -e HTTPS_CERT=/data/certs/fullchain.pem \
  -e HTTPS_KEY=/data/certs/privkey.pem \
  -e BACKEND_SERVICES="webapp:10.0.1.10:8080" \
  -e ROUTE_MAPPINGS="/:webapp" \
  blueshield-l1:latest
```

### 3.5 挂载自定义 WAF 规则

```bash
docker run -d \
  --name blueshield-l1 \
  -p 80:80 \
  -p 443:443 \
  -v /path/to/custom-rules.conf:/etc/modsecurity.d/rules/custom-rules.conf:ro \
  -e BACKEND_SERVICES="webapp:10.0.1.10:8080" \
  -e ROUTE_MAPPINGS="/:webapp" \
  blueshield-l1:latest
```

---

## 四、Docker Compose 示例

```yaml
version: "3.8"

services:
  blueshield-l1:
    image: blueshield-l1:latest
    container_name: blueshield-l1
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    environment:
      - SERVER_NAME=api.example.com
      - BACKEND_SERVICES=api:10.0.1.10:8080,admin:10.0.1.11:9090
      - ROUTE_MAPPINGS=/api:api,/admin:admin
      - RATE_LIMIT_RPS=30
      - RATE_LIMIT_BURST=60
      - BLAST_404_THRESHOLD=60
      - BLAST_404_WINDOW=10
      - BLAST_BLOCK_TIME=60
      - SIGN_SECRET=change_me_to_strong_secret
      - HTTPS_CERT=/data/certs/fullchain.pem
      - HTTPS_KEY=/data/certs/privkey.pem
    volumes:
      - ./certs:/data/certs:ro
      - ./custom-rules.conf:/etc/modsecurity.d/rules/custom-rules.conf:ro
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1/health"]
      interval: 30s
      timeout: 5s
      retries: 3
    logging:
      driver: json-file
      options:
        max-size: "100m"
        max-file: "5"
```

---

## 五、层间请求签名说明

转发到 L2 后端的请求会自动添加以下头：

| 头名称 | 说明 |
|--------|------|
| `X-WangShao-Sign` | 请求签名，格式：`timestamp.nonce.HMAC-SHA256-hex` |
| `X-WangShao-Timestamp` | 签名时间戳（Unix 秒） |
| `X-WangShao-Nonce` | 随机数（请求 ID） |
| `X-Forwarded-For` | 客户端真实 IP 链 |
| `X-Forwarded-Proto` | 原始协议（http/https） |

**签名原文**（以换行符分隔）：
```
METHOD
REQUEST_URI
TIMESTAMP
SOURCE_IP
X-Forwarded-For
```

**L2 后端验证示例（Python）**：
```python
import hmac, hashlib

def verify_signature(method, uri, timestamp, nonce, src_ip, xff, signature, secret):
    data = f"{method}\n{uri}\n{timestamp}\n{src_ip}\n{xff}"
    expected = hmac.new(secret.encode(), data.encode(), hashlib.sha256).hexdigest()
    sig_part = signature.split(".")[-1]
    return hmac.compare_digest(expected, sig_part)
```

---

## 六、日志格式

所有访问日志与攻击日志统一输出到 `/stdout`，JSON 格式：

```json
{
  "time": "2024-01-15T10:30:45+08:00",
  "remote_addr": "203.0.113.50",
  "x_forwarded_for": "",
  "request_method": "GET",
  "request_uri": "/admin?id=1' OR '1'='1",
  "server_protocol": "HTTP/1.1",
  "status": 403,
  "body_bytes_sent": 162,
  "request_time": 0.023,
  "upstream_addr": "",
  "upstream_response_time": "",
  "upstream_status": "",
  "http_referer": "",
  "http_user_agent": "sqlmap/1.7",
  "waf_intercepted": "1",
  "waf_rule_id": "942100",
  "waf_block_reason": "",
  "rate_limited": "",
  "host": "api.example.com"
}
```

**关键字段说明**：
- `waf_intercepted`：是否被 WAF 拦截
- `waf_rule_id`：触发的 CRS 规则 ID
- `block_reason`：拦截原因（如 `404_blast_blocked`、`rate_limited`）
- `request_time`：请求处理总时间（秒）

---

## 七、WAF 防护能力

### 7.1 OWASP CRS 3.3.4 核心规则（Paranoia Level 2）

- SQL 注入（SQLi）检测与拦截
- 跨站脚本（XSS）检测与拦截
- 命令注入（CMDi）检测与拦截
- 代码注入检测与拦截
- 目录遍历（Path Traversal）检测与拦截
- 文件上传漏洞防护
- HTTP 请求走私（Request Smuggling）防护
- SSRF 防护
- 敏感信息泄露检测
- 扫描器与自动化工具识别
- 恶意 User-Agent 拦截

### 7.2 望哨自定义规则（规则 ID：9900001 - 9900999）

- HTTP 请求走私增强检测（TE/CL 冲突、多 TE 头）
- 内部签名头伪造检测
- 编码绕过目录遍历检测
- 双扩展名文件上传绕过检测
- 空字节注入检测
- SQL 注释绕过检测
- XSS 事件处理器注入检测
- 命令注入管道符检测
- SSRF 内网地址检测
- 敏感路径探测拦截（.git、.env、wp-config 等）
- TRACE/TRACK/DEBUG 方法禁用
- **规则 9900200：业务可信参数的 SQLi 签名精确排除（误报调优）**——仅在 `/customers /products /orders` 上、仅对服务端已参数化/整型化的命名参数 `kw/status/page` 移除 CRS REQUEST-942 SQLi 签名检测，消除中文 UTF-8 被 `urlDecodeUni` 误判（如“已发货”撞 942110）导致的正常筛选 403；XSS/RCE/协议类规则及其它参数、其它 URI 不受影响。

> **WAF 误报调优说明（重要）**：业务搜索/筛选参数在服务端均为参数化绑定（`%s` 占位）或 `int()` 整型化，本身不存在 SQL 注入面，因此对这几个命名参数放宽 SQLi *签名* 检测不会引入注入风险，属于 CRS 官方推荐的“按参数精确排除 target”做法，而不是关闭规则。注意本环境 libmodsecurity v3 的 `ctl:ruleRemoveTargetById` 只接受单个规则 ID（不支持 ID 区间、逗号列表和 `ARGS:/正则/`），故规则 9900200 显式枚举了 REQUEST-942 的全部 57 个规则 ID；升级 CRS 后若新增 942 规则需同步补充。

---

## 八、反侦察与反爬虫

| 功能 | 说明 |
|------|------|
| 指纹隐藏 | 移除 `Server`、`X-Powered-By`、`X-AspNet-Version` 等所有服务指纹头 |
| 伪造错误页 | 400/401/403/404/405/429/50x 均返回统一无特征错误页面 |
| 目录爆破拦截 | 单 IP 10 秒内“外部主动探测”的 404 超过 60 次，临时拉黑 60 秒（阈值可配）。**带本站 Referer 的 404（用户站内切换、浏览器插件子资源）不计入**，避免单机 NAT 共用网关 IP 时误伤正常用户 |
| 请求速率限制 | 单 IP 30 请求/秒、突发 60；超出返回 **429**（不再回落为 503，避免被出站规则二次改判为 403） |
| 扫描器识别 | 识别 sqlmap、nikto、nmap、burp、acunetix 等 30+ 扫描器指纹 |

---

## 九、健康检查

```bash
# 容器内健康检查
curl -fsS http://127.0.0.1/health
# 返回: OK (HTTP 200)
```

健康检查端点不经过 WAF 和限流，可用于负载均衡器探活。

---

## 十、配置文件路径

| 文件 | 容器内路径 | 说明 |
|------|-----------|------|
| nginx 主配置 | `/usr/local/openresty/nginx/conf/nginx.conf` | 全局配置、日志格式、限流 zone |
| server 配置 | `/etc/nginx/conf.d/default.conf` | 由 entrypoint 动态生成 |
| upstream 配置 | `/etc/nginx/conf.d/upstream.conf` | 由 entrypoint 根据 BACKEND_SERVICES 生成 |
| ModSecurity 主配置 | `/etc/modsecurity.d/modsecurity.conf` | WAF 引擎配置，拦截模式 |
| CRS 配置 | `/usr/local/modsecurity-crs/crs-setup.conf` | OWASP CRS 参数，Paranoia 2 |
| 自定义规则 | `/etc/modsecurity.d/rules/custom-rules.conf` | 望哨自定义规则，可外部挂载覆盖 |
| Lua 脚本 | `/etc/nginx/lua/access.lua` | 404 爆破检测 + 请求签名计算 |
| HTTPS 证书 | `/data/certs/` | 证书存放目录 |

---

## 十一、默认安全策略

1. **默认拒绝**：未在 `ROUTE_MAPPINGS` 中配置的路径一律返回 404
2. **仅转发已配置后端**：只有 `BACKEND_SERVICES` 中定义的后端才会生成 upstream，禁止转发到任意地址
3. **WAF 拦截模式**：ModSecurity 默认 `SecRuleEngine On`，检测到攻击直接拦截（403）
4. **HTTPS 强制**：同时监听 80 和 443，HSTS 头强制浏览器使用 HTTPS
5. **签名密钥**：默认密钥仅用于测试，生产环境必须通过 `SIGN_SECRET` 环境变量覆盖

---

## 十二、故障排查

```bash
# 查看容器日志（访问日志 + 攻击日志）
docker logs blueshield-l1

# 查看 WAF 拦截统计
docker logs blueshield-l1 2>&1 | grep -c '"status":403'

# 进入容器调试
docker exec -it blueshield-l1 bash

# 查看生成的 nginx 配置
docker exec blueshield-l1 cat /etc/nginx/conf.d/default.conf

# 查看 upstream 配置
docker exec blueshield-l1 cat /etc/nginx/conf.d/upstream.conf

# 测试 WAF 是否生效（应返回 403）
curl -v "http://localhost/?id=1' OR '1'='1"

# 测试限流（快速请求应返回 429）
for i in $(seq 1 30); do curl -s -o /dev/null -w "%{http_code}\n" http://localhost/; done
```

---

## 十三、版本信息

- 基础镜像：`openresty:latest`
- ModSecurity：`v3.0.12`
- ModSecurity-Nginx Connector：`v1.0.3`
- OWASP Core Rule Set：`v3.3.4`
- CRS Paranoia Level：`2`
- 镜像版本：`1.0.0`

---

## 十四、本演示系统的实际部署

在望哨三层防护中，L1 是唯一对外的入口，把干净流量经 middle 内网转发给 L2 演示业务网站（lab-app）。

### 14.1 实际编排（parser/output/docker-compose.yml）

- 网络：仅接入 `blueshield-front`（对外 80/443）与 `blueshield-middle`（连 L2）；**不接入 back 网络，因此无法绕过 L2 直达 L3 数据库**。
- 后端：`BACKEND_SERVICES=backend:blueshield-l2:8080`，`ROUTE_MAPPINGS=/:backend`，即全部业务路由到 L2 的 8080。
- 资源限制：`pids_limit=256`、`mem_limit=512m`、`cpus=1.0`；`cap_drop ALL` 后仅回收 `NET_BIND_SERVICE/CHOWN/SETGID/SETUID`，开启 `no-new-privileges`。

### 14.2 表单 POST 被 920420 误拦的修复（重要）

现象：标准登录表单 `application/x-www-form-urlencoded` 的 POST 被 CRS 规则 920420（Request content type is not allowed）拦截返回 403，而 JSON POST 正常。

根因：`conf/crs-setup.conf` 中规则 900210 的 `tx.allowed_request_content_type` 被写成了 `a|b|c` 形式。ModSecurity 的 `@within` 集合要求**每个取值用竖线包裹、彼此空格分隔**，即 `|a| |b| |c|`；错误写法导致首个 MIME（表单类型）匹配失败。已改为标准格式：

```
setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/octet-stream|'
```

修改 `conf/` 下文件后需重新 `docker build -t blueshield-l1:latest .` 并重建容器才生效。

### 14.3 回归验证结论

- 正常：`GET /` 200、`GET /login` 200、表单 `POST /login` 302 跳 `/dashboard`。
- 攻击：`/?id=1' OR '1'='1`（SQLi）与 `?q=<script>...`（XSS）均 403。
- 隔离：L1 内 `getent hosts blueshield-l3` 失败，证明无法解析/直达数据层。
