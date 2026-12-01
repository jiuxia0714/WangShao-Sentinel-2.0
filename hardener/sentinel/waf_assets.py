# -*- coding: utf-8 -*-
"""
安全资产生成：统一安全响应头、ModSecurity 虚拟补丁、OWASP Coraza 配置、
Caddy / Nginx 反向代理示例与部署说明。

所有资产都是“叠加”生成的新文件，不修改业务代码。
"""
import os

from .common import write_text

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-XSS-Protection": "1; mode=block",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": CSP,
}

MODSEC_CONF = """# ============================================================
# 望哨 Sentinel 2.0 · wangsao_waf.conf
# ModSecurity v3 虚拟补丁（可独立使用；生产建议同时加载 OWASP CRS）
# 用法：在启用 ModSecurity 的 nginx 中 Include 本文件
# ============================================================
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecRequestBodyLimit 10485760
SecRequestBodyLimitAction Reject

# ---- 扫描器 / 恶意 UA ----
SecRule REQUEST_HEADERS:User-Agent "(?i)(sqlmap|nikto|nmap|acunetix|nessus|wpscan|dirbuster|gobuster|masscan|fuzz)" \\
    "id:200010,phase:1,deny,status:403,log,msg:'恶意扫描器被拦截'"

# ---- SQL 注入 ----
SecRule REQUEST_URI|ARGS|ARGS_NAMES "(?i)(union[\\s\\+]+select|select.+from|insert[\\s\\+]+into|drop[\\s\\+]+table|information_schema|sleep\\(|benchmark\\(|'\\s*or\\s*'?\\d|--|/\\*|;\\s*--)" \\
    "id:200020,phase:2,deny,status:403,log,msg:'SQL注入被拦截'"

# ---- XSS ----
SecRule REQUEST_URI|ARGS|ARGS_NAMES "(?i)(<script|javascript:|onerror\\s*=|onload\\s*=|alert\\(|document\\.cookie|<img[^>]+src\\s*=|eval\\()" \\
    "id:200030,phase:2,deny,status:403,log,msg:'XSS被拦截'"

# ---- 命令注入 / 目录穿越 ----
SecRule REQUEST_URI|ARGS "(?i)(;|\\||\\|\\||&&)\\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|ping|powershell|cmd)\\b|\\.\\./|/etc/passwd|/win\\.ini" \\
    "id:200040,phase:2,deny,status:403,log,msg:'命令注入/目录穿越被拦截'"

# ---- 危险方法与敏感文件 ----
# 仅拦截 TRACE/TRACK；PUT/DELETE 是正常 REST 语义，默认放行（如需收紧可自行启用下一行）
SecRule REQUEST_METHOD "(?i)(TRACE|TRACK)" \\
    "id:200050,phase:1,deny,status:403,log,msg:'危险HTTP方法被拦截'"
# SecRule REQUEST_METHOD "(?i)(PUT|DELETE)" \\
#     "id:200052,phase:1,deny,status:403,log,msg:'按需启用：拦截PUT/DELETE'"
SecRule REQUEST_URI "(?i)(\\.(bak|sql|log|old|swp|zip|tar|gz|rar|7z)(\\?|$)|/\\.(env|git|svn)(/|$))" \\
    "id:200051,phase:1,deny,status:403,log,msg:'敏感文件访问被拦截'"

# ---- 框架专用：Spring Boot Actuator ----
SecRule REQUEST_URI "@rx ^/actuator/(env|beans|heapdump|threaddump|jolokia|configprops)" \\
    "id:200060,phase:1,deny,status:403,log,msg:'Actuator 敏感端点被拦截'"

# ---- 框架专用：ThinkPHP 远程调试/RCE 特征 ----
SecRule REQUEST_URI|ARGS "(?i)(think\\/app|invokefunction|call_user_func_array|_method=__construct)" \\
    "id:200061,phase:2,deny,status:403,log,msg:'ThinkPHP 高危特征被拦截'"
"""

CORAZA_CONF = """# ============================================================
# 望哨 Sentinel 2.0 · wangsao_coraza.conf
# OWASP Coraza（Go 实现，兼容 ModSecurity 规则语法）
# 用法：由 coraza-caddy / coraza-nginx 通过 Include 或 directives 加载
# ============================================================
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecRequestBodyLimit 10485760
SecRequestBodyLimitAction Reject

# 引入 OWASP CRS（与官方 crs-setup.conf 配合）
# Include /etc/coraza/crs/crs-setup.conf
# Include /etc/coraza/crs/rules/*.conf

# ---- 望哨自定义规则（与 ModSecurity 版本同源）----
SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(sqlmap|nikto|nmap|acunetix|nessus|wpscan|dirbuster|gobuster|masscan)" \\
    "id:200010,phase:1,deny,status:403,log,msg:'恶意扫描器被拦截'"

SecRule REQUEST_URI|ARGS "(?i)(union[\\s\\+]+select|information_schema|sleep\\(|benchmark\\(|'\\s*or\\s*'?\\d)" \\
    "id:200020,phase:2,deny,status:403,log,msg:'SQL注入被拦截'"

SecRule REQUEST_URI|ARGS "(?i)(<script|javascript:|onerror\\s*=|onload\\s*=|document\\.cookie)" \\
    "id:200030,phase:2,deny,status:403,log,msg:'XSS被拦截'"

SecRule REQUEST_URI|ARGS "(?i)(\\.\\./|/etc/passwd|/win\\.ini|;\\s*(cat|ls|whoami|bash|sh)\\b)" \\
    "id:200040,phase:2,deny,status:403,log,msg:'命令注入/目录穿越被拦截'"

SecRule REQUEST_URI "@rx ^/actuator/(env|beans|heapdump|threaddump|jolokia|configprops)" \\
    "id:200060,phase:1,deny,status:403,log,msg:'Actuator 敏感端点被拦截'"
"""

CADDYFILE_MODSEC = """# 望哨加固示例 · Caddy + ModSecurity 前置
# 链路：客户端 → Caddy(:80) → nginx(ModSecurity) → 应用
:80 {
\theader {
\t\tX-Content-Type-Options "nosniff"
\t\tX-Frame-Options "DENY"
\t\tReferrer-Policy "strict-origin-when-cross-origin"
\t\tPermissions-Policy "geolocation=(), microphone=(), camera=()"
\t\tContent-Security-Policy "__WANGSAO_CSP__"
\t}
\treverse_proxy 127.0.0.1:8088
}
""".replace("__WANGSAO_CSP__", CSP)

CADDYFILE_CORAZA = """# 望哨加固示例 · Caddy + OWASP Coraza WAF（推荐，生产可用）
# 前置：使用带 coraza-caddy 模块的镜像，如 ghcr.io/corazawaf/coraza-caddy:latest
{
\torder coraza_waf first
}

:80 {
\tcoraza_waf {
\t\tdirectives `
\t\t\tInclude /etc/coraza/wangsao_coraza.conf
\t\t\tInclude /etc/coraza/crs/crs-setup.conf
\t\t\tInclude /etc/coraza/crs/rules/*.conf
\t\t`
\t}
\theader {
\t\tX-Content-Type-Options "nosniff"
\t\tX-Frame-Options "DENY"
\t\tReferrer-Policy "strict-origin-when-cross-origin"
\t\tContent-Security-Policy "__WANGSAO_CSP__"
\t}
\treverse_proxy __WANGSAO_UPSTREAM__
}
""".replace("__WANGSAO_CSP__", CSP)

NGINX_CONF = """# 望哨加固示例 · nginx + ModSecurity 反向代理
server {
    listen 80;
    server_name _;

    modsecurity on;
    modsecurity_rules_file /etc/nginx/conf.d/wangsao_waf.conf;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
"""

DEPLOY_MD = """# 望哨防护部署说明（叠加模式 · 2.0）

本工具**未改动你的业务代码逻辑**，仅新增以下防护资产：

| 文件 | 作用 |
|---|---|
| `wangsao_waf.conf` | ModSecurity v3 虚拟补丁（SQLi / XSS / 命令注入 / 扫描器 / 框架特征） |
| `wangsao_coraza.conf` | OWASP Coraza 规则文件（兼容 ModSecurity 语法，Go 高性能实现） |
| `Caddyfile.加固示例` | Caddy + ModSecurity 前置代理示例 |
| `Caddyfile.coraza` | Caddy + Coraza WAF 示例（推荐生产使用） |
| `nginx.加固示例.conf` | nginx + ModSecurity 反向代理示例 |
| `加固报告.html` / `report.json` | 完整发现项、自动加固项与验证结果 |

## 推荐链路

```
客户端 → Coraza/ModSecurity WAF → 应用（已注册安全中间件） → 数据库
```

## 各技术栈接入点

- **Flask**：`wangsao_security.py` 已在入口自动注册；
- **Spring Boot**：`com.wangsao.sentinel` 包下的过滤器通过 `AutoConfiguration.imports` 自动生效；
- **Node.js**：入口文件已插入 `app.use(...)`，中间件文件为 `wangsao-sentinel.cjs`；
- **PHP**：中间件类已生成，按报告中的说明在框架注册；
- **Go**：入口文件已插入 `Use(...)`，中间件文件为 `wangsao_sentinel.go`。

## 加固后验证

携带 `--verify-url http://your-app` 运行 CLI，或在上传时填写验证地址，工具会调用 Nuclei
对运行中的实例做一次 POC 复测，并在报告中输出验证结果。
"""


def generate_waf_assets(out_dir, stack="generic", upstream="127.0.0.1:8000"):
    """在输出目录生成 WAF / 反代 / 部署资产，返回生成的文件名列表。"""
    caddy_coraza = CADDYFILE_CORAZA.replace("__WANGSAO_UPSTREAM__", upstream)
    assets = [
        ("wangsao_waf.conf", MODSEC_CONF),
        ("wangsao_coraza.conf", CORAZA_CONF),
        ("Caddyfile.加固示例", CADDYFILE_MODSEC),
        ("Caddyfile.coraza", caddy_coraza),
        ("nginx.加固示例.conf", NGINX_CONF),
        ("望哨防护部署说明.md", DEPLOY_MD),
    ]
    created = []
    for name, content in assets:
        write_text(os.path.join(out_dir, name), content)
        created.append(name)
    return created
