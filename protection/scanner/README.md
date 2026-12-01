# 望哨 前置扫描与自动加固模块

基于 Nmap + Nuclei 的自动化安全扫描与漏洞加固规则生成工具，自动匹配望哨系统三层防护架构（L1/L2/L3）并生成可直接注入的加固规则。

> 定位：本模块是**可选的离线辅助工具**，独立于 L1/L2/L3 三个容器的日常运行，不参与 `docker compose` 编排。三层启动后，可用它对演示站点（如 `localhost`）做一次扫描，把产出的加固规则按文末方式注入对应层；不运行本模块不影响防护系统与演示网站的正常使用。

## 功能特性

- **资产扫描**：Nmap 全端口扫描，识别开放端口、服务名称、版本号
- **漏洞扫描**：Nuclei 加载常用 POC，扫描 Web 漏洞、中间件漏洞、弱配置
- **风险分级**：自动识别严重/高危/中危/低危/信息五个等级
- **层级匹配**：自动将漏洞匹配到 L1（边界/Web）、L2（系统/服务）、L3（数据库）
- **自动加固**：
  - L1：WAF 规则、IP 黑名单、访问控制、虚拟补丁
  - L2：iptables 防火墙、Seccomp 系统调用过滤、文件权限加固
  - L3：数据库权限收紧、脱敏规则补充、审计配置
- **报告输出**：HTML 格式扫描报告，包含漏洞列表、风险等级、加固建议

## 依赖安装

### 1. Python 依赖

本脚本仅使用 Python 标准库，无需安装额外 Python 包。

```bash
# 可选：安装 PyYAML 用于 YAML 验证（非必需）
pip install pyyaml
```

### 2. 外部安全工具

#### Nmap（必需）

```bash
# Ubuntu/Debian
sudo apt update && sudo apt install -y nmap

# macOS
brew install nmap

# Windows (Chocolatey)
choco install nmap

# 验证
nmap --version
```

#### Nuclei（必需）

```bash
# 方式一：Go 安装（推荐）
go install github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest

# 方式二：下载预编译二进制
# https://github.com/projectdiscovery/nuclei/releases

# 方式三：macOS
brew install nuclei

# 验证并更新模板
nuclei -version
nuclei -update-templates
```

## 使用方法

### 基本用法

```bash
python scan_and_fix.py <目标IP/域名> <输出目录>
```

### 完整参数

```bash
python scan_and_fix.py <目标IP/域名> <输出目录> [--fast] [--skip-nuclei]
```

| 参数 | 说明 |
|------|------|
| `目标IP/域名` | 扫描目标，支持 IP 地址或域名 |
| `输出目录` | 报告和加固规则输出目录 |
| `--fast` | 快速扫描模式，仅扫描 Top 1000 端口（默认全端口） |
| `--skip-nuclei` | 跳过 Nuclei 漏洞扫描，仅执行端口扫描 |

### 使用示例

```bash
# 全端口扫描 + 漏洞扫描
python scan_and_fix.py 192.168.1.100 ./scan-output

# 快速扫描模式
python scan_and_fix.py example.com ./output --fast

# 仅端口扫描
python scan_and_fix.py 10.0.0.5 ./port-scan --skip-nuclei
```

## 输出文件结构

```
输出目录/
├── scan-report.html              # HTML 格式扫描报告
├── scan-result.json              # JSON 格式扫描结果
├── nmap_result.xml               # Nmap 原始扫描结果
├── nuclei_result.jsonl           # Nuclei 原始扫描结果
├── L1/                           # L1 外域接入层加固规则
│   ├── waf-rules.conf            # WAF 自定义拦截规则
│   ├── virtual-patch.conf        # 高危漏洞虚拟补丁
│   ├── access-control.conf       # 访问控制策略
│   ├── ip-blacklist.conf         # IP 黑名单配置
│   └── harden.sh                 # L1 综合加固脚本
├── L2/                           # L2 核心业务层加固规则
│   ├── iptables-rules.sh         # iptables 防火墙规则
│   ├── seccomp-filter.json       # Seccomp 系统调用白名单
│   ├── file-permissions.sh       # 文件权限加固脚本
│   └── harden.sh                 # L2 综合加固脚本
└── L3/                           # L3 数据禁区层加固规则
    ├── permission-hardening.sql  # 数据库权限收紧 SQL
    ├── mask-rules-addition.conf  # 脱敏规则补充配置
    ├── audit-config.sql          # 审计配置 SQL
    └── harden.sh                 # L3 综合加固脚本
```

## 漏洞层级匹配规则

| 层级 | 匹配关键词 | 加固方式 |
|------|-----------|----------|
| **L1** | sql-injection, xss, csrf, ssrf, rce, lfi, path-traversal, file-upload, nginx, apache, tomcat, cve, log4j, spring4shell | WAF 规则、虚拟补丁、访问控制、IP 黑名单 |
| **L2** | ssh, ftp, smtp, dns, smb, rdp, telnet, redis, mongodb, docker, jenkins, privilege-escalation, kernel, weak-crypto, ssl, tls | iptables 规则、Seccomp 过滤、文件权限、内核参数 |
| **L3** | mysql, postgresql, oracle, mssql, mongodb, redis, database, weak-password, default-credentials, unauthenticated, data-exposure, sensitive-data, pii, backup, dump | 权限收紧、脱敏规则、审计配置、连接限制 |

## 加固规则注入方式

### L1 层（WAF 反向代理）

```bash
# 将生成的规则复制到 L1 容器配置目录
cp output/L1/waf-rules.conf /path/to/blueshield-l1/rules/auto-harden.conf
cp output/L1/virtual-patch.conf /path/to/blueshield-l1/rules/virtual-patch.conf
cp output/L1/access-control.conf /path/to/blueshield-l1/conf/access-control.conf

# 重启 L1 服务
docker restart blueshield-l1
```

### L2 层（业务沙箱）

```bash
# 在 L2 容器内执行加固脚本
docker cp output/L2/harden.sh blueshield-l2:/tmp/
docker exec blueshield-l2 bash /tmp/harden.sh
```

### L3 层（数据库禁区）

```bash
# 执行数据库权限收紧
docker exec -i blueshield-l3 mysql -u root -p < output/L3/permission-hardening.sql

# 部署脱敏规则
docker cp output/L3/mask-rules-addition.conf blueshield-l3:/etc/blueshield/mask-rules/
```

## 注意事项

1. **权限要求**：Nmap 全端口扫描和服务识别需要 root/管理员权限
2. **扫描时间**：全端口扫描可能需要 10-30 分钟，快速模式约 1-3 分钟
3. **网络影响**：扫描可能触发目标防火墙或 IDS/IPS 告警，请在授权范围内使用
4. **规则验证**：生成的加固规则建议先在测试环境验证，再部署到生产环境
5. **虚拟补丁**：对于无法立即修复的高危漏洞，虚拟补丁可在 WAF 层临时拦截利用

## 故障排查

### Nmap 未找到

```
错误: [Nmap] 未找到 nmap 命令
解决: 安装 Nmap，参考上方依赖安装说明
```

### Nuclei 模板未更新

```
错误: Nuclei 扫描无结果
解决: 运行 nuclei -update-templates 更新模板库
```

### 扫描超时

```
错误: Nmap 扫描超时
解决: 使用 --fast 快速模式，或增加超时时间（脚本默认 600 秒）
```

## 许可证

望哨 安全防护体系 - 内部使用
