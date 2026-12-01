# README.md
# 望哨系统 L3 数据禁区层 - 标准防护模板

基于 ProxySQL 2.x + MySQL 8.0 构建的数据库安全代理层，提供 SQL 注入防护、细粒度权限控制、敏感数据脱敏、异常熔断和全操作审计。完全内网部署，无公网端口。

---

## 一、镜像构建

```bash
# 构建镜像
docker build -t blueshield-l3:latest .

# 查看镜像
docker images blueshield-l3
```

---

## 二、环境变量说明

### 2.1 数据库配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `MYSQL_ROOT_PASSWORD` | `Blueshield@Root2024` | MySQL root 密码（仅本地可登录） |
| `MYSQL_DATABASE` | `business_db` | 业务数据库名 |
| `MYSQL_USER` | `blueshield_app` | 业务账号用户名 |
| `MYSQL_PASSWORD` | `Blueshield@App2024` | 业务账号密码 |
| `MYSQL_PORT` | `3306` | MySQL 端口（仅绑定 127.0.0.1） |

### 2.2 ProxySQL 配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `PROXYSQL_ADMIN_USER` | `blueshield_admin` | ProxySQL 管理账号 |
| `PROXYSQL_ADMIN_PASSWORD` | `Blueshield@Admin2024` | ProxySQL 管理密码 |
| `PROXYSQL_MYSQL_PORT` | `6033` | ProxySQL MySQL 接口端口（业务接入） |
| `PROXYSQL_ADMIN_PORT` | `6032` | ProxySQL 管理接口端口 |

### 2.3 安全策略配置

| 环境变量 | 默认值 | 说明 |
|---------|--------|------|
| `WHITELIST_MODE` | `false` | SQL 白名单模式（true=仅允许白名单SQL执行） |
| `RATE_LIMIT_PER_MINUTE` | `100` | 单账号每分钟查询次数阈值，超过自动限流锁账号 |
| `MAX_RESULT_ROWS` | `1000` | 单次查询返回结果行数阈值，超过告警 |
| `BULK_EXPORT_THRESHOLD` | `5000` | 批量导出/拖库检测阈值（总行数），超过立即锁账号 |
| `ACCOUNT_LOCK_DURATION` | `300` | 账号锁定时长（秒），默认5分钟 |

---

## 三、网络架构

```
L2 业务层
    │
    │  6033 (ProxySQL MySQL接口)
    ▼
┌─────────────────────────────────────────┐
│  L3 数据禁区层容器                        │
│                                           │
│  ┌──────────────┐    ┌───────────────┐  │
│  │  ProxySQL    │───▶│   MySQL 8.0   │  │
│  │  (6033/6032) │    │  (3306本地)   │  │
│  └──────────────┘    └───────────────┘  │
│       │                      │            │
│       ▼                      ▼            │
│  ┌──────────┐         ┌──────────┐      │
│  │ 审计日志  │         │ 熔断监控  │      │
│  │ (stdout)  │         │ (后台)    │      │
│  └──────────┘         └──────────┘      │
└─────────────────────────────────────────┘
```

**端口说明：**
- `6033`：ProxySQL MySQL 接口，L2 业务层通过此端口访问数据库
- `6032`：ProxySQL 管理接口，用于配置和监控
- `3306`：MySQL 原生端口，仅绑定 `127.0.0.1`，外部无法直接访问

---

## 四、启动示例

### 4.1 最小启动

```bash
docker run -d \
  --name blueshield-l3 \
  --network blueshield-internal \
  -p 6033:6033 \
  -v blueshield-l3-data:/var/lib/mysql \
  blueshield-l3:latest
```

### 4.2 完整配置启动

```bash
docker run -d \
  --name blueshield-l3 \
  --network blueshield-internal \
  -p 6033:6033 \
  -p 6032:6032 \
  -v blueshield-l3-data:/var/lib/mysql \
  -v /path/to/custom-rules:/etc/blueshield:ro \
  -e MYSQL_ROOT_PASSWORD="StrongRootPass@2024" \
  -e MYSQL_DATABASE="myapp_db" \
  -e MYSQL_USER="myapp_user" \
  -e MYSQL_PASSWORD="StrongAppPass@2024" \
  -e PROXYSQL_ADMIN_PASSWORD="StrongAdminPass@2024" \
  -e WHITELIST_MODE=false \
  -e RATE_LIMIT_PER_MINUTE=100 \
  -e MAX_RESULT_ROWS=1000 \
  -e BULK_EXPORT_THRESHOLD=5000 \
  -e ACCOUNT_LOCK_DURATION=300 \
  blueshield-l3:latest
```

### 4.3 Docker Compose 示例

```yaml
version: "3.8"

services:
  blueshield-l3:
    image: blueshield-l3:latest
    container_name: blueshield-l3
    restart: unless-stopped
    networks:
      - blueshield-internal
    ports:
      - "6033:6033"
      - "6032:6032"
    volumes:
      - mysql-data:/var/lib/mysql
      - ./custom-rules:/etc/blueshield:ro
    environment:
      - MYSQL_ROOT_PASSWORD=StrongRootPass@2024
      - MYSQL_DATABASE=myapp_db
      - MYSQL_USER=myapp_user
      - MYSQL_PASSWORD=StrongAppPass@2024
      - PROXYSQL_ADMIN_PASSWORD=StrongAdminPass@2024
      - WHITELIST_MODE=false
      - RATE_LIMIT_PER_MINUTE=100
      - MAX_RESULT_ROWS=1000
      - BULK_EXPORT_THRESHOLD=5000
      - ACCOUNT_LOCK_DURATION=300
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1", "-P", "6033", "-umyapp_user", "-pStrongAppPass@2024"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 60s
    logging:
      driver: json-file
      options:
        max-size: "100m"
        max-file: "5"

networks:
  blueshield-internal:
    driver: bridge
    internal: true

volumes:
  mysql-data:
```

---

## 五、L2 业务层接入方式

L2 业务层无法直连 MySQL，必须通过 ProxySQL 代理访问：

```bash
# 连接 ProxySQL（6033端口）
mysql -h <L3容器IP> -P 6033 -u blueshield_app -pBlueshield@App2024 business_db

# JDBC 连接字符串
jdbc:mysql://<L3容器IP>:6033/business_db?user=blueshield_app&password=Blueshield@App2024&useSSL=false

# Python SQLAlchemy
mysql+pymysql://blueshield_app:Blueshield@App2024@<L3容器IP>:6033/business_db

# Node.js mysql2
mysql.createPool({
  host: '<L3容器IP>',
  port: 6033,
  user: 'blueshield_app',
  password: 'Blueshield@App2024',
  database: 'business_db'
})
```

---

## 六、安全功能详解

### 6.1 细粒度权限控制

| 账号 | 权限 | 说明 |
|------|------|------|
| `root` | ALL PRIVILEGES | 仅本地 `localhost`/`127.0.0.1` 可登录 |
| `blueshield_app` | SELECT | 业务账号，仅查询权限，禁止写操作 |
| `blueshield_readonly` | SELECT | 只读报表账号，更低限流 |
| `blueshield_admin` | ALL on business_db | 管理账号，仅本地可登录 |
| `blueshield_monitor` | PROCESS, SELECT on sys/performance_schema | 监控账号 |

**ProxySQL 层额外限制：**
- 禁止 `DROP`、`TRUNCATE`、`ALTER`、`CREATE`（除临时表）
- 禁止 `GRANT`、`REVOKE`、`LOCK TABLES`、`FLUSH`、`SHUTDOWN`、`KILL`
- 禁止 `LOAD DATA`、`SELECT INTO OUTFILE/DUMPFILE`（防批量导出）
- 禁止多语句执行（防注入）
- 禁止 `SELECT * FROM table` 无 WHERE（防整表查询）
- 禁止无 LIMIT 的查询
- 禁止 LIMIT > 1000
- 禁止 OFFSET > 10000（防分页遍历全表）

### 6.2 SQL 注入防护

内置 100+ 条注入检测规则，覆盖：
- 经典注入：`UNION SELECT`、`OR 1=1`、`AND 1=1`
- 注释绕过：`--`、`#`、`/**/`
- 堆叠查询：`; DROP/ALTER/INSERT`
- 时间盲注：`SLEEP()`、`BENCHMARK()`、`WAITFOR DELAY`
- 报错注入：`EXTRACTVALUE()`、`UPDATEXML()`、`CONVERT(...USING)`
- 布尔盲注：`IF(...THEN)`、`CASE WHEN`、`ELT()`、`FIELD()`
- 信息收集：`INFORMATION_SCHEMA`、`VERSION()`、`DATABASE()`、`@@VERSION`
- 命令执行：`SYSTEM()`、`EXEC()`、`xp_cmdshell`、`LOAD_FILE()`
- 编码绕过：十六进制、`CHAR()`、`CONCAT(0x...)`、`UNHEX()`
- 宽字节绕过：`%bf%27`、`%df%27`

匹配到注入特征的 SQL 直接拒绝执行，返回错误：
```
望哨 Security: SQL injection detected - pattern matched
```

### 6.3 敏感数据脱敏

| 字段类型 | 识别字段名 | 脱敏方式 | 示例 |
|---------|-----------|---------|------|
| 密码/密钥 | password, passwd, pwd, secret, token, api_key, private_key | 完全禁止查询 | 查询返回错误 |
| 手机号 | phone, mobile, tel, telephone, cellphone | 保留前3后4，中间打码 | `138****5678` |
| 身份证号 | id_card, idcard, identity_card, id_no | 保留前4后4，中间打码 | `1101********1234` |
| 银行卡号 | bank_card, card_no, credit_card, account_no | 保留前4后4，中间打码 | `6222********1234` |
| 邮箱 | email, mail, e_mail | 保留前2位+***+@域名 | `ab***@example.com` |
| 姓名 | real_name, full_name, name | 中文保留姓，英文保留首字母 | `张*` / `John D.` |
| 地址 | address, addr, home_address | 保留省市区，详细地址打码 | `北京市朝阳区****` |
| 车牌号 | plate_no, license_plate, car_plate | 保留前2后2，中间打码 | `京A****12` |
| 护照/证件 | passport, visa_no, permit_no | 保留前2后2，中间打码 | `AB****12` |
| 社保/医保 | social_security, ssn, insurance_no | 保留前3后4，中间打码 | `123****5678` |
| 生物识别 | fingerprint, face_data, iris, dna | 完全禁止查询 | 查询返回错误 |

脱敏在 ProxySQL 层通过查询重写实现，无需修改数据库或业务代码。

### 6.4 异常熔断机制

| 熔断类型 | 阈值 | 动作 |
|---------|------|------|
| 单账号查询限流 | 100次/分钟 | 自动限流，锁账号5分钟 |
| 大结果集查询 | 单次>1000行 | 告警记录，不阻断 |
| 批量导出/拖库 | 累计>5000行 | 立即断开连接，锁账号5分钟 |
| SQL注入检测 | 匹配注入规则 | 立即拒绝执行，记录高危告警 |
| 危险SQL操作 | DROP/TRUNCATE/ALTER等 | 立即拒绝执行，记录高危告警 |
| 整表查询 | SELECT * 无WHERE | 立即拒绝执行 |
| 分页遍历 | OFFSET > 10000 | 立即拒绝执行 |

**账号锁定：**
- 锁定期间该账号无法建立新连接
- 已有连接被强制断开
- 锁定时长默认5分钟（可配置）
- 到期自动解锁

### 6.5 全操作审计

所有 SQL 操作完整记录，输出到标准输出（JSON 格式）：

```json
{
  "time": "2024-01-15T10:30:45.123Z",
  "level": "INFO",
  "source": "mysql_audit",
  "event_type": "QUERY",
  "account": "blueshield_app",
  "sql": "SELECT id, username, phone FROM users WHERE id = 123 LIMIT 1",
  "extra": {
    "status": 0,
    "connection_id": 456
  }
}
```

**审计日志来源：**
- MySQL Audit Log（JSON 格式，所有连接和查询）
- MySQL General Log（通用查询日志）
- MySQL Slow Query Log（慢查询日志）
- MySQL Error Log（错误日志）
- ProxySQL Log（代理日志，包含拦截记录）

**高危操作标记：**
- `DANGEROUS_SQL`：DROP/TRUNCATE/ALTER等
- `SQL_INJECTION_SUSPECTED`：注入特征匹配
- `BULK_EXPORT`：批量导出/拖库
- `CONNECTION_FAILED`：连接失败
- `QUERY_ERROR`：查询错误
- `SLOW_QUERY`：慢查询

---

## 七、自定义规则配置

### 7.1 自定义 SQL 注入规则

编辑 `/etc/blueshield/sql-injection-rules.txt`，每行一条正则表达式：

```
# 自定义注入规则
(?i)\bCUSTOM_INJECTION_PATTERN\b
```

挂载方式：
```bash
-v /path/to/sql-injection-rules.txt:/etc/blueshield/sql-injection-rules.txt:ro
```

### 7.2 自定义 SQL 白名单

编辑 `/etc/blueshield/sql-whitelist.txt`，每行一条 SQL 正则：

```
^SELECT id, username FROM users WHERE id = \d+ LIMIT 1$
```

启用白名单模式：
```bash
-e WHITELIST_MODE=true
```

### 7.3 自定义脱敏规则

编辑 `/etc/blueshield/mask-rules.conf`，在 `[custom_sensitive_fields]` 段添加：

```
[custom_sensitive_fields]
customer_tax_id = mask:4:4:*
employee_id = mask:2:2:*
internal_note = forbid
```

---

## 八、ProxySQL 管理接口

通过 6032 端口管理 ProxySQL：

```bash
# 连接管理接口
mysql -h 127.0.0.1 -P 6032 -u blueshield_admin -pBlueshield@Admin2024

# 查看用户
SELECT * FROM mysql_users;

# 查看后端服务器
SELECT * FROM mysql_servers;

# 查看查询规则
SELECT rule_id, active, match_pattern, error_msg, apply FROM mysql_query_rules ORDER BY rule_id;

# 查看查询统计
SELECT username, digest_text, count_star, sum_rows_sent FROM stats_mysql_query_digest ORDER BY count_star DESC LIMIT 20;

# 查看当前连接
SELECT * FROM stats_mysql_processlist;

# 查看连接池状态
SELECT * FROM stats_mysql_connection_pool;

# 手动锁定账号
UPDATE mysql_users SET active=0 WHERE username='blueshield_app';
LOAD MYSQL USERS TO RUNTIME;

# 解锁账号
UPDATE mysql_users SET active=1 WHERE username='blueshield_app';
LOAD MYSQL USERS TO RUNTIME;

# 保存配置到磁盘
SAVE MYSQL USERS TO DISK;
SAVE MYSQL QUERY RULES TO DISK;
SAVE MYSQL SERVERS TO DISK;
```

---

## 九、配置文件路径

| 文件 | 容器内路径 | 说明 |
|------|-----------|------|
| ProxySQL 主配置 | `/etc/proxysql/proxysql.cnf` | 用户、服务器、查询规则、审计配置 |
| MySQL 安全配置 | `/etc/mysql/conf.d/blueshield-security.cnf` | MySQL 安全参数、审计日志、慢查询 |
| 数据库初始化 | `/docker-entrypoint-initdb.d/init.sql` | 账号创建、权限配置、审计表、脱敏视图 |
| 安全初始化 | `/docker-entrypoint-initdb.d/security-setup.sql` | 审计插件、密码策略、日志配置 |
| 脱敏规则 | `/etc/blueshield/mask-rules.conf` | 敏感字段识别和脱敏算法 |
| SQL注入规则 | `/etc/blueshield/sql-injection-rules.txt` | 注入检测正则表达式 |
| SQL白名单 | `/etc/blueshield/sql-whitelist.txt` | 允许执行的SQL白名单 |
| Supervisor配置 | `/etc/supervisor/conf.d/blueshield.conf` | 进程管理配置 |
| ProxySQL初始化 | `/usr/local/bin/proxysql-init.sh` | 运行时规则加载 |
| 审计日志 | `/usr/local/bin/audit-logger.sh` | 日志转发到stdout |
| 熔断监控 | `/usr/local/bin/fuse-monitor.sh` | 限流、大结果集、拖库检测 |

---

## 十、默认安全策略

1. **网络隔离**：MySQL 仅绑定 127.0.0.1，外部必须通过 ProxySQL 6033 访问
2. **root 隔离**：root 账号仅本地可登录，禁止远程
3. **最小权限**：业务账号仅 SELECT，禁止所有写操作和 DDL
4. **默认拒绝**：未明确允许的 SQL 操作（DROP/TRUNCATE/ALTER等）直接拒绝
5. **注入防护**：100+ 条注入检测规则，匹配即拦截
6. **数据脱敏**：密码/密钥完全禁止查询，手机号/身份证/银行卡自动打码
7. **查询限制**：禁止整表查询、禁止无LIMIT、限制LIMIT<=1000、禁止深分页
8. **限流熔断**：单账号100次/分钟限流，超限锁账号5分钟
9. **拖库检测**：批量导出/大结果集检测，立即断开并锁账号
10. **全量审计**：所有SQL操作记录，JSON格式输出stdout，不可删除

---

## 十一、故障排查

```bash
# 查看容器日志（审计日志+告警）
docker logs blueshield-l3

# 查看 MySQL 状态
docker exec blueshield-l3 mysqladmin -uroot -pBlueshield@Root2024 status

# 查看 ProxySQL 状态
docker exec blueshield-l3 mysql -h127.0.0.1 -P6032 -ublueshield_admin -pBlueshield@Admin2024 -e "SELECT * FROM stats_mysql_connection_pool;"

# 测试业务连接
docker exec blueshield-l3 mysql -h127.0.0.1 -P6033 -ublueshield_app -pBlueshield@App2024 -e "SELECT 1;"

# 测试 SQL 注入拦截（应返回错误）
docker exec blueshield-l3 mysql -h127.0.0.1 -P6033 -ublueshield_app -pBlueshield@App2024 -e "SELECT * FROM users WHERE id=1 OR 1=1;"

# 测试危险操作拦截（应返回错误）
docker exec blueshield-l3 mysql -h127.0.0.1 -P6033 -ublueshield_app -pBlueshield@App2024 -e "DROP TABLE users;"

# 查看被锁定的账号
docker exec blueshield-l3 cat /var/run/blueshield-l3/lock_state.json

# 手动解锁账号
docker exec blueshield-l3 mysql -h127.0.0.1 -P6032 -ublueshield_admin -pBlueshield@Admin2024 -e "UPDATE mysql_users SET active=1 WHERE username='blueshield_app'; LOAD MYSQL USERS TO RUNTIME;"

# 查看慢查询
docker exec blueshield-l3 mysqldumpslow -s t -t 10 /var/log/mysql/slow.log

# 查看审计日志（最近10条）
docker logs blueshield-l3 2>&1 | grep '"event_type"' | tail -10

# 进入容器调试
docker exec -it blueshield-l3 bash
```

---

## 十二、版本信息

- 基础镜像：`ubuntu:22.04`
- MySQL：`8.0.x`（Ubuntu 22.04 仓库版）
- ProxySQL：`2.5.5`
- 审计插件：`MySQL Audit Log Plugin`
- 密码验证：`validate_password`（MEDIUM 策略）
- SQL 注入规则：100+ 条
- 脱敏字段类型：15+ 种
- 查询规则：50+ 条
- 镜像版本：`1.0.0`

---

## 十三、本演示系统的实际部署

L3 为演示网站提供 `business_db` 业务库，业务侧只能经 ProxySQL 6033、以只读 + 脱敏方式访问。

### 13.1 business_db 结构（由 sql/init.sql 初始化，可复现）

| 对象 | 说明 | 初始行数 |
|---|---|---|
| `app_accounts` | 网站登录账号（SHA-256 加盐演示哈希，字段 username/password_hash/display_name/role） | 3 |
| `users` / `users_masked` | 员工原始表 / 脱敏视图（手机、证件、银行卡、邮箱掩码） | 6 |
| `customers` / `customers_masked` | 客户原始表 / 脱敏视图 | 12 |
| `products` | 商品 | 10 |
| `orders` | 订单，关联客户与商品（order_no/customer_id/product_id/quantity/unit_price/amount/status） | 20 |
| `blueshield_audit`（4 张表） | 审计库，结构不变 | — |

20 笔订单总额 82473.00；VIP 客户 3 家。修改 `sql/init.sql` 后需重建镜像并删除数据卷 `docker volume rm output_l3-data` 才会重新初始化（演示数据已写入 init.sql，可随时复现）。

### 13.2 账号与最小权限

- 业务账号 `blueshield_app`（经 6033，`mysql_native_password`）：仅 `SELECT`，且只授予 `app_accounts`、`products`、`orders`、`users_masked`、`customers_masked` 五个对象；**刻意不授予 users/customers 原始表**，直查原始表或执行 DELETE 均返回 `ERROR 1142`。
- 网站登录账号：`admin` / `sales` / `viewer` 三种角色，登录密码见系统根目录《账号密码.txt》，不以明文写入页面或源码。
- 登录哈希口径（网站 db.py 与 init.sql 必须一致）：`SHA256('BlueShield#Demo$2024:' + 明文)`。仅用于演示，生产应改 bcrypt/argon2。
- 其余管理 / 监控 / root 账号沿用既有约定，root 仅本地 socket，ProxySQL 管理口 6032 仅绑 127.0.0.1。

### 13.3 audit-logger 进程泄漏修复（重要）

现象：容器线程数持续逼近 pids 上限并出现 `fork: Resource temporarily unavailable`，`ps` 可见上百个 `audit-logger.sh` 与 `tail -F`。

根因：ProxySQL scheduler（`conf/proxysql.cnf` id=2）每 30 秒执行一次 `audit-logger.sh --flush-audit-log`，而脚本未识别该参数，任何入参都进入 `main` 启动常驻 tail 并 `wait` 不退出，于是每 30 秒泄漏一个常驻实例。修复（双保险）：

1. `conf/audit-logger.sh` 在进入 main 前识别 `--flush-audit-log|--flush` 立即 `exit 0`（tail -F 本就实时输出，无需定时 flush）；
2. `conf/proxysql.cnf` 将 scheduler id=2 置为 `active=0`，从源头不再周期触发。

对照确认 `fuse-monitor.sh` 的 scheduler 任务（id 1/3/4）各分支均正常 `exit 0`，无此问题。修复后 audit-logger 仅保留 1 个主实例与固定数量 tail，总线程数从约 296 降至约 96 且不反弹。

### 13.4 资源限制调整

因 mysqld + proxysql 多线程叠加监控脚本，原 `pids_limit=300 / mem_limit=1g` 在业务接入后偏紧（fork retry）。compose 已调整为 `pids_limit=512 / mem_limit=1536m`。

### 13.5 验证结论

- 从零清卷重建后 `healthy`，数据量确定为 3 账号 / 6 员工 / 12 客户 / 10 商品 / 20 订单。
- 多表 JOIN、聚合（SUM/COUNT）、参数化 LIKE 模糊查询经 6033 均正常，不被 SQL 规则误拦。
- 业务账号读原始敏感表、写 / 删均被拒；脱敏视图返回掩码数据。
