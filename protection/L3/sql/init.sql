-- init.sql
-- 望哨系统 L3 数据禁区层 - 数据库初始化脚本
-- 创建低权限业务账号，配置默认权限，root仅本地可登录；并初始化演示业务数据。

-- ============================================================================
-- 1. 安全配置：root 账号仅本地可登录
-- ============================================================================
-- 删除远程 root 账号
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');

-- 确保 root 仅本地（127.0.0.1 账号在 --initialize-insecure 后不存在，CREATE 时即设密码，
-- 不再对其 ALTER 成同一密码，否则触发 password_history 报 ERROR 3638）
CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY 'Blueshield@Root2024';
ALTER USER 'root'@'localhost' IDENTIFIED BY 'Blueshield@Root2024';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;

-- 移除 root 远程登录权限
DROP USER IF EXISTS 'root'@'%';

-- ============================================================================
-- 2. 创建业务数据库
-- ============================================================================
CREATE DATABASE IF NOT EXISTS business_db
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

CREATE DATABASE IF NOT EXISTS blueshield_audit
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

-- ============================================================================
-- 3. 创建低权限业务账号（仅 SELECT）
-- ============================================================================
-- 业务应用账号：仅 SELECT，禁止写操作
-- ProxySQL 对 caching_sha2_password 的完整握手支持有限，经 ProxySQL 连接的账号
-- 统一使用 mysql_native_password（ProxySQL 官方推荐），避免间歇性 Access denied
CREATE USER IF NOT EXISTS 'blueshield_app'@'%' IDENTIFIED WITH mysql_native_password BY 'Blueshield@App2024';
ALTER USER 'blueshield_app'@'%'
    WITH MAX_QUERIES_PER_HOUR 6000 MAX_UPDATES_PER_HOUR 0
    MAX_CONNECTIONS_PER_HOUR 1000 MAX_USER_CONNECTIONS 100;
ALTER USER 'blueshield_app'@'%' PASSWORD EXPIRE NEVER;

-- 业务账号仅能访问业务表与脱敏视图（最小权限，GRANT 见第 10 节）
-- 新账号默认无任何库权限，无需对系统库执行 REVOKE（对不存在的授权执行 REVOKE 会报错中断）

-- ============================================================================
-- 4. 创建只读报表账号
-- ============================================================================
CREATE USER IF NOT EXISTS 'blueshield_readonly'@'%' IDENTIFIED WITH mysql_native_password BY 'Blueshield@ReadOnly2024';
ALTER USER 'blueshield_readonly'@'%'
    WITH MAX_QUERIES_PER_HOUR 3000 MAX_UPDATES_PER_HOUR 0
    MAX_CONNECTIONS_PER_HOUR 500 MAX_USER_CONNECTIONS 50;
ALTER USER 'blueshield_readonly'@'%' PASSWORD EXPIRE NEVER;

-- 报表账号：业务库只读
GRANT SELECT ON business_db.* TO 'blueshield_readonly'@'%';

-- ============================================================================
-- 5. 创建管理账号（仅本地可登录）
-- ============================================================================
CREATE USER IF NOT EXISTS 'blueshield_admin'@'localhost' IDENTIFIED WITH mysql_native_password BY 'Blueshield@Admin2024';
CREATE USER IF NOT EXISTS 'blueshield_admin'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'Blueshield@Admin2024';

GRANT ALL PRIVILEGES ON business_db.* TO 'blueshield_admin'@'localhost';
GRANT ALL PRIVILEGES ON business_db.* TO 'blueshield_admin'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON blueshield_audit.* TO 'blueshield_admin'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON blueshield_audit.* TO 'blueshield_admin'@'127.0.0.1';
GRANT PROCESS, REPLICATION CLIENT, SHOW DATABASES, SHOW VIEW ON *.* TO 'blueshield_admin'@'localhost';
GRANT PROCESS, REPLICATION CLIENT, SHOW DATABASES, SHOW VIEW ON *.* TO 'blueshield_admin'@'127.0.0.1';

-- 禁止管理账号远程登录
DROP USER IF EXISTS 'blueshield_admin'@'%';

-- ============================================================================
-- 6. 创建监控账号
-- ============================================================================
CREATE USER IF NOT EXISTS 'blueshield_monitor'@'localhost' IDENTIFIED WITH mysql_native_password BY 'Blueshield@Monitor2024';
CREATE USER IF NOT EXISTS 'blueshield_monitor'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'Blueshield@Monitor2024';

GRANT PROCESS, REPLICATION CLIENT, SHOW VIEW ON *.* TO 'blueshield_monitor'@'localhost';
GRANT PROCESS, REPLICATION CLIENT, SHOW VIEW ON *.* TO 'blueshield_monitor'@'127.0.0.1';
GRANT SELECT ON sys.* TO 'blueshield_monitor'@'localhost';
GRANT SELECT ON sys.* TO 'blueshield_monitor'@'127.0.0.1';
GRANT SELECT ON performance_schema.* TO 'blueshield_monitor'@'localhost';
GRANT SELECT ON performance_schema.* TO 'blueshield_monitor'@'127.0.0.1';

DROP USER IF EXISTS 'blueshield_monitor'@'%';

-- ============================================================================
-- 7. 创建 ProxySQL 监控账号
-- ============================================================================
CREATE USER IF NOT EXISTS 'proxysql_monitor'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'Blueshield@ProxyMonitor2024';
GRANT USAGE, REPLICATION CLIENT, PROCESS ON *.* TO 'proxysql_monitor'@'127.0.0.1';
GRANT SELECT ON performance_schema.* TO 'proxysql_monitor'@'127.0.0.1';

-- ============================================================================
-- 8. 创建审计表
-- ============================================================================
USE blueshield_audit;

-- SQL 审计日志表
CREATE TABLE IF NOT EXISTS sql_audit_log (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    timestamp DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    account VARCHAR(64) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    sql_digest VARCHAR(64) DEFAULT NULL,
    sql_text TEXT NOT NULL,
    sql_type ENUM('SELECT','INSERT','UPDATE','DELETE','REPLACE','DDL','DCL','OTHER') NOT NULL,
    execution_time_ms INT UNSIGNED DEFAULT 0,
    rows_affected INT UNSIGNED DEFAULT 0,
    rows_sent INT UNSIGNED DEFAULT 0,
    error_code INT DEFAULT 0,
    error_message TEXT DEFAULT NULL,
    risk_level ENUM('LOW','MEDIUM','HIGH','CRITICAL') DEFAULT 'LOW',
    intercepted TINYINT(1) DEFAULT 0,
    intercept_reason VARCHAR(255) DEFAULT NULL,
    PRIMARY KEY (id),
    KEY idx_timestamp (timestamp),
    KEY idx_account (account),
    KEY idx_risk_level (risk_level),
    KEY idx_sql_type (sql_type),
    KEY idx_intercepted (intercepted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='望哨 L3 SQL audit log - append only';

-- 账号限流记录表
CREATE TABLE IF NOT EXISTS account_rate_limit (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    account VARCHAR(64) NOT NULL,
    minute_bucket DATETIME NOT NULL,
    query_count INT UNSIGNED DEFAULT 0,
    write_count INT UNSIGNED DEFAULT 0,
    error_count INT UNSIGNED DEFAULT 0,
    total_rows_sent BIGINT UNSIGNED DEFAULT 0,
    blocked TINYINT(1) DEFAULT 0,
    block_reason VARCHAR(255) DEFAULT NULL,
    block_until DATETIME DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_account_minute (account, minute_bucket),
    KEY idx_blocked (blocked)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='望哨 L3 account rate limit tracking';

-- 敏感字段访问日志
CREATE TABLE IF NOT EXISTS sensitive_field_access (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    timestamp DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    account VARCHAR(64) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    table_name VARCHAR(128) NOT NULL,
    field_name VARCHAR(128) NOT NULL,
    field_type ENUM('PASSWORD','PHONE','ID_CARD','BANK_CARD','EMAIL','NAME','ADDRESS','OTHER_SENSITIVE') NOT NULL,
    sql_text TEXT NOT NULL,
    rows_accessed INT UNSIGNED DEFAULT 0,
    masked TINYINT(1) DEFAULT 1,
    PRIMARY KEY (id),
    KEY idx_timestamp (timestamp),
    KEY idx_account (account),
    KEY idx_field_type (field_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='望哨 L3 sensitive field access log';

-- 安全事件表
CREATE TABLE IF NOT EXISTS security_events (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    timestamp DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    event_type ENUM('SQL_INJECTION','DANGEROUS_SQL','FULL_TABLE_SCAN','BULK_EXPORT','RATE_LIMIT','LARGE_RESULT','DATA_EXFILTRATION','BRUTE_FORCE','PRIVILEGE_ESCALATION','OTHER') NOT NULL,
    severity ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
    account VARCHAR(64) DEFAULT NULL,
    source_ip VARCHAR(45) DEFAULT NULL,
    description TEXT NOT NULL,
    sql_text TEXT DEFAULT NULL,
    action_taken VARCHAR(128) DEFAULT NULL,
    raw_data JSON DEFAULT NULL,
    PRIMARY KEY (id),
    KEY idx_timestamp (timestamp),
    KEY idx_event_type (event_type),
    KEY idx_severity (severity),
    KEY idx_account (account)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='望哨 L3 security events log';

-- ============================================================================
-- 9. 演示业务库（business_db）
--    说明：以下为演示业务系统的表结构与虚构数据。初始化脚本只在数据卷为空时
--    执行一次，因此对业务演示表采用 DROP + CREATE，保证每次初始化数据确定。
-- ============================================================================
USE business_db;

-- 先删依赖方，再删被依赖方（不建真实外键约束，仅逻辑关联，避免重建顺序问题）
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS products;
DROP VIEW  IF EXISTS customers_masked;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS app_accounts;
DROP VIEW  IF EXISTS users_masked;
DROP TABLE IF EXISTS users;

-- 9.1 员工表（含敏感字段，用于演示列级脱敏；业务账号只能访问 users_masked 视图）
CREATE TABLE users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username VARCHAR(64) NOT NULL,
    password_hash VARCHAR(255) NOT NULL COMMENT '密码哈希，查询时自动脱敏',
    real_name VARCHAR(64) DEFAULT NULL COMMENT '真实姓名',
    phone VARCHAR(20) DEFAULT NULL COMMENT '手机号',
    id_card VARCHAR(20) DEFAULT NULL COMMENT '身份证号',
    bank_card VARCHAR(30) DEFAULT NULL COMMENT '银行卡号',
    email VARCHAR(128) DEFAULT NULL COMMENT '邮箱',
    address VARCHAR(255) DEFAULT NULL COMMENT '地址',
    status TINYINT DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_username (username),
    KEY idx_phone (phone),
    KEY idx_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Business employee table with sensitive fields';

INSERT INTO users
  (username, password_hash, real_name, phone, id_card, bank_card, email, address, status) VALUES
('alice', SHA2('alice-pwd-demo',256), '张伟',  '13812345678', '110101199001011234', '6222021234567890123', 'alice@blueshield-demo.com', '北京市海淀区中关村大街1号', 1),
('bob',   SHA2('bob-pwd-demo',256),   '王芳',  '13987654321', '310104199203054321', '6222029876543210987', 'bob@blueshield-demo.com',   '上海市徐汇区漕溪北路88号', 1),
('carol', SHA2('carol-pwd-demo',256), '李娜',  '13700001111', '440305199307126789', '6222025555666677778', 'carol@blueshield-demo.com', '广东省深圳市南山区科技园', 1),
('david', SHA2('david-pwd-demo',256), '刘洋',  '13622223333', '330106199111203456', '6222021111222233334', 'david@blueshield-demo.com', '浙江省杭州市西湖区文三路', 1),
('emma',  SHA2('emma-pwd-demo',256),  '陈静',  '13544445555', '510107199408097654', '6222028888999900001', 'emma@blueshield-demo.com',  '四川省成都市武侯区天府大道', 1),
('frank', SHA2('frank-pwd-demo',256), '赵强',  '13466667777', '320105198806231234', '6222024444555566667', 'frank@blueshield-demo.com', '江苏省南京市鼓楼区中山北路', 0);

-- 9.2 演示网站登录账号表（业务登录校验专用；与含 PII 的 users 表分离）
--     密码哈希算法：SHA256('BlueShield#Demo$2024:' + 明文密码)，与网站 db.py 保持一致
--     下列 password_hash 为离线预计算结果，源码中不写明文密码；明文见系统根目录《账号密码.txt》
CREATE TABLE app_accounts (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username VARCHAR(64) NOT NULL,
    password_hash CHAR(64) NOT NULL COMMENT 'SHA256(salt:password)',
    display_name VARCHAR(64) DEFAULT NULL,
    role ENUM('admin','sales','viewer') NOT NULL DEFAULT 'viewer',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_app_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Demo web login accounts (no PII)';

-- 三角色使用【各自独立】的强口令（哈希算法 SHA256(SALT:明文)，SALT 见业务系统 db.py），
-- 杜绝“低权限账号与管理员共用同一口令”导致的垂直越权；明文仅登记于根目录《账号密码.txt》。
INSERT INTO app_accounts (username, password_hash, display_name, role) VALUES
('admin',  '336dd1a5d335088069ad8663c0ed2e04e8a50bb35bb46192da3a7b61f1489dc5', '系统管理员', 'admin'),
('sales',  '1c650de739bf1d8025bf046533bc9fd3220373cda4b6ce69b941d698998efacd', '销售经理',   'sales'),
('viewer', '255704b15b1d594e50855346e3576ff234812b99287a4fe7ceeef91a245b5c84', '只读访客',   'viewer');

-- 9.3 客户表（含敏感字段；业务账号只能访问 customers_masked 脱敏视图）
CREATE TABLE customers (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    customer_no VARCHAR(32) NOT NULL,
    name VARCHAR(64) NOT NULL,
    phone VARCHAR(20) DEFAULT NULL,
    id_card VARCHAR(20) DEFAULT NULL,
    bank_card VARCHAR(30) DEFAULT NULL,
    email VARCHAR(128) DEFAULT NULL,
    address VARCHAR(255) DEFAULT NULL,
    level ENUM('VIP','黄金','白银','普通') NOT NULL DEFAULT '普通',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_customer_no (customer_no),
    KEY idx_level (level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Customer table with sensitive fields';

INSERT INTO customers
  (customer_no, name, phone, id_card, bank_card, email, address, level) VALUES
('C001','华东科技有限公司','13901011001','91310000MA1FL0011X','6225880101010001','contact@huadong-tech.com','上海市浦东新区张江高科技园区','VIP'),
('C002','启明贸易商行','13901011002','91310000MA1FL0022Y','6225880101010002','sales@qiming-trade.com','江苏省苏州市工业园区星湖街','黄金'),
('C003','远山文化传媒','13901011003','91310000MA1FL0033Z','6225880101010003','hi@yuanshan-media.cn','浙江省杭州市拱墅区运河商圈','白银'),
('C004','恒信建设集团','13901011004','91310000MA1FL0044A','6225880101010004','office@hengxin-build.com','山东省济南市历下区经十路','VIP'),
('C005','橙子便利店连锁','13901011005','91310000MA1FL0055B','6225880101010005','buy@orange-store.com','广东省广州市天河区珠江新城','黄金'),
('C006','蓝鲸物流','13901011006','91310000MA1FL0066C','6225880101010006','ops@bluewhale-logi.com','天津市滨海新区开发区','白银'),
('C007','个人客户-周先生','13901011007','320106199001071111','6217000101010007','zhouxs@163.com','江苏省南京市玄武区中山路','普通'),
('C008','个人客户-吴女士','13901011008','320106199203082222','6217000101010008','wunvshi@126.com','安徽省合肥市蜀山区长江西路','普通'),
('C009','云图教育咨询','13901011009','91310000MA1FL0099D','6225880101010009','course@yuntu-edu.com','湖北省武汉市洪山区光谷','黄金'),
('C010','个人客户-郑先生','13901011010','410105198705063333','6217000101010010','zhengx@qq.com','河南省郑州市金水区花园路','普通'),
('C011','锐捷智能制造','13901011011','91310000MA1FL0111E','6225880101010011','factory@ruijie-mfg.com','福建省厦门市集美区软件园','VIP'),
('C012','个人客户-孙女士','13901011012','610104199512124444','6217000101010012','sunnv@outlook.com','陕西省西安市雁塔区高新路','白银');

-- 9.4 商品表
CREATE TABLE products (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    sku VARCHAR(32) NOT NULL,
    name VARCHAR(128) NOT NULL,
    category VARCHAR(64) DEFAULT NULL,
    price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    stock INT UNSIGNED NOT NULL DEFAULT 0,
    description VARCHAR(255) DEFAULT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_sku (sku),
    KEY idx_category (category)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Product catalog';

INSERT INTO products (sku, name, category, price, stock, description) VALUES
('SKU1001','无线蓝牙鼠标','电脑外设',89.00,320,'静音按键，2.4G/蓝牙双模，续航6个月'),
('SKU1002','机械键盘','电脑外设',299.00,150,'青轴104键，白色背光，全键无冲'),
('SKU1003','27寸4K显示器','电脑外设',1499.00,45,'IPS广视角，Type-C 65W反向供电，升降旋转支架'),
('SKU1004','Type-C扩展坞','电脑外设',159.00,210,'十一合一，双HDMI 4K，千兆网口，PD100W'),
('SKU2001','人体工学办公椅','办公家具',699.00,60,'网布靠背，3D扶手，腰部支撑，150度后仰'),
('SKU2002','升降办公桌','办公家具',1299.00,30,'电动双电机，记忆高度，承重120kg'),
('SKU3001','主动降噪耳机','数码影音',799.00,88,'混合降噪40dB，40小时续航，LDAC高清音质'),
('SKU3002','便携充电宝','数码影音',129.00,500,'20000mAh，22.5W快充，可上飞机'),
('SKU4001','智能护眼台灯','家居生活',199.00,130,'国AA级照度，无频闪，APP调光，自动感应'),
('SKU4002','空气净化器','家居生活',1599.00,25,'除甲醛除菌，CADR 600，滤芯寿命提醒');

-- 9.5 订单表（逻辑关联 customers / products，不建物理外键）
CREATE TABLE orders (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    order_no VARCHAR(64) NOT NULL,
    customer_id BIGINT UNSIGNED NOT NULL,
    product_id BIGINT UNSIGNED NOT NULL,
    quantity INT UNSIGNED NOT NULL DEFAULT 1,
    unit_price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    amount DECIMAL(12,2) NOT NULL DEFAULT 0.00,
    status ENUM('待付款','已付款','已发货','已完成','已取消') NOT NULL DEFAULT '待付款',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uk_order_no (order_no),
    KEY idx_customer (customer_id),
    KEY idx_product (product_id),
    KEY idx_status (status),
    KEY idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Business orders';

INSERT INTO orders
  (order_no, customer_id, product_id, quantity, unit_price, amount, status, created_at) VALUES
('ORD20260801001', 1, 3, 5, 1499.00, 7495.00, '已完成', '2026-08-01 09:12:30'),
('ORD20260803002', 2, 1, 20, 89.00,  1780.00, '已完成', '2026-08-03 14:05:11'),
('ORD20260805003', 4, 6, 8, 1299.00, 10392.00,'已完成', '2026-08-05 10:40:52'),
('ORD20260808004', 3, 7, 3, 799.00,  2397.00, '已发货', '2026-08-08 16:22:08'),
('ORD20260810005', 5, 8, 50, 129.00, 6450.00, '已完成', '2026-08-10 11:03:44'),
('ORD20260812006', 7, 2, 1, 299.00,  299.00,  '已完成', '2026-08-12 19:48:20'),
('ORD20260815007', 9, 5, 12, 699.00, 8388.00, '已发货', '2026-08-15 13:30:00'),
('ORD20260817008', 11,4, 30, 159.00, 4770.00, '已完成', '2026-08-17 08:55:37'),
('ORD20260819009', 6, 10,2, 1599.00, 3198.00, '已付款', '2026-08-19 15:18:29'),
('ORD20260821010', 8, 9, 1, 199.00,  199.00,  '已完成', '2026-08-21 20:11:05'),
('ORD20260824011', 1, 7, 6, 799.00,  4794.00, '已完成', '2026-08-24 09:42:16'),
('ORD20260826012', 10,1, 2, 89.00,   178.00,  '已取消', '2026-08-26 17:27:48'),
('ORD20260828013', 2, 3, 4, 1499.00, 5996.00, '已完成', '2026-08-28 10:09:33'),
('ORD20260830014', 12,9, 1, 199.00,  199.00,  '已付款', '2026-08-30 21:36:52'),
('ORD20260901015', 4, 5, 10, 699.00, 6990.00, '已发货', '2026-09-01 08:14:07'),
('ORD20260903016', 5, 2, 15, 299.00, 4485.00, '已完成', '2026-09-03 13:52:41'),
('ORD20260905017', 11,10,3, 1599.00, 4797.00, '待付款', '2026-09-05 16:40:19'),
('ORD20260906018', 9, 4, 20, 159.00, 3180.00, '待付款', '2026-09-06 11:25:03'),
('ORD20260908019', 3, 8, 10, 129.00, 1290.00, '已完成', '2026-09-08 09:31:28'),
('ORD20260909020', 1, 6, 4, 1299.00, 5196.00, '待付款', '2026-09-09 18:07:55');

-- ============================================================================
-- 10. 脱敏视图（业务账号通过视图访问，自动脱敏）
-- ============================================================================
-- 员工脱敏视图
CREATE OR REPLACE VIEW users_masked AS
SELECT
    id,
    username,
    '********' AS password_hash,
    CONCAT(LEFT(real_name,1),'*') AS real_name,
    CONCAT(LEFT(phone,3),'****',RIGHT(phone,4)) AS phone,
    CONCAT(LEFT(id_card,4),'********',RIGHT(id_card,4)) AS id_card,
    CONCAT(LEFT(bank_card,4),'********',RIGHT(bank_card,4)) AS bank_card,
    CONCAT(LEFT(email,2),'***',SUBSTRING(email,LOCATE('@',email))) AS email,
    address,
    status,
    created_at,
    updated_at
FROM users;

-- 客户脱敏视图（企业名称不掩码，个人/企业的手机、证件、卡号、邮箱统一掩码）
CREATE OR REPLACE VIEW customers_masked AS
SELECT
    id,
    customer_no,
    name,
    CONCAT(LEFT(phone,3),'****',RIGHT(phone,4)) AS phone,
    CONCAT(LEFT(id_card,4),'**********',RIGHT(id_card,2)) AS id_card,
    CONCAT(LEFT(bank_card,4),'********',RIGHT(bank_card,4)) AS bank_card,
    CONCAT(LEFT(email,2),'***',SUBSTRING(email,LOCATE('@',email))) AS email,
    address,
    level,
    created_at
FROM customers;

-- 业务账号最小权限：登录表 + 业务表 + 脱敏视图（均只读，且不含原始敏感表 customers/users）
GRANT SELECT ON business_db.app_accounts     TO 'blueshield_app'@'%';
GRANT SELECT ON business_db.products         TO 'blueshield_app'@'%';
GRANT SELECT ON business_db.orders           TO 'blueshield_app'@'%';
GRANT SELECT ON business_db.users_masked     TO 'blueshield_app'@'%';
GRANT SELECT ON business_db.customers_masked TO 'blueshield_app'@'%';
-- 注意：刻意不授予 business_db.customers / business_db.users 原始表，
--       业务账号一旦直查敏感原表会被 MySQL 以 ERROR 1142 拒绝（纵深防御）。

-- ============================================================================
-- 11. 刷新权限
-- ============================================================================
FLUSH PRIVILEGES;

-- ============================================================================
-- 12. 初始化完成标记
-- ============================================================================
SELECT '望哨 L3 database initialization completed successfully' AS init_status;
