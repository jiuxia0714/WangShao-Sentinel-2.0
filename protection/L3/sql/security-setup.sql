-- security-setup.sql
-- 望哨 L3 - runtime security settings (MySQL 8.0 Community compatible)
-- NOTE:
--   * audit_log is an ENTERPRISE-only plugin, not available in Community; audit is
--     handled by ProxySQL rules + the blueshield_audit tables instead.
--   * validate_password / log_bin / log_error / skip_name_resolve are configured as
--     startup options in mysql-security.cnf (they are read-only at runtime), so they
--     must NOT be SET GLOBAL here (doing so aborts under set -e).
--   * Only dynamic variables that really exist in MySQL 8.0 Community are set below.

-- ============================================================================
-- 1. General log (runtime audit; files written under /var/log/mysql)
-- ============================================================================
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/general.log';
SET GLOBAL log_output = 'FILE,TABLE';
SET GLOBAL log_timestamps = 'SYSTEM';

-- ============================================================================
-- 2. Slow query log
-- ============================================================================
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL slow_query_log_file = '/var/log/mysql/slow.log';
SET GLOBAL long_query_time = 1;
SET GLOBAL log_queries_not_using_indexes = 'ON';
SET GLOBAL log_throttle_queries_not_using_indexes = 60;
SET GLOBAL min_examined_row_limit = 1000;
SET GLOBAL log_slow_admin_statements = 'ON';
SET GLOBAL log_slow_replica_statements = 'ON';

-- ============================================================================
-- 3. Binlog runtime settings (read-only binlog options live in my.cnf)
-- ============================================================================
SET GLOBAL binlog_format = 'ROW';
SET GLOBAL binlog_row_image = 'FULL';
SET GLOBAL binlog_rows_query_log_events = 'ON';
SET GLOBAL sync_binlog = 1;

-- ============================================================================
-- 4. Runtime security parameters (read-only ones live in my.cnf)
-- ============================================================================
SET GLOBAL local_infile = 'OFF';
SET GLOBAL max_connect_errors = 100;
SET GLOBAL default_password_lifetime = 90;
SET GLOBAL password_history = 5;
SET GLOBAL password_reuse_interval = 365;

-- ============================================================================
-- 5. Ensure ProxySQL monitor account exists (idempotent; init.sql also creates it)
-- ============================================================================
CREATE USER IF NOT EXISTS 'proxysql_monitor'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY 'Blueshield@ProxyMonitor2024';
GRANT REPLICATION CLIENT, PROCESS ON *.* TO 'proxysql_monitor'@'127.0.0.1';
GRANT SELECT ON performance_schema.* TO 'proxysql_monitor'@'127.0.0.1';
FLUSH PRIVILEGES;

-- ============================================================================
-- 6. Completion marker
-- ============================================================================
SELECT '望哨 L3 security setup completed successfully' AS security_setup_status;
