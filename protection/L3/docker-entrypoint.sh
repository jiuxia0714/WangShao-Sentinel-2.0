#!/bin/bash
# docker-entrypoint.sh
# 望哨系统 L3 数据禁区层 - 容器启动脚本
# 自动初始化MySQL、加载ProxySQL规则、启动审计和熔断监控

set -euo pipefail

# ============================================================================
# 环境变量默认值
# ============================================================================
MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-Blueshield@Root2024}"
MYSQL_DATABASE="${MYSQL_DATABASE:-business_db}"
MYSQL_USER="${MYSQL_USER:-blueshield_app}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-Blueshield@App2024}"
PROXYSQL_ADMIN_USER="${PROXYSQL_ADMIN_USER:-admin}"
PROXYSQL_ADMIN_PASSWORD="${PROXYSQL_ADMIN_PASSWORD:-Blueshield@Admin2024}"
PROXYSQL_MYSQL_PORT="${PROXYSQL_MYSQL_PORT:-6033}"
PROXYSQL_ADMIN_PORT="${PROXYSQL_ADMIN_PORT:-6032}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
WHITELIST_MODE="${WHITELIST_MODE:-false}"
RATE_LIMIT_PER_MINUTE="${RATE_LIMIT_PER_MINUTE:-100}"
MAX_RESULT_ROWS="${MAX_RESULT_ROWS:-1000}"
BULK_EXPORT_THRESHOLD="${BULK_EXPORT_THRESHOLD:-5000}"
ACCOUNT_LOCK_DURATION="${ACCOUNT_LOCK_DURATION:-300}"
INIT_COMPLETED_FILE="/var/lib/mysql/.blueshield_initialized"

# 导出环境变量供子脚本使用
export MYSQL_ROOT_PASSWORD MYSQL_DATABASE MYSQL_USER MYSQL_PASSWORD
export PROXYSQL_ADMIN_USER PROXYSQL_ADMIN_PASSWORD PROXYSQL_MYSQL_PORT PROXYSQL_ADMIN_PORT
export WHITELIST_MODE RATE_LIMIT_PER_MINUTE MAX_RESULT_ROWS BULK_EXPORT_THRESHOLD ACCOUNT_LOCK_DURATION

# ============================================================================
# 日志函数
# ============================================================================
log_info() {
    echo "[望哨-L3][Entrypoint][INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"
}

log_warn() {
    echo "[望哨-L3][Entrypoint][WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_error() {
    echo "[望哨-L3][Entrypoint][ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_audit_json() {
    local level="$1" event="$2" detail="$3"
    local ts
    ts=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')
    echo "{\"time\":\"${ts}\",\"level\":\"${level}\",\"event_type\":\"${event}\",\"source\":\"blueshield-l3-entrypoint\",\"detail\":${detail}}"
}

# ============================================================================
# 1. 初始化目录和权限
# ============================================================================
init_directories() {
    log_info "初始化目录结构..."
    mkdir -p /var/lib/mysql /var/run/mysqld /var/log/mysql \
             /var/lib/proxysql /var/run/proxysql /var/log/proxysql \
             /var/log/supervisor /var/run/supervisor \
             /var/run/blueshield-l3 /var/log/blueshield-l3 \
             /var/lib/mysql-files /docker-entrypoint-initdb.d

    chown -R mysql:mysql /var/lib/mysql /var/run/mysqld /var/log/mysql /var/lib/mysql-files
    chown -R proxysql:proxysql /var/lib/proxysql /var/run/proxysql /var/log/proxysql 2>/dev/null || true
    chmod 755 /var/run/mysqld /var/run/proxysql /var/run/supervisor
    chmod 750 /var/lib/mysql /var/lib/proxysql
    chmod 777 /var/run/blueshield-l3

    log_audit_json "INFO" "DIRECTORIES_INITIALIZED" "{\"paths\":[\"/var/lib/mysql\",\"/var/lib/proxysql\",\"/var/log/mysql\",\"/var/log/proxysql\"]}"
}

# ============================================================================
# 2. 初始化 MySQL 数据目录（首次启动）
# ============================================================================
init_mysql_data() {
    if [ -f "${INIT_COMPLETED_FILE}" ]; then
        log_info "MySQL 已初始化，跳过数据目录初始化"
        return 0
    fi

    if [ "$(ls -A /var/lib/mysql 2>/dev/null | wc -l)" -gt 0 ]; then
        log_info "MySQL 数据目录非空，跳过系统库初始化（业务库由 init.sql 负责创建）"
        return 0
    fi

    log_info "首次启动，初始化 MySQL 数据目录..."
    mysqld --initialize-insecure --user=mysql --datadir=/var/lib/mysql --basedir=/usr 2>/dev/null

    log_info "MySQL 数据目录初始化完成"
}

# ============================================================================
# 3. 启动 MySQL（临时，用于初始化）
# ============================================================================
start_mysql_temp() {
    log_info "临时启动 MySQL 用于初始化..."
    mysqld --user=mysql --datadir=/var/lib/mysql --socket=/var/run/mysqld/mysqld.sock --port=3306 --bind-address=127.0.0.1 --skip-networking=0 &
    local mysql_pid=$!
    echo "${mysql_pid}" > /var/run/mysqld/mysqld_temp.pid

    # 等待 MySQL 就绪
    local retries=0
    while [ ${retries} -lt 60 ]; do
        if mysqladmin ping -uroot --socket=/var/run/mysqld/mysqld.sock --silent 2>/dev/null; then
            log_info "MySQL 临时实例已就绪 (PID: ${mysql_pid})"
            return 0
        fi
        retries=$((retries + 1))
        sleep 1
    done

    log_error "MySQL 临时实例启动超时"
    return 1
}

# ============================================================================
# 4. 执行数据库初始化脚本
# ============================================================================
run_init_scripts() {
    if [ -f "${INIT_COMPLETED_FILE}" ]; then
        log_info "数据库已初始化，跳过 init 脚本"
        return 0
    fi

    log_info "执行数据库初始化脚本..."

    # 设置 root 密码
    mysql -uroot --socket=/var/run/mysqld/mysqld.sock -e "ALTER USER 'root'@'localhost' IDENTIFIED BY '${MYSQL_ROOT_PASSWORD}'; FLUSH PRIVILEGES;" 2>/dev/null

    # 执行 init.sql
    if [ -f /docker-entrypoint-initdb.d/init.sql ]; then
        log_info "执行 init.sql..."
        mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" --socket=/var/run/mysqld/mysqld.sock < /docker-entrypoint-initdb.d/init.sql 2>/dev/null
        log_info "init.sql 执行完成"
    fi

    # 执行 security-setup.sql
    if [ -f /docker-entrypoint-initdb.d/security-setup.sql ]; then
        log_info "执行 security-setup.sql..."
        mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" --socket=/var/run/mysqld/mysqld.sock < /docker-entrypoint-initdb.d/security-setup.sql 2>/dev/null
        log_info "security-setup.sql 执行完成"
    fi

    # 标记初始化完成
    touch "${INIT_COMPLETED_FILE}"
    log_audit_json "INFO" "DATABASE_INITIALIZED" "{\"database\":\"${MYSQL_DATABASE}\",\"business_user\":\"${MYSQL_USER}\"}"
}

# ============================================================================
# 5. 停止临时 MySQL 实例
# ============================================================================
stop_mysql_temp() {
    if [ -f /var/run/mysqld/mysqld_temp.pid ]; then
        local pid
        pid=$(cat /var/run/mysqld/mysqld_temp.pid)
        log_info "停止临时 MySQL 实例 (PID: ${pid})..."
        mysqladmin -uroot -p"${MYSQL_ROOT_PASSWORD}" --socket=/var/run/mysqld/mysqld.sock shutdown 2>/dev/null || kill "${pid}" 2>/dev/null || true
        sleep 3
        rm -f /var/run/mysqld/mysqld_temp.pid
        log_info "临时 MySQL 实例已停止"
    fi
}

# ============================================================================
# 6. 配置 ProxySQL 配置文件（环境变量替换）
# ============================================================================
configure_proxysql() {
    log_info "配置 ProxySQL..."

    # ProxySQL 配置已通过 Dockerfile 复制，此处可根据环境变量动态调整
    # 主要配置在 proxysql.cnf 中已完成

    log_audit_json "INFO" "PROXYSQL_CONFIGURED" "{\"mysql_port\":${PROXYSQL_MYSQL_PORT},\"admin_port\":${PROXYSQL_ADMIN_PORT}}"
}

# ============================================================================
# 7. 启动 Supervisor（管理 MySQL + ProxySQL + 审计 + 熔断）
# ============================================================================
start_supervisor() {
    log_info "启动 Supervisor 进程管理器..."
    log_info "管理的服务: mysql, proxysql, audit-logger, fuse-monitor"

    # 确保 supervisor 目录存在
    mkdir -p /var/log/supervisor /var/run/supervisor

    # 启动 supervisord
    exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf -n
}

# ============================================================================
# 8. 后台等待 ProxySQL 就绪并执行初始化
# ============================================================================
run_proxysql_init_background() {
    # 后台运行，等待 ProxySQL 就绪后初始化
    (
        sleep 15
        log_info "后台执行 ProxySQL 初始化..."
        if /usr/local/bin/proxysql-init.sh 2>/dev/null; then
            log_info "ProxySQL 初始化完成"
        else
            log_warn "ProxySQL 初始化失败，将在下次启动时重试"
        fi
    ) &
}

# ============================================================================
# 主函数
# ============================================================================
main() {
    echo ""
    echo "============================================================"
    echo "  望哨 L3 Data Forbidden Zone - 容器启动"
    echo "============================================================"
    echo ""

    log_audit_json "INFO" "CONTAINER_START" "{\"version\":\"1.0.0\",\"mysql_port\":${MYSQL_PORT},\"proxysql_mysql_port\":${PROXYSQL_MYSQL_PORT},\"proxysql_admin_port\":${PROXYSQL_ADMIN_PORT}}"

    # 1. 初始化目录
    init_directories

    # 2. 初始化 MySQL 数据目录
    init_mysql_data

    # 3. 启动临时 MySQL
    start_mysql_temp

    # 4. 执行初始化脚本
    run_init_scripts

    # 5. 停止临时 MySQL
    stop_mysql_temp

    # 6. 配置 ProxySQL
    configure_proxysql

    # 7. 输出启动信息
    echo ""
    echo "============================================================"
    echo "  服务启动信息"
    echo "============================================================"
    echo "  MySQL 端口: ${MYSQL_PORT} (仅本地 127.0.0.1)"
    echo "  ProxySQL MySQL 端口: ${PROXYSQL_MYSQL_PORT} (业务接入)"
    echo "  ProxySQL Admin 端口: ${PROXYSQL_ADMIN_PORT} (管理接口)"
    echo "  业务数据库: ${MYSQL_DATABASE}"
    echo "  业务账号: ${MYSQL_USER} (仅 SELECT)"
    echo "  白名单模式: ${WHITELIST_MODE}"
    echo "  限流阈值: ${RATE_LIMIT_PER_MINUTE} 次/分钟/账号"
    echo "  大结果集阈值: ${MAX_RESULT_ROWS} 行"
    echo "  批量导出阈值: ${BULK_EXPORT_THRESHOLD} 行"
    echo "  账号锁定时长: ${ACCOUNT_LOCK_DURATION} 秒"
    echo "  安全组件: SQL注入防护 + 数据脱敏 + 操作审计 + 异常熔断"
    echo "============================================================"
    echo ""

    # 8. 后台执行 ProxySQL 初始化
    run_proxysql_init_background

    # 9. 启动 Supervisor（前台运行，PID 1）
    start_supervisor
}

main "$@"
