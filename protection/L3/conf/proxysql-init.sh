#!/bin/bash
# proxysql-init.sh
# 望哨系统 L3 数据禁区层 - ProxySQL 初始化脚本
# 等待MySQL启动，加载查询规则，配置运行时参数

set -uo pipefail

# ============================================================================
# 环境变量
# ============================================================================
PROXYSQL_ADMIN_USER="${PROXYSQL_ADMIN_USER:-admin}"
PROXYSQL_ADMIN_PASSWORD="${PROXYSQL_ADMIN_PASSWORD:-Blueshield@Admin2024}"
PROXYSQL_ADMIN_PORT="${PROXYSQL_ADMIN_PORT:-6032}"
MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-Blueshield@Root2024}"
WHITELIST_MODE="${WHITELIST_MODE:-false}"
MASK_RULES_FILE="${MASK_RULES_FILE:-/etc/blueshield/mask-rules.conf}"
INJECTION_RULES_FILE="${INJECTION_RULES_FILE:-/etc/blueshield/sql-injection-rules.txt}"
WHITELIST_FILE="${WHITELIST_FILE:-/etc/blueshield/sql-whitelist.txt}"

# ============================================================================
# 日志函数
# ============================================================================
log_info() {
    echo "[望哨-L3][ProxySQL-Init][INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"
}

log_warn() {
    echo "[望哨-L3][ProxySQL-Init][WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_error() {
    echo "[望哨-L3][ProxySQL-Init][ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

# ============================================================================
# 执行 ProxySQL admin 查询
# ============================================================================
proxysql_admin() {
    local sql="$1"
    mysql -h 127.0.0.1 -P "${PROXYSQL_ADMIN_PORT}" -u"${PROXYSQL_ADMIN_USER}" -p"${PROXYSQL_ADMIN_PASSWORD}" -e "${sql}" 2>/dev/null
}

# ============================================================================
# 等待 ProxySQL admin 接口就绪
# ============================================================================
wait_for_proxysql() {
    log_info "等待 ProxySQL admin 接口就绪..."
    local retries=0
    local max_retries=60
    while [ ${retries} -lt ${max_retries} ]; do
        if proxysql_admin "SELECT 1" >/dev/null 2>&1; then
            log_info "ProxySQL admin 接口已就绪"
            return 0
        fi
        retries=$((retries + 1))
        sleep 1
    done
    log_error "ProxySQL admin 接口超时未就绪"
    return 1
}

# ============================================================================
# 等待 MySQL 就绪
# ============================================================================
wait_for_mysql() {
    log_info "等待 MySQL 就绪..."
    local retries=0
    local max_retries=120
    while [ ${retries} -lt ${max_retries} ]; do
        if mysqladmin ping -h"${MYSQL_HOST}" -P"${MYSQL_PORT}" -uroot -p"${MYSQL_ROOT_PASSWORD}" --silent 2>/dev/null; then
            log_info "MySQL 已就绪"
            return 0
        fi
        retries=$((retries + 1))
        sleep 1
    done
    log_error "MySQL 超时未就绪"
    return 1
}

# ============================================================================
# 加载 SQL 注入检测规则到 ProxySQL
# ============================================================================
load_injection_rules() {
    log_info "加载 SQL 注入检测规则..."
    if [ ! -f "${INJECTION_RULES_FILE}" ]; then
        log_warn "SQL 注入规则文件不存在: ${INJECTION_RULES_FILE}"
        return 0
    fi

    local rule_id=1000
    local count=0
    while IFS= read -r line; do
        # 跳过注释和空行
        [[ "${line}" =~ ^[[:space:]]*# ]] && continue
        [[ -z "${line// }" ]] && continue

        # 转义单引号
        local escaped_pattern="${line//\'/\'\'}"
        local error_msg="望哨 Security: SQL injection detected - pattern matched"

        proxysql_admin "INSERT INTO mysql_query_rules (rule_id, active, username, match_pattern, error_msg, destination_hostgroup, apply, log, comment) VALUES (${rule_id}, 1, 'blueshield_app', '${escaped_pattern}', '${error_msg}', 10, 1, 1, 'SQL injection rule from file');" 2>/dev/null
        rule_id=$((rule_id + 1))
        count=$((count + 1))
    done < "${INJECTION_RULES_FILE}"

    log_info "已加载 ${count} 条 SQL 注入检测规则"
}

# ============================================================================
# 加载脱敏规则
# ============================================================================
load_mask_rules() {
    log_info "加载数据脱敏规则..."
    # 脱敏规则已在 proxysql.cnf 中配置（rule_id 301-306）
    # 此处可根据 mask-rules.conf 动态添加自定义规则
    log_info "脱敏规则已在主配置中加载（rule_id 301-306）"
}

# ============================================================================
# 启用/禁用白名单模式
# ============================================================================
configure_whitelist_mode() {
    if [ "${WHITELIST_MODE}" = "true" ]; then
        log_info "启用 SQL 白名单模式..."
        # 启用规则900（拒绝所有非白名单SQL）
        proxysql_admin "UPDATE mysql_query_rules SET active=1 WHERE rule_id=900;" 2>/dev/null

        # 加载白名单规则
        if [ -f "${WHITELIST_FILE}" ]; then
            local rule_id=901
            local count=0
            while IFS= read -r line; do
                [[ "${line}" =~ ^[[:space:]]*# ]] && continue
                [[ -z "${line// }" ]] && continue
                local escaped_pattern="${line//\'/\'\'}"
                proxysql_admin "INSERT INTO mysql_query_rules (rule_id, active, username, match_pattern, destination_hostgroup, apply, log, comment) VALUES (${rule_id}, 1, 'blueshield_app', '${escaped_pattern}', 10, 1, 0, 'Whitelist rule');" 2>/dev/null
                rule_id=$((rule_id + 1))
                count=$((count + 1))
            done < "${WHITELIST_FILE}"
            log_info "已加载 ${count} 条白名单规则"
        fi
    else
        log_info "白名单模式未启用（WHITELIST_MODE=false）"
        proxysql_admin "UPDATE mysql_query_rules SET active=0 WHERE rule_id=900;" 2>/dev/null
    fi
}

# ============================================================================
# 配置 ProxySQL 全局变量
# ============================================================================
configure_global_variables() {
    log_info "配置 ProxySQL 全局变量..."

    # 查询超时 30 秒
    proxysql_admin "UPDATE global_variables SET variable_value='30000' WHERE variable_name='mysql-query_timeout';" 2>/dev/null

    # 最大连接数
    proxysql_admin "UPDATE global_variables SET variable_value='2048' WHERE variable_name='mysql-max_connections';" 2>/dev/null

    # 启用查询摘要
    proxysql_admin "UPDATE global_variables SET variable_value='true' WHERE variable_name='mysql-query_digests';" 2>/dev/null

    log_info "全局变量配置完成"
}

# ============================================================================
# 保存配置到磁盘并加载到运行时
# ============================================================================
save_and_load() {
    log_info "保存 ProxySQL 配置到磁盘..."
    proxysql_admin "SAVE MYSQL QUERY RULES TO DISK;" 2>/dev/null
    proxysql_admin "SAVE MYSQL USERS TO DISK;" 2>/dev/null
    proxysql_admin "SAVE MYSQL SERVERS TO DISK;" 2>/dev/null
    proxysql_admin "SAVE MYSQL VARIABLES TO DISK;" 2>/dev/null

    log_info "加载配置到运行时..."
    # 双保险：确保所有用户处于激活状态（避免启动加载后个别用户 active=0 导致 Access denied）
    proxysql_admin "UPDATE mysql_users SET active=1;" 2>/dev/null
    proxysql_admin "LOAD MYSQL QUERY RULES TO RUNTIME;" 2>/dev/null
    proxysql_admin "LOAD MYSQL USERS TO RUNTIME;" 2>/dev/null
    proxysql_admin "LOAD MYSQL SERVERS TO RUNTIME;" 2>/dev/null
    proxysql_admin "LOAD MYSQL VARIABLES TO RUNTIME;" 2>/dev/null

    log_info "ProxySQL 配置已生效"
}

# ============================================================================
# 验证配置
# ============================================================================
verify_configuration() {
    log_info "验证 ProxySQL 配置..."

    local user_count
    user_count=$(proxysql_admin "SELECT COUNT(*) FROM mysql_users WHERE active=1;" 2>/dev/null | tail -1)
    log_info "活跃用户数: ${user_count}"

    local rule_count
    rule_count=$(proxysql_admin "SELECT COUNT(*) FROM mysql_query_rules WHERE active=1;" 2>/dev/null | tail -1)
    log_info "活跃查询规则数: ${rule_count}"

    local server_count
    server_count=$(proxysql_admin "SELECT COUNT(*) FROM mysql_servers WHERE status='ONLINE';" 2>/dev/null | tail -1)
    log_info "在线后端服务器数: ${server_count}"

    log_info "ProxySQL 初始化验证完成"
}

# ============================================================================
# 主函数
# ============================================================================
main() {
    log_info "========================================"
    log_info "望哨 L3 ProxySQL 初始化开始"
    log_info "========================================"

    # 等待服务就绪
    wait_for_mysql || exit 1
    wait_for_proxysql || exit 1

    # 配置全局变量
    configure_global_variables

    # 加载安全规则
    load_injection_rules
    load_mask_rules
    configure_whitelist_mode

    # 保存并加载
    save_and_load

    # 验证
    verify_configuration

    log_info "========================================"
    log_info "望哨 L3 ProxySQL 初始化完成"
    log_info "========================================"
}

main "$@"
