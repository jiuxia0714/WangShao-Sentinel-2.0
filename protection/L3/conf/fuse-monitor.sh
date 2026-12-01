#!/bin/bash
# fuse-monitor.sh
# 望哨系统 L3 数据禁区层 - 异常熔断监控脚本
# 功能：单账号限流、大结果集告警、批量导出/拖库检测、自动锁账号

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

# 熔断阈值
RATE_LIMIT_PER_MINUTE="${RATE_LIMIT_PER_MINUTE:-100}"
MAX_RESULT_ROWS="${MAX_RESULT_ROWS:-1000}"
BULK_EXPORT_THRESHOLD="${BULK_EXPORT_THRESHOLD:-5000}"
ACCOUNT_LOCK_DURATION="${ACCOUNT_LOCK_DURATION:-300}"
MONITOR_INTERVAL="${MONITOR_INTERVAL:-10}"
DAEMON_MODE="${DAEMON_MODE:-false}"

# 状态文件
STATE_DIR="${STATE_DIR:-/var/run/blueshield-l3}"
RATE_STATE_FILE="${STATE_DIR}/rate_state.json"
LOCK_STATE_FILE="${STATE_DIR}/lock_state.json"

# ============================================================================
# 日志函数
# ============================================================================
log_alert() {
    local level="$1"
    local event_type="$2"
    local account="$3"
    local detail="$4"
    local timestamp
    timestamp=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')
    echo "{\"time\":\"${timestamp}\",\"level\":\"${level}\",\"event_type\":\"${event_type}\",\"source\":\"blueshield-l3-fuse\",\"account\":\"${account}\",\"detail\":${detail}}"
}

log_info() {
    echo "[望哨-L3][Fuse-Monitor][INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_warn() {
    echo "[望哨-L3][Fuse-Monitor][WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

# ============================================================================
# 执行 ProxySQL admin 查询
# ============================================================================
proxysql_admin() {
    mysql -h 127.0.0.1 -P "${PROXYSQL_ADMIN_PORT}" -u"${PROXYSQL_ADMIN_USER}" -p"${PROXYSQL_ADMIN_PASSWORD}" -e "$1" 2>/dev/null
}

# ============================================================================
# 执行 MySQL 查询
# ============================================================================
mysql_query() {
    mysql -h"${MYSQL_HOST}" -P"${MYSQL_PORT}" -uroot -p"${MYSQL_ROOT_PASSWORD}" -N -e "$1" 2>/dev/null
}

# ============================================================================
# 初始化状态目录
# ============================================================================
init_state() {
    mkdir -p "${STATE_DIR}"
    if [ ! -f "${RATE_STATE_FILE}" ]; then
        echo '{}' > "${RATE_STATE_FILE}"
    fi
    if [ ! -f "${LOCK_STATE_FILE}" ]; then
        echo '{}' > "${LOCK_STATE_FILE}"
    fi
}

# ============================================================================
# 检查账号限流
# ============================================================================
check_rate_limit() {
    local current_minute
    current_minute=$(date +'%Y-%m-%d %H:%M')

    # 从 ProxySQL stats 获取各账号查询计数
    local stats
    stats=$(proxysql_admin "SELECT username, COUNT(*) as cnt FROM stats_mysql_query_digest GROUP BY username;" 2>/dev/null | tail -n +2 || true)

    while IFS=$'\t' read -r username count; do
        [ -z "${username}" ] && continue
        [ "${username}" = "username" ] && continue

        # 读取当前分钟计数
        local current_count
        current_count=$(jq -r --arg u "${username}" --arg m "${current_minute}" '.[$u][$m] // 0' "${RATE_STATE_FILE}" 2>/dev/null)

        # 累加（简化：用ProxySQL的总计数差值）
        local new_count=$((current_count + 1))
        jq --arg u "${username}" --arg m "${current_minute}" --argjson c "${new_count}" '.[$u][$m] = $c' "${RATE_STATE_FILE}" > "${RATE_STATE_FILE}.tmp" 2>/dev/null && mv "${RATE_STATE_FILE}.tmp" "${RATE_STATE_FILE}"

        # 检查是否超过阈值
        if [ "${new_count}" -gt "${RATE_LIMIT_PER_MINUTE}" ]; then
            # 检查是否已锁定
            local locked_until
            locked_until=$(jq -r --arg u "${username}" '.[$u].locked_until // ""' "${LOCK_STATE_FILE}" 2>/dev/null)
            local now_ts
            now_ts=$(date +%s)

            if [ -z "${locked_until}" ] || [ "${now_ts}" -gt "${locked_until}" ]; then
                # 锁定账号
                local lock_until=$((now_ts + ACCOUNT_LOCK_DURATION))
                jq --arg u "${username}" --argjson t "${lock_until}" '.[$u].locked_until = $t | .[$u].reason = "rate_limit_exceeded" | .[$u].count = '"${new_count}"'' "${LOCK_STATE_FILE}" > "${LOCK_STATE_FILE}.tmp" 2>/dev/null && mv "${LOCK_STATE_FILE}.tmp" "${LOCK_STATE_FILE}"

                # 在 ProxySQL 中禁用用户
                proxysql_admin "UPDATE mysql_users SET active=0 WHERE username='${username}';" 2>/dev/null
                proxysql_admin "LOAD MYSQL USERS TO RUNTIME;" 2>/dev/null

                log_alert "CRITICAL" "RATE_LIMIT_EXCEEDED" "${username}" \
                    "{\"count\":${new_count},\"threshold\":${RATE_LIMIT_PER_MINUTE},\"lock_duration_sec\":${ACCOUNT_LOCK_DURATION},\"action\":\"account_locked\"}"

                # 断开该用户的所有连接
                local conn_ids
                conn_ids=$(proxysql_admin "SELECT id FROM stats_mysql_processlist WHERE user='${username}';" 2>/dev/null | tail -n +2 || true)
                for cid in ${conn_ids}; do
                    proxysql_admin "KILL CONNECTION ${cid};" 2>/dev/null
                done
            fi
        fi
    done <<< "${stats}"
}

# ============================================================================
# 检查大结果集查询
# ============================================================================
check_large_result() {
    # 从 ProxySQL stats 获取查询结果行数
    local large_queries
    large_queries=$(proxysql_admin "SELECT username, digest_text, count_star, sum_rows_sent FROM stats_mysql_query_digest WHERE sum_rows_sent > ${MAX_RESULT_ROWS} ORDER BY sum_rows_sent DESC LIMIT 20;" 2>/dev/null | tail -n +2 || true)

    while IFS=$'\t' read -r username digest count rows_sent; do
        [ -z "${username}" ] && continue
        [ "${username}" = "username" ] && continue

        local avg_rows=$((rows_sent / count > 0 ? rows_sent / count : rows_sent))

        if [ "${avg_rows}" -gt "${MAX_RESULT_ROWS}" ]; then
            log_alert "HIGH" "LARGE_RESULT_SET" "${username}" \
                "{\"avg_rows\":${avg_rows},\"threshold\":${MAX_RESULT_ROWS},\"total_queries\":${count},\"total_rows\":${rows_sent},\"digest\":\"${digest}\",\"action\":\"alert_only\"}"
        fi

        # 检测超大结果（可能是拖库）
        if [ "${rows_sent}" -gt "${BULK_EXPORT_THRESHOLD}" ]; then
            log_alert "CRITICAL" "DATA_EXFILTRATION_SUSPECTED" "${username}" \
                "{\"total_rows\":${rows_sent},\"threshold\":${BULK_EXPORT_THRESHOLD},\"digest\":\"${digest}\",\"action\":\"investigate\"}"
        fi
    done <<< "${large_queries}"
}

# ============================================================================
# 检测批量导出/拖库行为
# ============================================================================
check_bulk_export() {
    # 检测包含 INTO OUTFILE / INTO DUMPFILE / LOAD DATA 的查询
    local export_queries
    export_queries=$(proxysql_admin "SELECT username, digest_text, count_star FROM stats_mysql_query_digest WHERE digest_text LIKE '%INTO OUTFILE%' OR digest_text LIKE '%INTO DUMPFILE%' OR digest_text LIKE '%LOAD DATA%' OR digest_text LIKE '%SELECT * FROM%' LIMIT 20;" 2>/dev/null | tail -n +2 || true)

    while IFS=$'\t' read -r username digest count; do
        [ -z "${username}" ] && continue
        [ "${username}" = "username" ] && continue

        log_alert "CRITICAL" "BULK_EXPORT_DETECTED" "${username}" \
            "{\"count\":${count},\"digest\":\"${digest}\",\"action\":\"kill_connection_and_lock\"}"

        # 立即断开连接并锁定账号
        local conn_ids
        conn_ids=$(proxysql_admin "SELECT id FROM stats_mysql_processlist WHERE user='${username}';" 2>/dev/null | tail -n +2 || true)
        for cid in ${conn_ids}; do
            proxysql_admin "KILL CONNECTION ${cid};" 2>/dev/null
        done

        # 锁定账号
        local now_ts lock_until
        now_ts=$(date +%s)
        lock_until=$((now_ts + ACCOUNT_LOCK_DURATION))
        jq --arg u "${username}" --argjson t "${lock_until}" '.[$u].locked_until = $t | .[$u].reason = "bulk_export_detected"' "${LOCK_STATE_FILE}" > "${LOCK_STATE_FILE}.tmp" 2>/dev/null && mv "${LOCK_STATE_FILE}.tmp" "${LOCK_STATE_FILE}"

        proxysql_admin "UPDATE mysql_users SET active=0 WHERE username='${username}';" 2>/dev/null
        proxysql_admin "LOAD MYSQL USERS TO RUNTIME;" 2>/dev/null
    done <<< "${export_queries}"
}

# ============================================================================
# 检查并解锁过期账号
# ============================================================================
check_unlock_accounts() {
    local now_ts
    now_ts=$(date +%s)

    local locked_accounts
    locked_accounts=$(jq -r 'to_entries[] | select(.value.locked_until != null) | .key' "${LOCK_STATE_FILE}" 2>/dev/null || true)

    for account in ${locked_accounts}; do
        local locked_until
        locked_until=$(jq -r --arg u "${account}" '.[$u].locked_until' "${LOCK_STATE_FILE}" 2>/dev/null)

        if [ "${now_ts}" -gt "${locked_until}" ]; then
            # 解锁账号
            proxysql_admin "UPDATE mysql_users SET active=1 WHERE username='${account}';" 2>/dev/null
            proxysql_admin "LOAD MYSQL USERS TO RUNTIME;" 2>/dev/null

            jq --arg u "${account}" 'del(.[$u])' "${LOCK_STATE_FILE}" > "${LOCK_STATE_FILE}.tmp" 2>/dev/null && mv "${LOCK_STATE_FILE}.tmp" "${LOCK_STATE_FILE}"

            log_alert "INFO" "ACCOUNT_UNLOCKED" "${account}" \
                "{\"reason\":\"lock_expired\",\"lock_duration_sec\":${ACCOUNT_LOCK_DURATION}}"
        fi
    done
}

# ============================================================================
# 清理过期的限流状态
# ============================================================================
cleanup_rate_state() {
    local current_minute
    current_minute=$(date +'%Y-%m-%d %H:%M')
    local prev_minute
    prev_minute=$(date -d '5 minutes ago' +'%Y-%m-%d %H:%M' 2>/dev/null || date -v-5M +'%Y-%m-%d %H:%M' 2>/dev/null || echo "")

    if [ -n "${prev_minute}" ]; then
        # 保留最近5分钟的数据
        jq 'with_entries(.value |= with_entries(select(.key >= "'"${prev_minute}"'")))' "${RATE_STATE_FILE}" > "${RATE_STATE_FILE}.tmp" 2>/dev/null && mv "${RATE_STATE_FILE}.tmp" "${RATE_STATE_FILE}"
    fi
}

# ============================================================================
# 执行一次完整检查
# ============================================================================
run_checks() {
    check_rate_limit
    check_large_result
    check_bulk_export
    check_unlock_accounts
    cleanup_rate_state
}

# ============================================================================
# 主函数
# ============================================================================
main() {
    init_state

    # 解析命令行参数
    local mode="once"
    while [ $# -gt 0 ]; do
        case "$1" in
            --daemon)
                mode="daemon"
                shift
                ;;
            --check-rate-limit)
                check_rate_limit
                exit 0
                ;;
            --check-large-result)
                check_large_result
                exit 0
                ;;
            --check-data-exfiltration)
                check_bulk_export
                exit 0
                ;;
            *)
                shift
                ;;
        esac
    done

    if [ "${mode}" = "daemon" ]; then
        log_info "熔断监控守护进程启动，检查间隔: ${MONITOR_INTERVAL}秒"
        log_info "限流阈值: ${RATE_LIMIT_PER_MINUTE}次/分钟/账号"
        log_info "大结果集阈值: ${MAX_RESULT_ROWS}行"
        log_info "批量导出阈值: ${BULK_EXPORT_THRESHOLD}行"
        log_info "账号锁定时长: ${ACCOUNT_LOCK_DURATION}秒"

        while true; do
            run_checks
            sleep "${MONITOR_INTERVAL}"
        done
    else
        run_checks
    fi
}

main "$@"
