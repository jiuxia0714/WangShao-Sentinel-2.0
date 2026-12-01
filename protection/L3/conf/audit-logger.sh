#!/bin/bash
# audit-logger.sh
# 望哨系统 L3 数据禁区层 - 审计日志输出脚本
# 将 MySQL 审计日志、通用查询日志、慢查询日志、ProxySQL 日志统一输出到标准输出
# JSON 格式，不可删除不可篡改

set -uo pipefail

# ============================================================================
# 环境变量
# ============================================================================
MYSQL_AUDIT_LOG="${MYSQL_AUDIT_LOG:-/var/log/mysql/audit.log}"
MYSQL_GENERAL_LOG="${MYSQL_GENERAL_LOG:-/var/log/mysql/general.log}"
MYSQL_SLOW_LOG="${MYSQL_SLOW_LOG:-/var/log/mysql/slow.log}"
MYSQL_ERROR_LOG="${MYSQL_ERROR_LOG:-/var/log/mysql/error.log}"
PROXYSQL_LOG="${PROXYSQL_LOG:-/var/log/proxysql/proxysql.log}"
AUDIT_OUTPUT_FORMAT="${AUDIT_OUTPUT_FORMAT:-json}"
LOG_POLL_INTERVAL="${LOG_POLL_INTERVAL:-1}"

# ============================================================================
# 日志输出函数
# ============================================================================
output_audit() {
    local level="$1"
    local source="$2"
    local event_type="$3"
    local account="$4"
    local sql_text="$5"
    local extra="$6"

    local timestamp
    timestamp=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')

    if [ "${AUDIT_OUTPUT_FORMAT}" = "json" ]; then
        # 转义 JSON 特殊字符
        local escaped_sql="${sql_text//\\/\\\\}"
        escaped_sql="${escaped_sql//\"/\\\"}"
        escaped_sql="${escaped_sql//$'\n'/\\n}"
        escaped_sql="${escaped_sql//$'\r'/\\r}"
        escaped_sql="${escaped_sql//$'\t'/\\t}"

        local escaped_extra="${extra//\\/\\\\}"
        escaped_extra="${escaped_extra//\"/\\\"}"

        echo "{\"time\":\"${timestamp}\",\"level\":\"${level}\",\"source\":\"${source}\",\"event_type\":\"${event_type}\",\"account\":\"${account}\",\"sql\":\"${escaped_sql}\",\"extra\":${escaped_extra:-\"{}\"}}"
    else
        echo "[${timestamp}] [${level}] [${source}] [${event_type}] account=${account} sql=${sql_text} extra=${extra}"
    fi
}

# ============================================================================
# 解析 MySQL 审计日志（JSON格式）
# ============================================================================
tail_mysql_audit() {
    if [ ! -f "${MYSQL_AUDIT_LOG}" ]; then
        return
    fi

    tail -F "${MYSQL_AUDIT_LOG}" 2>/dev/null | while IFS= read -r line; do
        # MySQL audit log 是 JSON 格式
        if [[ "${line}" =~ ^\{ ]]; then
            # 提取关键字段
            local event_class=$(echo "${line}" | jq -r '.audit_event.event_class // "unknown"' 2>/dev/null)
            local event_name=$(echo "${line}" | jq -r '.audit_event.event_name // "unknown"' 2>/dev/null)
            local account=$(echo "${line}" | jq -r '.audit_event.user // "unknown"' 2>/dev/null)
            local sql_text=$(echo "${line}" | jq -r '.audit_event.query // ""' 2>/dev/null)
            local status=$(echo "${line}" | jq -r '.audit_event.status // 0' 2>/dev/null)
            local connection_id=$(echo "${line}" | jq -r '.audit_event.connection_id // 0' 2>/dev/null)

            local level="INFO"
            local event_type="SQL_EXECUTION"

            # 判断事件类型和级别
            case "${event_class}" in
                "connection")
                    event_type="CONNECTION"
                    if [[ "${event_name}" == *"deny"* ]] || [[ "${event_name}" == *"fail"* ]]; then
                        level="WARN"
                        event_type="CONNECTION_FAILED"
                    fi
                    ;;
                "query")
                    event_type="QUERY"
                    if [ "${status}" != "0" ]; then
                        level="WARN"
                        event_type="QUERY_ERROR"
                    fi
                    # 检测高危SQL
                    if echo "${sql_text}" | grep -qiE '(DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|SHUTDOWN|KILL)'; then
                        level="HIGH"
                        event_type="DANGEROUS_SQL"
                    fi
                    # 检测SQL注入特征
                    if echo "${sql_text}" | grep -qiE '(UNION.*SELECT|OR\s+1=1|SLEEP\(|BENCHMARK\(|EXTRACTVALUE|UPDATEXML|INFORMATION_SCHEMA)'; then
                        level="CRITICAL"
                        event_type="SQL_INJECTION_SUSPECTED"
                    fi
                    # 检测批量导出
                    if echo "${sql_text}" | grep -qiE '(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD\s+DATA)'; then
                        level="CRITICAL"
                        event_type="BULK_EXPORT"
                    fi
                    ;;
                "table_access")
                    event_type="TABLE_ACCESS"
                    ;;
                *)
                    event_type="${event_class}_${event_name}"
                    ;;
            esac

            output_audit "${level}" "mysql_audit" "${event_type}" "${account}" "${sql_text}" "{\"status\":${status},\"connection_id\":${connection_id}}"
        fi
    done
}

# ============================================================================
# 解析 MySQL 通用查询日志
# ============================================================================
tail_mysql_general() {
    if [ ! -f "${MYSQL_GENERAL_LOG}" ]; then
        return
    fi

    tail -F "${MYSQL_GENERAL_LOG}" 2>/dev/null | while IFS= read -r line; do
        # 通用日志格式：Time Id Command Argument
        if [[ "${line}" =~ ^[0-9] ]]; then
            local account="unknown"
            local sql_text="${line}"
            output_audit "INFO" "mysql_general" "GENERAL_QUERY" "${account}" "${sql_text}" "{}"
        fi
    done
}

# ============================================================================
# 解析 MySQL 慢查询日志
# ============================================================================
tail_mysql_slow() {
    if [ ! -f "${MYSQL_SLOW_LOG}" ]; then
        return
    fi

    local current_query=""
    local query_time=""
    local lock_time=""
    local rows_sent=""
    local rows_examined=""
    local account="unknown"

    tail -F "${MYSQL_SLOW_LOG}" 2>/dev/null | while IFS= read -r line; do
        if [[ "${line}" =~ ^#\ Time: ]]; then
            # 新的慢查询开始
            if [ -n "${current_query}" ]; then
                output_audit "WARN" "mysql_slow" "SLOW_QUERY" "${account}" "${current_query}" \
                    "{\"query_time\":\"${query_time}\",\"lock_time\":\"${lock_time}\",\"rows_sent\":${rows_sent:-0},\"rows_examined\":${rows_examined:-0}}"
            fi
            current_query=""
            query_time=""
            lock_time=""
            rows_sent=""
            rows_examined=""
        elif [[ "${line}" =~ ^#\ User@Host: ]]; then
            account=$(echo "${line}" | grep -oP '\[\K[^\]]+' | head -1)
        elif [[ "${line}" =~ ^#\ Query_time: ]]; then
            query_time=$(echo "${line}" | grep -oP 'Query_time:\s*\K[0-9.]+')
            lock_time=$(echo "${line}" | grep -oP 'Lock_time:\s*\K[0-9.]+')
            rows_sent=$(echo "${line}" | grep -oP 'Rows_sent:\s*\K[0-9]+')
            rows_examined=$(echo "${line}" | grep -oP 'Rows_examined:\s*\K[0-9]+')
        elif [[ "${line}" =~ ^[A-Z] ]]; then
            current_query="${current_query} ${line}"
        fi
    done
}

# ============================================================================
# 解析 ProxySQL 日志
# ============================================================================
tail_proxysql() {
    if [ ! -f "${PROXYSQL_LOG}" ]; then
        return
    fi

    tail -F "${PROXYSQL_LOG}" 2>/dev/null | while IFS= read -r line; do
        local level="INFO"
        local event_type="PROXYSQL_EVENT"

        if echo "${line}" | grep -qi 'error'; then
            level="ERROR"
            event_type="PROXYSQL_ERROR"
        elif echo "${line}" | grep -qi 'warn'; then
            level="WARN"
            event_type="PROXYSQL_WARN"
        elif echo "${line}" | grep -qi 'blocked\|denied\|rejected'; then
            level="HIGH"
            event_type="PROXYSQL_BLOCKED"
        fi

        output_audit "${level}" "proxysql" "${event_type}" "system" "${line}" "{}"
    done
}

# ============================================================================
# 解析 MySQL 错误日志
# ============================================================================
tail_mysql_error() {
    if [ ! -f "${MYSQL_ERROR_LOG}" ]; then
        return
    fi

    tail -F "${MYSQL_ERROR_LOG}" 2>/dev/null | while IFS= read -r line; do
        local level="ERROR"
        local event_type="MYSQL_ERROR"

        if echo "${line}" | grep -qi 'warning'; then
            level="WARN"
            event_type="MYSQL_WARNING"
        elif echo "${line}" | grep -qi 'note'; then
            level="INFO"
            event_type="MYSQL_NOTE"
        fi

        output_audit "${level}" "mysql_error" "${event_type}" "system" "${line}" "{}"
    done
}

# ============================================================================
# 主函数
# ============================================================================
main() {
    echo "[望哨-L3][Audit-Logger] 审计日志输出服务启动，格式: ${AUDIT_OUTPUT_FORMAT}" >&2

    # 启动所有日志跟踪（后台并行）
    tail_mysql_audit &
    tail_mysql_general &
    tail_mysql_slow &
    tail_proxysql &
    tail_mysql_error &

    # 等待所有子进程
    wait
}

# 一次性任务模式：ProxySQL scheduler 会周期性以 --flush-audit-log 调用本脚本。
# tail -F 本身就是实时流式输出、无缓冲需要定时 flush，因此识别到该参数后立即退出，
# 绝不能进入下方 main 的常驻 tail 循环，否则每 30 秒泄漏一个常驻进程，最终耗尽 PID。
case "${1:-}" in
    --flush-audit-log|--flush)
        exit 0
        ;;
esac

main "$@"
