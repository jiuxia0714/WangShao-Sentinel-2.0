#!/bin/bash
# shell-guard.sh
# 望哨系统 L2 核心业务层 - Shell 进程防护脚本
# 检测到执行 bash/sh/cmd 等 shell 进程，立即终止并输出高危告警

set -uo pipefail

# ============================================================================
# 环境变量
# ============================================================================
GUARD_INTERVAL="${GUARD_INTERVAL:-1}"
SHELL_PATTERNS="${SHELL_PATTERNS:-bash sh dash zsh ksh csh tcsh fish ash busybox hush mksh lksh yash posh sash es rc scsh}"
SCRIPT_PATTERNS="${SCRIPT_PATTERNS:-python python3 perl ruby php node nodejs tclsh expect}"
KILL_SHELL="${KILL_SHELL:-true}"
ALERT_ONLY="${ALERT_ONLY:-false}"

# 告警计数限速
declare -A ALERT_COUNT
LAST_RESET=0

# ============================================================================
# 日志函数
# ============================================================================
log_alert() {
    local level="$1"
    local event_type="$2"
    local detail="$3"
    local timestamp
    timestamp=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')
    echo "{\"time\":\"${timestamp}\",\"level\":\"${level}\",\"event_type\":\"${event_type}\",\"source\":\"blueshield-l2-shell-guard\",\"detail\":${detail}}"
}

throttled() {
    local key="$1"
    local now
    now=$(date +%s)
    if [ $((now - LAST_RESET)) -ge 60 ]; then
        ALERT_COUNT=()
        LAST_RESET=$now
    fi
    local count="${ALERT_COUNT[$key]:-0}"
    if [ "$count" -ge 10 ]; then
        return 0
    fi
    ALERT_COUNT[$key]=$((count + 1))
    return 1
}

# ============================================================================
# 获取进程树信息
# ============================================================================
get_process_info() {
    local pid="$1"
    if [ ! -d "/proc/${pid}" ]; then
        return
    fi
    local ppid comm user cmdline cwd
    ppid=$(awk '/PPid/{print $2}' "/proc/${pid}/status" 2>/dev/null || echo "?")
    comm=$(cat "/proc/${pid}/comm" 2>/dev/null || echo "?")
    user=$(stat -c '%U' "/proc/${pid}" 2>/dev/null || echo "?")
    cmdline=$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || echo "?")
    cwd=$(readlink "/proc/${pid}/cwd" 2>/dev/null || echo "?")
    echo "${ppid}|${comm}|${user}|${cmdline}|${cwd}"
}

# ============================================================================
# 终止进程及其子进程
# ============================================================================
kill_process_tree() {
    local pid="$1"
    local signal="${2:-TERM}"

    # 获取所有子进程
    local children
    children=$(pgrep -P "${pid}" 2>/dev/null || true)
    for child in ${children}; do
        kill_process_tree "${child}" "${signal}"
    done

    # 终止当前进程
    kill -"${signal}" "${pid}" 2>/dev/null || true
    sleep 0.5

    # 如果还在，强制杀死
    if kill -0 "${pid}" 2>/dev/null; then
        kill -9 "${pid}" 2>/dev/null || true
    fi
}

# ============================================================================
# 检测可疑 shell 进程
# ============================================================================
detect_shell_processes() {
    local found=0

    # 获取所有进程
    local all_procs
    all_procs=$(ps -eo pid,comm --no-headers 2>/dev/null || true)

    while IFS= read -r line; do
        local pid comm
        pid=$(echo "${line}" | awk '{print $1}')
        comm=$(echo "${line}" | awk '{print $2}')

        # 跳过当前脚本自身和父进程
        if [ "${pid}" = "$$" ] || [ "${pid}" = "${PPID}" ]; then
            continue
        fi

        # 检查是否为 shell 进程
        local is_shell="false"
        for pattern in ${SHELL_PATTERNS}; do
            if [ "${comm}" = "${pattern}" ]; then
                is_shell="true"
                break
            fi
        done

        # 检查是否为脚本解释器（需要检查命令行参数是否包含 -c/-e 等执行模式）
        local is_script_exec="false"
        if [ "${is_shell}" = "false" ]; then
            for pattern in ${SCRIPT_PATTERNS}; do
                if [ "${comm}" = "${pattern}" ]; then
                    # 检查命令行是否包含 -c / -e / -r 等内联执行参数
                    local cmdline
                    cmdline=$(tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null || echo "")
                    if echo "${cmdline}" | grep -qE '(\s-[cer]\s|--eval|--command|--execute)'; then
                        is_script_exec="true"
                        break
                    fi
                fi
            done
        fi

        if [ "${is_shell}" = "true" ] || [ "${is_script_exec}" = "true" ]; then
            found=1
            local proc_info
            proc_info=$(get_process_info "${pid}")
            local ppid pcomm puser pcmdline pcwd
            IFS='|' read -r ppid pcomm puser pcmdline pcwd <<< "${proc_info}"

            local threat_type
            if [ "${is_shell}" = "true" ]; then
                threat_type="SHELL_PROCESS"
            else
                threat_type="INLINE_SCRIPT_EXEC"
            fi

            # 高危告警
            if ! throttled "shell_${comm}"; then
                log_alert "CRITICAL" "${threat_type}" \
                    "{\"pid\":${pid},\"ppid\":${ppid},\"comm\":\"${comm}\",\"user\":\"${puser}\",\"cmdline\":\"${pcmdline}\",\"cwd\":\"${pcwd}\",\"action\":\"detected\"}"
            fi

            # 终止进程
            if [ "${KILL_SHELL}" = "true" ] && [ "${ALERT_ONLY}" != "true" ]; then
                log_alert "CRITICAL" "PROCESS_TERMINATED" \
                    "{\"pid\":${pid},\"comm\":\"${comm}\",\"reason\":\"${threat_type}\",\"action\":\"killed\"}"
                kill_process_tree "${pid}" "TERM"
            fi
        fi
    done <<< "${all_procs}"

    return ${found}
}

# ============================================================================
# 检测反弹 shell 网络连接
# ============================================================================
detect_reverse_shell() {
    # 检查是否有进程连接到外部的可疑端口（如 4444, 5555, 8080, 9001 等常见反弹 shell 端口）
    local suspicious_ports="4444 5555 6666 7777 8888 9999 1234 31337 8080 8443 9001 1337 31337"

    local conns
    conns=$(ss -tnp 2>/dev/null | grep ESTAB || true)

    while IFS= read -r conn; do
        local remote_port pid comm
        remote_port=$(echo "${conn}" | awk '{print $5}' | rev | cut -d: -f1 | rev)
        pid=$(echo "${conn}" | grep -oP 'pid=\K[0-9]+' | head -1 || echo "")
        comm=$(echo "${conn}" | grep -oP 'comm="\K[^"]+' | head -1 || echo "")

        if [ -z "${pid}" ]; then
            continue
        fi

        for port in ${suspicious_ports}; do
            if [ "${remote_port}" = "${port}" ]; then
                if ! throttled "revshell_${pid}"; then
                    log_alert "CRITICAL" "REVERSE_SHELL_SUSPECTED" \
                        "{\"pid\":${pid},\"comm\":\"${comm}\",\"remote_port\":${remote_port},\"connection\":\"${conn}\",\"action\":\"detected\"}"
                fi

                if [ "${KILL_SHELL}" = "true" ]; then
                    kill_process_tree "${pid}" "TERM"
                    log_alert "CRITICAL" "PROCESS_TERMINATED" \
                        "{\"pid\":${pid},\"comm\":\"${comm}\",\"reason\":\"REVERSE_SHELL_SUSPECTED\",\"action\":\"killed\"}"
                fi
                break
            fi
        done
    done <<< "${conns}"
}

# ============================================================================
# 检测 /dev/tcp /dev/udp 访问（bash 反弹 shell 特征）
# ============================================================================
detect_dev_tcp_access() {
    # 检查进程是否打开了 /dev/tcp 或 /dev/udp
    local procs
    procs=$(ls /proc/ 2>/dev/null | grep -E '^[0-9]+$' || true)

    for pid in ${procs}; do
        if [ "${pid}" = "$$" ] || [ "${pid}" = "${PPID}" ]; then
            continue
        fi

        # 检查文件描述符
        local fds
        fds=$(ls -la "/proc/${pid}/fd" 2>/dev/null | grep -E '/dev/(tcp|udp)' || true)
        if [ -n "${fds}" ]; then
            local comm
            comm=$(cat "/proc/${pid}/comm" 2>/dev/null || echo "?")
            if ! throttled "devtcp_${pid}"; then
                log_alert "CRITICAL" "DEV_TCP_ACCESS" \
                    "{\"pid\":${pid},\"comm\":\"${comm}\",\"fds\":\"${fds}\",\"action\":\"detected\"}"
            fi
            if [ "${KILL_SHELL}" = "true" ]; then
                kill_process_tree "${pid}" "TERM"
            fi
        fi
    done
}

# ============================================================================
# 主循环
# ============================================================================
main() {
    log_alert "INFO" "SHELL_GUARD_START" \
        "{\"interval\":${GUARD_INTERVAL},\"shell_patterns\":\"${SHELL_PATTERNS}\",\"kill_shell\":${KILL_SHELL},\"alert_only\":${ALERT_ONLY}}"

    while true; do
        detect_shell_processes || true
        detect_reverse_shell || true
        detect_dev_tcp_access || true
        sleep "${GUARD_INTERVAL}"
    done
}

main "$@"
