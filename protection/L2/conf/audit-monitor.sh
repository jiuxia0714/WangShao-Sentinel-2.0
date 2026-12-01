#!/bin/bash
# audit-monitor.sh
# 望哨系统 L2 核心业务层 - 行为审计监控脚本
# 监控进程启动、文件操作、网络连接，异常行为实时告警到标准输出

set -uo pipefail

# ============================================================================
# 环境变量
# ============================================================================
AUDIT_INTERVAL="${AUDIT_INTERVAL:-2}"
FILE_WATCH_PATHS="${FILE_WATCH_PATHS:-/app /data /logs /tmp/app}"
NETWORK_CHECK_INTERVAL="${NETWORK_CHECK_INTERVAL:-5}"
PROCESS_CHECK_INTERVAL="${PROCESS_CHECK_INTERVAL:-1}"
ALERT_THROTTLE="${ALERT_THROTTLE:-10}"

# 告警计数（用于限速）
declare -A ALERT_COUNT
LAST_ALERT_RESET=0

# ============================================================================
# 日志函数
# ============================================================================
log_audit() {
    local level="$1"
    local event_type="$2"
    local detail="$3"
    local timestamp
    timestamp=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')
    echo "{\"time\":\"${timestamp}\",\"level\":\"${level}\",\"event_type\":\"${event_type}\",\"source\":\"blueshield-l2-audit\",\"detail\":${detail}}"
}

alert_throttled() {
    local key="$1"
    local now
    now=$(date +%s)

    # 每分钟重置计数
    if [ $((now - LAST_ALERT_RESET)) -ge 60 ]; then
        ALERT_COUNT=()
        LAST_ALERT_RESET=$now
    fi

    local count="${ALERT_COUNT[$key]:-0}"
    if [ "$count" -ge "$ALERT_THROTTLE" ]; then
        return 0
    fi
    ALERT_COUNT[$key]=$((count + 1))
    return 1
}

# ============================================================================
# 进程监控
# ============================================================================
monitor_processes() {
    local prev_ps=""
    local curr_ps=""

    while true; do
        curr_ps=$(ps -eo pid,ppid,user,comm,args --no-headers 2>/dev/null | sort)

        if [ -n "${prev_ps}" ]; then
            # 检测新启动的进程
            local new_procs
            new_procs=$(diff <(echo "${prev_ps}") <(echo "${curr_ps}") 2>/dev/null | grep '^>' || true)
            if [ -n "${new_procs}" ]; then
                while IFS= read -r line; do
                    local proc_info="${line#> }"
                    local pid ppid user comm args
                    pid=$(echo "${proc_info}" | awk '{print $1}')
                    ppid=$(echo "${proc_info}" | awk '{print $2}')
                    user=$(echo "${proc_info}" | awk '{print $3}')
                    comm=$(echo "${proc_info}" | awk '{print $4}')
                    args=$(echo "${proc_info}" | cut -d' ' -f5-)

                    # 排除监控脚本自身及其采样命令派生的瞬时子进程：ps 采样会经命令替换/
                    # 管道 fork 出继承本脚本命令行的子 shell（其 args 含 audit-monitor.sh，
                    # 会命中下方 /bin/、bash 可疑正则而每秒自我告警）。这些非外部行为，直接跳过，
                    # 既消除日志刷屏与无谓 fork 记录，也不影响对真实攻击进程的检测。
                    case "${args}" in
                        *audit-monitor.sh*) continue ;;
                    esac
                    case "${comm}" in
                        ps|sort|diff|awk|cut|sed|uniq|head|tail|cat|echo|sleep|grep) continue ;;
                    esac

                    # 检查是否为可疑进程
                    local is_suspicious="false"
                    local reason=""

                    case "${comm}" in
                        bash|sh|dash|zsh|ksh|csh|tcsh|fish|ash|busybox|hush|mksh|lksh|yash|posh|sash|es|rc|scsh|tclsh|wish|expect|perl|ruby|php|python|python3|node|nodejs|java|go)
                            # 这些是已知运行时，需要检查参数
                            ;;
                        nc|ncat|socat|telnet|ftp|curl|wget|ssh|scp|sftp)
                            is_suspicious="true"
                            reason="网络工具进程启动: ${comm}"
                            ;;
                        strace|ltrace|gdb|objdump|readelf|nm|ldd)
                            is_suspicious="true"
                            reason="调试/逆向工具进程启动: ${comm}"
                            ;;
                        mount|umount|fdisk|parted|mkfs|fsck|dd)
                            is_suspicious="true"
                            reason="磁盘/挂载工具进程启动: ${comm}"
                            ;;
                        iptables|ip6tables|ip|ifconfig|route|arp|ethtool)
                            is_suspicious="true"
                            reason="网络配置工具进程启动: ${comm}"
                            ;;
                        modprobe|insmod|rmmod|lsmod|depmod)
                            is_suspicious="true"
                            reason="内核模块操作进程启动: ${comm}"
                            ;;
                        chroot|unshare|nsenter|setns)
                            is_suspicious="true"
                            reason="命名空间/根目录切换进程启动: ${comm}"
                            ;;
                        crontab|at|batch|systemctl|service|init)
                            is_suspicious="true"
                            reason="计划任务/服务管理进程启动: ${comm}"
                            ;;
                        useradd|userdel|usermod|groupadd|groupdel|groupmod|passwd|chfn|chsh|newgrp|gpasswd|su|sudo)
                            is_suspicious="true"
                            reason="用户/权限管理进程启动: ${comm}"
                            ;;
                        *)
                            # 未知进程，记录但不告警
                            ;;
                    esac

                    # 检查命令行参数中的可疑内容
                    if echo "${args}" | grep -qiE '(bash|sh|/bin/|nc |ncat |socat |telnet |curl |wget |ssh |scp |sftp |python -c|perl -e|ruby -e|php -r|node -e|eval|exec|system|passthru|shell_exec|popen|proc_open|反引号|base64 -d|xxd -r|/dev/tcp|/dev/udp)'; then
                        is_suspicious="true"
                        reason="${reason:+${reason}; }命令行包含可疑内容"
                    fi

                    if [ "${is_suspicious}" = "true" ]; then
                        if ! alert_throttled "proc_${comm}"; then
                            log_audit "WARN" "PROCESS_SUSPICIOUS" \
                                "{\"pid\":${pid},\"ppid\":${ppid},\"user\":\"${user}\",\"comm\":\"${comm}\",\"args\":\"${args}\",\"reason\":\"${reason}\"}"
                        fi
                    else
                        log_audit "INFO" "PROCESS_START" \
                            "{\"pid\":${pid},\"ppid\":${ppid},\"user\":\"${user}\",\"comm\":\"${comm}\",\"args\":\"${args}\"}"
                    fi
                done <<< "${new_procs}"
            fi
        fi

        prev_ps="${curr_ps}"
        sleep "${PROCESS_CHECK_INTERVAL}"
    done
}

# ============================================================================
# 文件操作监控（inotify）
# ============================================================================
monitor_files() {
    if ! command -v inotifywait >/dev/null 2>&1; then
        log_audit "WARN" "FILE_MONITOR_DISABLED" "{\"reason\":\"inotifywait 未安装\"}"
        return
    fi

    local watch_paths=()
    for p in ${FILE_WATCH_PATHS}; do
        if [ -d "${p}" ]; then
            watch_paths+=("${p}")
        fi
    done

    if [ ${#watch_paths[@]} -eq 0 ]; then
        log_audit "WARN" "FILE_MONITOR_DISABLED" "{\"reason\":\"没有可监控的目录\"}"
        return
    fi

    log_audit "INFO" "FILE_MONITOR_START" "{\"paths\":[\"${watch_paths[*]// /\",\"}\"]}"

    inotifywait -m -r \
        --format '%w%f|%e|%T' \
        --timefmt '%Y-%m-%dT%H:%M:%S' \
        -e create,delete,modify,move,attrib,open,close_write \
        "${watch_paths[@]}" 2>/dev/null | while IFS='|' read -r filepath events timestamp; do
        local filename
        filename=$(basename "${filepath}")

        # 检测可疑文件操作
        local is_suspicious="false"
        local reason=""

        # 检测创建可执行文件
        if echo "${events}" | grep -q 'CREATE' && [ -f "${filepath}" ] && [ -x "${filepath}" ]; then
            is_suspicious="true"
            reason="创建了可执行文件"
        fi

        # 检测创建 shell 脚本
        if echo "${events}" | grep -q 'CREATE' && echo "${filename}" | grep -qiE '\.(sh|bash|zsh|ksh|csh|fish|py|pl|rb|php|js|ts)$'; then
            is_suspicious="true"
            reason="${reason:+${reason}; }创建了脚本文件: ${filename}"
        fi

        # 检测修改系统文件
        if echo "${filepath}" | grep -qE '^/(etc|usr|bin|sbin|lib|lib64|boot|root)/'; then
            is_suspicious="true"
            reason="${reason:+${reason}; }修改了系统目录文件"
        fi

        # 检测隐藏文件
        if echo "${filename}" | grep -q '^\.'; then
            is_suspicious="true"
            reason="${reason:+${reason}; }操作了隐藏文件"
        fi

        # 检测 .ssh / .gnupg 等敏感目录
        if echo "${filepath}" | grep -qE '/(\.ssh|\.gnupg|\.aws|\.docker|\.kube)/'; then
            is_suspicious="true"
            reason="${reason:+${reason}; }操作了敏感配置目录"
        fi

        if [ "${is_suspicious}" = "true" ]; then
            if ! alert_throttled "file_${filepath}"; then
                log_audit "WARN" "FILE_SUSPICIOUS" \
                    "{\"path\":\"${filepath}\",\"events\":\"${events}\",\"timestamp\":\"${timestamp}\",\"reason\":\"${reason}\"}"
            fi
        else
            log_audit "INFO" "FILE_OPERATION" \
                "{\"path\":\"${filepath}\",\"events\":\"${events}\",\"timestamp\":\"${timestamp}\"}"
        fi
    done
}

# ============================================================================
# 网络连接监控
# ============================================================================
monitor_network() {
    local prev_conns=""
    local curr_conns=""

    while true; do
        curr_conns=$(ss -tnp 2>/dev/null | tail -n +2 | awk '{print $1, $4, $5, $6}' | sort || true)

        if [ -n "${prev_conns}" ]; then
            local new_conns
            new_conns=$(diff <(echo "${prev_conns}") <(echo "${curr_conns}") 2>/dev/null | grep '^>' || true)
            if [ -n "${new_conns}" ]; then
                while IFS= read -r line; do
                    local conn_info="${line#> }"
                    local state local_addr remote_addr
                    state=$(echo "${conn_info}" | awk '{print $1}')
                    local_addr=$(echo "${conn_info}" | awk '{print $2}')
                    remote_addr=$(echo "${conn_info}" | awk '{print $3}')

                    # 只记录新建立的连接
                    if [ "${state}" = "ESTAB" ]; then
                        log_audit "INFO" "NETWORK_CONNECT" \
                            "{\"state\":\"${state}\",\"local\":\"${local_addr}\",\"remote\":\"${remote_addr}\"}"
                    fi
                done <<< "${new_conns}"
            fi
        fi

        prev_conns="${curr_conns}"
        sleep "${NETWORK_CHECK_INTERVAL}"
    done
}

# ============================================================================
# 系统资源监控
# ============================================================================
monitor_resources() {
    while true; do
        local cpu_usage mem_usage disk_usage
        cpu_usage=$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | cut -d'%' -f1 2>/dev/null || echo "0")
        mem_usage=$(free | grep Mem | awk '{printf "%.1f", $3/$2 * 100}' 2>/dev/null || echo "0")
        disk_usage=$(df /app | tail -1 | awk '{print $5}' | tr -d '%' 2>/dev/null || echo "0")

        # 资源过高告警
        if [ "$(echo "${cpu_usage} > 90" | bc -l 2>/dev/null || echo 0)" = "1" ]; then
            if ! alert_throttled "cpu_high"; then
                log_audit "WARN" "RESOURCE_HIGH" "{\"type\":\"cpu\",\"usage\":${cpu_usage},\"threshold\":90}"
            fi
        fi
        if [ "$(echo "${mem_usage} > 90" | bc -l 2>/dev/null || echo 0)" = "1" ]; then
            if ! alert_throttled "mem_high"; then
                log_audit "WARN" "RESOURCE_HIGH" "{\"type\":\"memory\",\"usage\":${mem_usage},\"threshold\":90}"
            fi
        fi
        if [ "${disk_usage}" -gt 90 ] 2>/dev/null; then
            if ! alert_throttled "disk_high"; then
                log_audit "WARN" "RESOURCE_HIGH" "{\"type\":\"disk\",\"usage\":${disk_usage},\"threshold\":90}"
            fi
        fi

        sleep 30
    done
}

# ============================================================================
# 主函数
# ============================================================================
main() {
    log_audit "INFO" "AUDIT_MONITOR_START" "{\"interval\":${AUDIT_INTERVAL},\"watch_paths\":\"${FILE_WATCH_PATHS}\"}"

    # 启动各监控线程
    monitor_processes &
    monitor_files &
    monitor_network &
    monitor_resources &

    # 等待所有子进程
    wait
}

main "$@"
