#!/bin/bash
# docker-entrypoint.sh
# 望哨系统 L2 核心业务层 - 容器启动脚本
# 自动加载安全规则，设置资源限制，启动审计监控，以低权限用户运行业务进程

set -euo pipefail

# ============================================================================
# 环境变量默认值
# ============================================================================
APP_START_CMD="${APP_START_CMD:-}"
APP_WORKDIR="${APP_WORKDIR:-/app}"
APP_USER="${APP_USER:-appuser}"
APP_GROUP="${APP_GROUP:-appuser}"

# 资源限制
CPU_LIMIT="${CPU_LIMIT:-}"
MEM_LIMIT="${MEM_LIMIT:-}"
DISK_IO_LIMIT="${DISK_IO_LIMIT:-}"
MAX_PROCESSES="${MAX_PROCESSES:-256}"
MAX_OPEN_FILES="${MAX_OPEN_FILES:-65536}"
MAX_FILE_SIZE="${MAX_FILE_SIZE:-unlimited}"
MAX_CPU_TIME="${MAX_CPU_TIME:-unlimited}"
MAX_LOCKED_MEMORY="${MAX_LOCKED_MEMORY:-64}"
MAX_STACK_SIZE="${MAX_STACK_SIZE:-8192}"

# 安全开关
ENABLE_IPTABLES="${ENABLE_IPTABLES:-true}"
ENABLE_AUDIT="${ENABLE_AUDIT:-true}"
ENABLE_SHELL_GUARD="${ENABLE_SHELL_GUARD:-true}"
ENABLE_RESOURCE_LIMITS="${ENABLE_RESOURCE_LIMITS:-true}"

# 网络配置（传递给 iptables-rules.sh）
export L1_GATEWAY_IPS="${L1_GATEWAY_IPS:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}"
export BUSINESS_PORTS="${BUSINESS_PORTS:-8080 8443 3000 5000 9090}"
export L3_DB_PROXY_HOST="${L3_DB_PROXY_HOST:-10.0.2.100}"
export L3_DB_PROXY_PORT="${L3_DB_PROXY_PORT:-3306}"
export L3_REDIS_PROXY_HOST="${L3_REDIS_PROXY_HOST:-10.0.2.101}"
export L3_REDIS_PROXY_PORT="${L3_REDIS_PROXY_PORT:-6379}"
export L3_MQ_PROXY_HOST="${L3_MQ_PROXY_HOST:-10.0.2.102}"
export L3_MQ_PROXY_PORT="${L3_MQ_PROXY_PORT:-5672}"
export ALLOWED_DNS="${ALLOWED_DNS:-8.8.8.8 8.8.4.4 114.114.114.114}"
export ALLOWED_OUTBOUND_HOSTS="${ALLOWED_OUTBOUND_HOSTS:-}"
export ALLOWED_OUTBOUND_PORTS="${ALLOWED_OUTBOUND_PORTS:-}"

# 审计配置
export AUDIT_INTERVAL="${AUDIT_INTERVAL:-2}"
export FILE_WATCH_PATHS="${FILE_WATCH_PATHS:-/app /data /logs /tmp/app}"

# ============================================================================
# 日志函数
# ============================================================================
log_info() {
    echo "[望哨-L2][INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"
}

log_warn() {
    echo "[望哨-L2][WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_error() {
    echo "[望哨-L2][ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2
}

log_audit_json() {
    local level="$1" event="$2" detail="$3"
    local ts
    ts=$(date -u +'%Y-%m-%dT%H:%M:%S.%3NZ')
    echo "{\"time\":\"${ts}\",\"level\":\"${level}\",\"event_type\":\"${event}\",\"source\":\"blueshield-l2-entrypoint\",\"detail\":${detail}}"
}

# ============================================================================
# 1. 初始化目录与权限
# ============================================================================
init_directories() {
    log_info "初始化目录结构..."
    mkdir -p /app /data /logs /tmp/app /var/run/blueshield /var/log/blueshield
    # /app 推荐以只读方式挂载业务代码（防网页篡改/webshell 写入）。只读挂载下
    # chown/chmod 必然失败，这属于预期：业务进程仅需读取与执行，故对 /app 容错、
    # 不因此中断启动；其余可写目录仍严格收敛属主与权限。
    if chown -R "${APP_USER}:${APP_GROUP}" /app 2>/dev/null && chmod 750 /app 2>/dev/null; then
        :
    else
        log_warn "/app 为只读挂载或无法改属主，已跳过其 chown/chmod（业务代码只读运行）"
    fi
    chown -R "${APP_USER}:${APP_GROUP}" /data /logs /tmp/app /var/run/blueshield /var/log/blueshield
    chmod 750 /data /logs
    chmod 1777 /tmp/app
    chmod 755 /var/run/blueshield /var/log/blueshield
    log_audit_json "INFO" "DIRECTORIES_INITIALIZED" "{\"paths\":[\"/app\",\"/data\",\"/logs\",\"/tmp/app\"]}"
}

# ============================================================================
# 2. 加载 iptables 防火墙规则
# ============================================================================
load_iptables() {
    if [ "${ENABLE_IPTABLES}" != "true" ]; then
        log_warn "iptables 防火墙已禁用 (ENABLE_IPTABLES=false)"
        return
    fi

    log_info "加载 iptables 防火墙规则..."
    if /usr/local/bin/iptables-rules.sh; then
        log_audit_json "INFO" "IPTABLES_LOADED" "{\"status\":\"success\"}"
    else
        log_warn "iptables 规则加载失败，可能缺少 NET_ADMIN 权限。继续启动但网络隔离未生效。"
        log_audit_json "WARN" "IPTABLES_LOAD_FAILED" "{\"status\":\"failed\",\"reason\":\"可能缺少 NET_ADMIN 权限\"}"
    fi
}

# ============================================================================
# 3. 设置资源限制
# ============================================================================
set_resource_limits() {
    if [ "${ENABLE_RESOURCE_LIMITS}" != "true" ]; then
        log_warn "资源限制已禁用 (ENABLE_RESOURCE_LIMITS=false)"
        return
    fi

    log_info "设置进程资源限制..."

    # 文件描述符限制
    ulimit -n "${MAX_OPEN_FILES}" 2>/dev/null || log_warn "无法设置最大文件描述符: ${MAX_OPEN_FILES}"

    # 进程数限制
    ulimit -u "${MAX_PROCESSES}" 2>/dev/null || log_warn "无法设置最大进程数: ${MAX_PROCESSES}"

    # 最大文件大小
    if [ "${MAX_FILE_SIZE}" != "unlimited" ]; then
        ulimit -f "${MAX_FILE_SIZE}" 2>/dev/null || log_warn "无法设置最大文件大小: ${MAX_FILE_SIZE}"
    fi

    # CPU 时间限制
    if [ "${MAX_CPU_TIME}" != "unlimited" ]; then
        ulimit -t "${MAX_CPU_TIME}" 2>/dev/null || log_warn "无法设置 CPU 时间限制: ${MAX_CPU_TIME}"
    fi

    # 锁定内存限制
    ulimit -l "${MAX_LOCKED_MEMORY}" 2>/dev/null || log_warn "无法设置锁定内存限制: ${MAX_LOCKED_MEMORY}"

    # 栈大小限制
    ulimit -s "${MAX_STACK_SIZE}" 2>/dev/null || log_warn "无法设置栈大小限制: ${MAX_STACK_SIZE}"

    # 核心转储禁用
    ulimit -c 0 2>/dev/null || true

    # 内存限制（通过 cgroups，如果有权限）
    if [ -n "${MEM_LIMIT}" ] && [ -w /sys/fs/cgroup/memory.max ]; then
        echo "${MEM_LIMIT}" > /sys/fs/cgroup/memory.max 2>/dev/null || log_warn "无法设置 cgroup 内存限制"
    fi

    # CPU 限制（通过 cgroups，如果有权限）
    if [ -n "${CPU_LIMIT}" ] && [ -w /sys/fs/cgroup/cpu.max ]; then
        # CPU_LIMIT 格式: 100000 (100ms 周期内 100ms = 1核)
        echo "${CPU_LIMIT} 100000" > /sys/fs/cgroup/cpu.max 2>/dev/null || log_warn "无法设置 cgroup CPU 限制"
    fi

    # 磁盘 IO 限制（通过 ionice）
    if [ -n "${DISK_IO_LIMIT}" ]; then
        ionice -c 2 -n "${DISK_IO_LIMIT}" -p $$ 2>/dev/null || log_warn "无法设置 IO 优先级: ${DISK_IO_LIMIT}"
    fi

    log_audit_json "INFO" "RESOURCE_LIMITS_SET" \
        "{\"max_processes\":${MAX_PROCESSES},\"max_open_files\":${MAX_OPEN_FILES},\"max_file_size\":\"${MAX_FILE_SIZE}\",\"max_cpu_time\":\"${MAX_CPU_TIME}\",\"mem_limit\":\"${MEM_LIMIT}\",\"cpu_limit\":\"${CPU_LIMIT}\",\"disk_io_limit\":\"${DISK_IO_LIMIT}\"}"
}

# ============================================================================
# 4. 启动审计监控
# ============================================================================
start_audit_monitor() {
    if [ "${ENABLE_AUDIT}" != "true" ]; then
        log_warn "行为审计监控已禁用 (ENABLE_AUDIT=false)"
        return
    fi

    log_info "启动行为审计监控..."
    /usr/local/bin/audit-monitor.sh &
    local audit_pid=$!
    echo "${audit_pid}" > /var/run/blueshield/audit-monitor.pid
    log_audit_json "INFO" "AUDIT_MONITOR_STARTED" "{\"pid\":${audit_pid}}"
}

# ============================================================================
# 5. 启动 Shell 防护
# ============================================================================
start_shell_guard() {
    if [ "${ENABLE_SHELL_GUARD}" != "true" ]; then
        log_warn "Shell 进程防护已禁用 (ENABLE_SHELL_GUARD=false)"
        return
    fi

    log_info "启动 Shell 进程防护..."
    /usr/local/bin/shell-guard.sh &
    local guard_pid=$!
    echo "${guard_pid}" > /var/run/blueshield/shell-guard.pid
    log_audit_json "INFO" "SHELL_GUARD_STARTED" "{\"pid\":${guard_pid}}"
}

# ============================================================================
# 6. 验证业务代码目录
# ============================================================================
verify_app_directory() {
    log_info "验证业务代码目录: ${APP_WORKDIR}"

    if [ ! -d "${APP_WORKDIR}" ]; then
        log_error "业务目录不存在: ${APP_WORKDIR}"
        log_audit_json "ERROR" "APP_DIRECTORY_MISSING" "{\"path\":\"${APP_WORKDIR}\"}"
        exit 1
    fi

    # 检查目录是否为空
    if [ -z "$(ls -A "${APP_WORKDIR}" 2>/dev/null)" ]; then
        log_warn "业务目录为空: ${APP_WORKDIR}。请挂载业务代码到此目录。"
        log_audit_json "WARN" "APP_DIRECTORY_EMPTY" "{\"path\":\"${APP_WORKDIR}\"}"
    fi

    # 检查是否有可执行文件
    local exec_count
    exec_count=$(find "${APP_WORKDIR}" -maxdepth 3 -type f -executable 2>/dev/null | wc -l)
    log_info "业务目录中可执行文件数量: ${exec_count}"

    log_audit_json "INFO" "APP_DIRECTORY_VERIFIED" "{\"path\":\"${APP_WORKDIR}\",\"executable_count\":${exec_count}}"
}

# ============================================================================
# 7. 构建业务启动命令
# ============================================================================
build_start_command() {
    # 如果通过命令行参数传入了启动命令，优先使用
    if [ $# -gt 0 ] && [ "$1" != "app" ]; then
        APP_START_CMD="$*"
        log_info "使用命令行参数作为启动命令: ${APP_START_CMD}"
    fi

    if [ -z "${APP_START_CMD}" ]; then
        # 自动检测业务类型并生成启动命令
        if [ -f "${APP_WORKDIR}/package.json" ]; then
            if [ -f "${APP_WORKDIR}/node_modules" ]; then
                APP_START_CMD="node server.js"
            else
                APP_START_CMD="npm start"
            fi
            log_info "检测到 Node.js 项目，启动命令: ${APP_START_CMD}"
        elif [ -f "${APP_WORKDIR}/requirements.txt" ] || [ -f "${APP_WORKDIR}/setup.py" ] || [ -f "${APP_WORKDIR}/pyproject.toml" ]; then
            if [ -f "${APP_WORKDIR}/manage.py" ]; then
                APP_START_CMD="python3 manage.py runserver 0.0.0.0:8080"
            elif [ -f "${APP_WORKDIR}/app.py" ]; then
                APP_START_CMD="python3 app.py"
            elif [ -f "${APP_WORKDIR}/main.py" ]; then
                APP_START_CMD="python3 main.py"
            else
                APP_START_CMD="python3 -m uvicorn main:app --host 0.0.0.0 --port 8080"
            fi
            log_info "检测到 Python 项目，启动命令: ${APP_START_CMD}"
        elif [ -f "${APP_WORKDIR}/pom.xml" ]; then
            if [ -f "${APP_WORKDIR}/mvnw" ]; then
                APP_START_CMD="./mvnw spring-boot:run"
            else
                APP_START_CMD="mvn spring-boot:run"
            fi
            log_info "检测到 Java/Maven 项目，启动命令: ${APP_START_CMD}"
        elif [ -f "${APP_WORKDIR}/build.gradle" ] || [ -f "${APP_WORKDIR}/build.gradle.kts" ]; then
            if [ -f "${APP_WORKDIR}/gradlew" ]; then
                APP_START_CMD="./gradlew bootRun"
            else
                APP_START_CMD="gradle bootRun"
            fi
            log_info "检测到 Java/Gradle 项目，启动命令: ${APP_START_CMD}"
        elif [ -f "${APP_WORKDIR}/go.mod" ]; then
            APP_START_CMD="go run ."
            log_info "检测到 Go 项目，启动命令: ${APP_START_CMD}"
        else
            log_error "未指定 APP_START_CMD，且无法自动检测项目类型。请通过环境变量 APP_START_CMD 指定启动命令。"
            log_audit_json "ERROR" "NO_START_COMMAND" "{\"reason\":\"未指定启动命令且无法自动检测\"}"
            exit 1
        fi
    fi

    log_audit_json "INFO" "START_COMMAND_BUILT" "{\"command\":\"${APP_START_CMD}\",\"workdir\":\"${APP_WORKDIR}\"}"
}

# ============================================================================
# 8. 信号处理与优雅退出
# ============================================================================
APP_PID=""

cleanup() {
    log_info "收到退出信号，正在优雅停止..."
    log_audit_json "INFO" "SHUTDOWN_INITIATED" "{\"signal\":\"received\"}"

    # 停止业务进程
    if [ -n "${APP_PID}" ] && kill -0 "${APP_PID}" 2>/dev/null; then
        log_info "停止业务进程 (PID: ${APP_PID})..."
        kill -TERM "${APP_PID}" 2>/dev/null || true
        local wait_count=0
        while kill -0 "${APP_PID}" 2>/dev/null && [ "${wait_count}" -lt 30 ]; do
            sleep 1
            wait_count=$((wait_count + 1))
        done
        if kill -0 "${APP_PID}" 2>/dev/null; then
            log_warn "业务进程未在30秒内退出，强制终止"
            kill -9 "${APP_PID}" 2>/dev/null || true
        fi
    fi

    # 停止审计监控
    if [ -f /var/run/blueshield/audit-monitor.pid ]; then
        local audit_pid
        audit_pid=$(cat /var/run/blueshield/audit-monitor.pid)
        kill -TERM "${audit_pid}" 2>/dev/null || true
    fi

    # 停止 shell 防护
    if [ -f /var/run/blueshield/shell-guard.pid ]; then
        local guard_pid
        guard_pid=$(cat /var/run/blueshield/shell-guard.pid)
        kill -TERM "${guard_pid}" 2>/dev/null || true
    fi

    log_audit_json "INFO" "SHUTDOWN_COMPLETE" "{\"status\":\"success\"}"
    log_info "望哨 L2 沙箱已停止"
    exit 0
}

trap cleanup SIGTERM SIGINT SIGQUIT

# ============================================================================
# 主流程
# ============================================================================
main() {
    echo ""
    echo "============================================================"
    echo "  望哨 L2 Core Business Layer - 沙箱启动"
    echo "============================================================"
    echo ""

    log_audit_json "INFO" "CONTAINER_START" "{\"version\":\"1.0.0\",\"hostname\":\"$(hostname)\"}"

    # 1. 初始化目录
    init_directories

    # 2. 加载 iptables
    load_iptables

    # 3. 设置资源限制
    set_resource_limits

    # 4. 启动审计监控
    start_audit_monitor

    # 5. 启动 shell 防护
    start_shell_guard

    # 6. 验证业务目录
    verify_app_directory

    # 7. 构建启动命令
    build_start_command "$@"

    # 8. 输出启动信息
    echo ""
    echo "============================================================"
    echo "  业务进程启动信息"
    echo "============================================================"
    echo "  运行用户: ${APP_USER}:${APP_GROUP}"
    echo "  工作目录: ${APP_WORKDIR}"
    echo "  启动命令: ${APP_START_CMD}"
    echo "  最大进程数: ${MAX_PROCESSES}"
    echo "  最大文件描述符: ${MAX_OPEN_FILES}"
    echo "  iptables 防火墙: ${ENABLE_IPTABLES}"
    echo "  行为审计: ${ENABLE_AUDIT}"
    echo "  Shell 防护: ${ENABLE_SHELL_GUARD}"
    echo "  L1 网关白名单: ${L1_GATEWAY_IPS}"
    echo "  L3 数据库: ${L3_DB_PROXY_HOST}:${L3_DB_PROXY_PORT}"
    echo "============================================================"
    echo ""

    log_audit_json "INFO" "BUSINESS_PROCESS_STARTING" \
        "{\"user\":\"${APP_USER}\",\"workdir\":\"${APP_WORKDIR}\",\"command\":\"${APP_START_CMD}\"}"

    # 9. 以非特权用户 APP_USER 运行业务进程（最小权限原则）。
    #    本镜像 /bin/su 已被收权为 000（防提权加固），无法用 su 切换；
    #    改用 util-linux 的 runuser（由 root 调用直接切换，不依赖 suid/PAM）。
    cd "${APP_WORKDIR}"
    if [ "${APP_USER}" != "root" ] && command -v runuser >/dev/null 2>&1 && id "${APP_USER}" >/dev/null 2>&1; then
        log_info "业务进程降权为 ${APP_USER} 运行 (runuser)"
        runuser -u "${APP_USER}" -- bash -c "cd '${APP_WORKDIR}' && exec ${APP_START_CMD}" &
    else
        log_warn "降权条件不满足，业务进程以当前(root)身份运行: user=${APP_USER}"
        bash -c "cd '${APP_WORKDIR}' && exec ${APP_START_CMD}" &
    fi
    APP_PID=$!

    log_audit_json "INFO" "BUSINESS_PROCESS_STARTED" "{\"pid\":${APP_PID}}"

    # 10. 等待业务进程
    wait "${APP_PID}"
    local exit_code=$?

    log_audit_json "WARN" "BUSINESS_PROCESS_EXITED" "{\"pid\":${APP_PID},\"exit_code\":${exit_code}}"
    log_warn "业务进程已退出，退出码: ${exit_code}"

    # 业务进程退出后，容器也退出
    exit "${exit_code}"
}

main "$@"
