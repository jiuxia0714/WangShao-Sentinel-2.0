# Dockerfile
# 望哨系统 L2 核心业务层 - 标准沙箱运行镜像
# 基础镜像: ubuntu:22.04
# 预装: Java 17 + Python 3.10 + Node.js 18 + Go 1.21
# 安全组件: Seccomp + AppArmor + iptables + 资源限制 + 行为审计

FROM ubuntu:22.04

LABEL maintainer="望哨 Security Team"
LABEL description="望哨 L2 Core Business Layer - Sandboxed Runtime"
LABEL version="1.0.0"

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Asia/Shanghai \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 \
    GOROOT=/usr/local/go \
    GOPATH=/opt/gopath \
    PATH=/usr/local/go/bin:/opt/gopath/bin:/usr/lib/jvm/java-17-openjdk-amd64/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ===== 1. 更换国内源并安装基础工具 =====
RUN sed -i 's|http://archive.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && sed -i 's|http://security.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        gnupg \
        software-properties-common \
        apt-transport-https \
        tzdata \
        locales \
        procps \
        net-tools \
        iproute2 \
        iputils-ping \
        dnsutils \
        tcpdump \
        iptables \
        ipset \
        conntrack \
        apparmor-utils \
        auditd \
        inotify-tools \
        lsof \
        strace \
        sysstat \
        gzip \
        tar \
        unzip \
        zip \
        file \
        less \
        vim-tiny \
        jq \
        rsync \
        git \
        build-essential \
        libssl-dev \
        libffi-dev \
        libxml2-dev \
        libxslt1-dev \
        zlib1g-dev \
        libpq-dev \
        libmysqlclient-dev \
        libsqlite3-dev \
        libcurl4-openssl-dev \
        libbz2-dev \
        libreadline-dev \
        libncurses5-dev \
        libncursesw5-dev \
        libgdbm-dev \
        libdb-dev \
        libexpat1-dev \
        liblzma-dev \
        libseccomp2 \
        libapparmor1 \
        libaudit1 \
        libaio1 \
        libnuma1 \
        libpcap0.8 \
        libcap2 \
        libcap-ng0 \
        libcrypt1 \
        libtirpc3 \
        libnsl2 \
        libevent-2.1-7 \
        libuv1 \
        libnghttp2-14 \
        libpsl5 \
        librtmp1 \
        libssh-4 \
        libsasl2-2 \
        libgssapi-krb5-2 \
        libkrb5-3 \
        libk5crypto3 \
        libcom-err2 \
        libkeyutils1 \
        libkrb5support0 \
        libunistring2 \
        libidn2-0 \
        libbrotli1 \
        libzstd1 \
        liblz4-1 \
        libsnappy1v5 \
        perl \
        openssl \
    && rm -rf /var/lib/apt/lists/*

# ===== 2. 安装 Java 17 (OpenJDK) =====
RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-17-jdk-headless \
        openjdk-17-jre-headless \
        maven \
        gradle \
    && rm -rf /var/lib/apt/lists/* \
    && java -version 2>&1 | head -1

# ===== 3. 安装 Python 3.10 =====
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3.10 \
        python3.10-dev \
        python3.10-venv \
        python3-pip \
        python3-setuptools \
        python3-wheel \
        virtualenv \
    && rm -rf /var/lib/apt/lists/* \
    && update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.10 1 \
    && update-alternatives --install /usr/bin/python python /usr/bin/python3.10 1 \
    && pip3 install --no-cache-dir --upgrade pip \
    && pip3 install --no-cache-dir --ignore-installed \
        requests \
        flask \
        django \
        fastapi \
        uvicorn \
        gunicorn \
        tornado \
        aiohttp \
        httpx \
        pydantic \
        sqlalchemy \
        alembic \
        celery \
        redis \
        pymongo \
        psycopg2-binary \
        mysql-connector-python \
        pymysql \
        cryptography \
        pyjwt \
        python-multipart \
        python-dotenv \
        pyyaml \
        toml \
        configparser \
        loguru \
        structlog \
        sentry-sdk \
        opentelemetry-api \
        opentelemetry-sdk \
        prometheus-client \
        numpy \
        pandas \
        scipy \
        scikit-learn \
    && python3 --version

# ===== 4. 安装 Node.js 18 =====
RUN curl -fsSL https://deb.nodesource.com/setup_18.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/* \
    && npm config set registry https://registry.npmmirror.com \
    && npm install -g --no-audit --no-fund \
        pm2 \
        nodemon \
        ts-node \
        typescript \
        @types/node \
        express \
        koa \
        @nestjs/core \
        @nestjs/cli \
        react \
        react-dom \
        vue \
        @vue/cli \
        webpack \
        webpack-cli \
        vite \
        esbuild \
        axios \
        lodash \
        moment \
        dayjs \
        jest \
        mocha \
        chai \
        eslint \
        prettier \
    && node --version && npm --version

# ===== 5. 安装 Go 1.21 =====
RUN wget -q https://go.dev/dl/go1.21.13.linux-amd64.tar.gz -O /tmp/go.tar.gz \
    && tar -C /usr/local -xzf /tmp/go.tar.gz \
    && rm -f /tmp/go.tar.gz \
    && mkdir -p /opt/gopath/bin /opt/gopath/pkg /opt/gopath/src \
    && go env -w GOPROXY=https://goproxy.cn,direct \
    && go env -w GOSUMDB=off \
    && go version

# ===== 6. 安装常用运行时工具与监控工具 =====
RUN apt-get update && apt-get install -y --no-install-recommends \
        supervisor \
        cron \
        logrotate \
        rsyslog \
        htop \
        iotop \
        iftop \
        nethogs \
        bmon \
        ethtool \
        nicstat \
        pcp \
        pcp-conf \
        prometheus-node-exporter \
    && rm -rf /var/lib/apt/lists/*

# ===== 7. 创建低权限业务用户 =====
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin \
        --no-create-home --system appuser \
    && mkdir -p /app /data /logs /tmp/app \
    && chown -R appuser:appuser /app /data /logs /tmp/app \
    && chmod 750 /app /data /logs \
    && chmod 1777 /tmp/app

# ===== 8. 复制安全配置文件 =====
COPY conf/seccomp.json /etc/blueshield/seccomp.json
COPY conf/apparmor-profile /etc/blueshield/apparmor-profile
COPY conf/iptables-rules.sh /usr/local/bin/iptables-rules.sh
COPY conf/audit-monitor.sh /usr/local/bin/audit-monitor.sh
COPY conf/shell-guard.sh /usr/local/bin/shell-guard.sh
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# ===== 9. 设置权限 =====
RUN chmod 755 /usr/local/bin/iptables-rules.sh \
    && chmod 755 /usr/local/bin/audit-monitor.sh \
    && chmod 755 /usr/local/bin/shell-guard.sh \
    && chmod 755 /usr/local/bin/docker-entrypoint.sh \
    && chmod 644 /etc/blueshield/seccomp.json \
    && chmod 644 /etc/blueshield/apparmor-profile \
    && mkdir -p /var/run/blueshield /var/log/blueshield \
    && chown appuser:appuser /var/run/blueshield /var/log/blueshield

# ===== 10. 移除危险工具（防止业务进程利用）=====
RUN chmod 000 /usr/bin/chfn 2>/dev/null || true \
    && chmod 000 /usr/bin/chsh 2>/dev/null || true \
    && chmod 000 /usr/bin/newgrp 2>/dev/null || true \
    && chmod 000 /usr/bin/gpasswd 2>/dev/null || true \
    && chmod 000 /usr/bin/passwd 2>/dev/null || true \
    && chmod 000 /usr/bin/su 2>/dev/null || true \
    && chmod 000 /usr/bin/sudo 2>/dev/null || true \
    && chmod 000 /usr/bin/mount 2>/dev/null || true \
    && chmod 000 /usr/bin/umount 2>/dev/null || true \
    && chmod 000 /usr/sbin/useradd 2>/dev/null || true \
    && chmod 000 /usr/sbin/userdel 2>/dev/null || true \
    && chmod 000 /usr/sbin/usermod 2>/dev/null || true \
    && chmod 000 /usr/sbin/groupadd 2>/dev/null || true \
    && chmod 000 /usr/sbin/groupdel 2>/dev/null || true \
    && chmod 000 /usr/bin/crontab 2>/dev/null || true \
    && chmod 000 /usr/bin/ssh 2>/dev/null || true \
    && chmod 000 /usr/bin/scp 2>/dev/null || true \
    && chmod 000 /usr/bin/sftp 2>/dev/null || true \
    && chmod 000 /usr/bin/nc 2>/dev/null || true \
    && chmod 000 /usr/bin/ncat 2>/dev/null || true \
    && chmod 000 /usr/bin/socat 2>/dev/null || true \
    && chmod 000 /usr/bin/telnet 2>/dev/null || true \
    && chmod 000 /usr/bin/ftp 2>/dev/null || true \
    && chmod 000 /usr/bin/wget 2>/dev/null || true \
    && chmod 000 /usr/bin/curl 2>/dev/null || true

# ===== 11. 工作目录 =====
WORKDIR /app

# ===== 12. 健康检查 =====
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD pgrep -f "blueshield-business" >/dev/null 2>&1 || exit 1

# ===== 13. 入口点 =====
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["app"]
