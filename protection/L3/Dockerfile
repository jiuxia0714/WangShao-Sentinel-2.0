# Dockerfile
# 钃濈浘绯荤粺 L3 鏁版嵁绂佸尯灞?- ProxySQL + MySQL 8.0 鏁村悎闀滃儚
# 鏁版嵁搴撹闂唬鐞?+ SQL娉ㄥ叆闃叉姢 + 鏁版嵁鑴辨晱 + 鎿嶄綔瀹¤ + 寮傚父鐔旀柇

FROM ubuntu:22.04

LABEL maintainer="望哨 Security Team"
LABEL description="望哨 L3 Data Forbidden Zone - ProxySQL + MySQL Security Proxy"
LABEL version="1.0.0"

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Asia/Shanghai \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    MYSQL_ROOT_PASSWORD="${MYSQL_ROOT_PASSWORD:-Blueshield@Root2024}" \
    MYSQL_DATABASE="${MYSQL_DATABASE:-business_db}" \
    MYSQL_USER="${MYSQL_USER:-blueshield_app}" \
    MYSQL_PASSWORD="${MYSQL_PASSWORD:-Blueshield@App2024}" \
    PROXYSQL_ADMIN_USER="${PROXYSQL_ADMIN_USER:-admin}" \
    PROXYSQL_ADMIN_PASSWORD="${PROXYSQL_ADMIN_PASSWORD:-Blueshield@Admin2024}" \
    PROXYSQL_MYSQL_PORT=6033 \
    PROXYSQL_ADMIN_PORT=6032 \
    MYSQL_PORT=3306

# ===== 1. 鏇存崲鍥藉唴婧愬苟瀹夎鍩虹宸ュ叿 =====
RUN sed -i 's|http://archive.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && sed -i 's|http://security.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        wget \
        gnupg \
        gnupg2 \
        lsb-release \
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
        supervisor \
        logrotate \
        rsyslog \
        vim-tiny \
        less \
        file \
        jq \
        percona-toolkit \
    && rm -rf /var/lib/apt/lists/*

# ===== 2. 瀹夎 MySQL 8.0 =====
RUN apt-get update && apt-get install -y --no-install-recommends \
        mysql-server \
        mysql-client \
        libmysqlclient-dev \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/mysqld /var/lib/mysql /etc/mysql/conf.d \
    && chown -R mysql:mysql /var/run/mysqld /var/lib/mysql \
    && chmod 755 /var/run/mysqld

# ===== 3. 瀹夎 ProxySQL 2.x =====
RUN PROXYSQL_VERSION="2.5.5" \
    && wget -q "https://github.com/sysown/proxysql/releases/download/v${PROXYSQL_VERSION}/proxysql_${PROXYSQL_VERSION}-ubuntu22_amd64.deb" -O /tmp/proxysql.deb \
    && dpkg -i /tmp/proxysql.deb || apt-get install -f -y \
    && rm -f /tmp/proxysql.deb \
    && mkdir -p /etc/proxysql /var/lib/proxysql /var/log/proxysql /var/run/proxysql \
    && chown -R proxysql:proxysql /var/lib/proxysql /var/log/proxysql /var/run/proxysql 2>/dev/null || true \
    && proxysql --version

# ===== 4. 閰嶇疆 MySQL 瀹夊叏閫夐」 =====
COPY conf/mysql-security.cnf /etc/mysql/conf.d/blueshield-security.cnf
RUN chmod 644 /etc/mysql/conf.d/blueshield-security.cnf

# ===== 5. 澶嶅埗 ProxySQL 閰嶇疆 =====
COPY conf/proxysql.cnf /etc/proxysql/proxysql.cnf
RUN chmod 644 /etc/proxysql/proxysql.cnf

# ===== 6. 澶嶅埗鑴辨晱瑙勫垯閰嶇疆 =====
COPY conf/mask-rules.conf /etc/blueshield/mask-rules.conf
RUN chmod 644 /etc/blueshield/mask-rules.conf

# ===== 7. 澶嶅埗鏁版嵁搴撳垵濮嬪寲鑴氭湰 =====
COPY sql/init.sql /docker-entrypoint-initdb.d/init.sql
COPY sql/security-setup.sql /docker-entrypoint-initdb.d/security-setup.sql
RUN chmod 644 /docker-entrypoint-initdb.d/*.sql

# ===== 8. 澶嶅埗 SQL 娉ㄥ叆妫€娴嬭鍒?=====
COPY conf/sql-injection-rules.txt /etc/blueshield/sql-injection-rules.txt
RUN chmod 644 /etc/blueshield/sql-injection-rules.txt

# ===== 9. 澶嶅埗鐧藉悕鍗曟ā鏉?=====
COPY conf/sql-whitelist.txt /etc/blueshield/sql-whitelist.txt
RUN chmod 644 /etc/blueshield/sql-whitelist.txt

# ===== 10. 澶嶅埗 supervisor 閰嶇疆 =====
COPY conf/supervisord.conf /etc/supervisor/conf.d/blueshield.conf
RUN chmod 644 /etc/supervisor/conf.d/blueshield.conf

# ===== 11. 澶嶅埗鍚姩鑴氭湰 =====
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY conf/proxysql-init.sh /usr/local/bin/proxysql-init.sh
COPY conf/audit-logger.sh /usr/local/bin/audit-logger.sh
COPY conf/fuse-monitor.sh /usr/local/bin/fuse-monitor.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh \
    && chmod 755 /usr/local/bin/proxysql-init.sh \
    && chmod 755 /usr/local/bin/audit-logger.sh \
    && chmod 755 /usr/local/bin/fuse-monitor.sh

# ===== 12. 鍒涘缓鏁版嵁鐩綍骞惰缃潈闄?=====
RUN mkdir -p /data/mysql /data/proxysql /logs/mysql /logs/proxysql /logs/audit \
    && chown -R mysql:mysql /data/mysql /logs/mysql \
    && chown -R proxysql:proxysql /data/proxysql /logs/proxysql 2>/dev/null || true \
    && chmod 750 /data/mysql /data/proxysql /logs/mysql /logs/proxysql /logs/audit

# ===== 13. 绉婚櫎鍗遍櫓宸ュ叿 =====
RUN chmod 000 /usr/bin/mysqldump 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlpump 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlhotcopy 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlbinlog 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlimport 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlshow 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlcheck 2>/dev/null || true \
    && chmod 000 /usr/bin/mysqlanalyze 2>/dev/null || true \
    && chmod 000 /usr/bin/percona-toolkit 2>/dev/null || true

# ===== 14. 鍋ュ悍妫€鏌?=====
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD mysqladmin ping -h 127.0.0.1 -P 6033 -u${MYSQL_USER} -p${MYSQL_PASSWORD} >/dev/null 2>&1 || exit 1

# ===== 15. 鏆撮湶绔彛锛堜粎鍐呯綉锛屼笉鏄犲皠鍏綉锛?====
EXPOSE 6033 6032

# ===== 16. 宸ヤ綔鐩綍涓庡叆鍙ｇ偣 =====
WORKDIR /etc/proxysql

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["supervisord", "-c", "/etc/supervisor/supervisord.conf", "-n"]
