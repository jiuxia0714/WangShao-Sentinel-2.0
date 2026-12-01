# Dockerfile
# 钃濈浘绯荤粺 L1 澶栧煙鎺ュ叆灞傛爣鍑嗛暅鍍?# 鍩虹闀滃儚: ubuntu:22.04 + OpenResty (apt婧愬畨瑁?
# 瀹夊叏缁勪欢: ModSecurity v3 + OWASP CRS 3.3.4

FROM ubuntu:22.04

LABEL maintainer="望哨 Security Team"
LABEL description="望哨 L1 Edge Access Layer - WAF + Reverse Proxy"
LABEL version="1.0.0"

ENV DEBIAN_FRONTEND=noninteractive \
    MODSEC_VERSION=3.0.12 \
    MODSEC_NGINX_VERSION=1.0.3 \
    CRS_VERSION=3.3.4 \
    OPENRESTY_PREFIX=/usr/local/openresty

# ===== 0. 鏇存崲鍥藉唴apt婧?(闃块噷浜? =====
RUN sed -i 's|http://archive.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && sed -i 's|http://security.ubuntu.com|http://mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list \
    && apt-get update

# ===== 0.1 瀹夎 OpenResty (瀹樻柟apt婧? =====
RUN apt-get install -y --no-install-recommends \
    wget \
    gnupg2 \
    ca-certificates \
    lsb-release \
    && wget -qO - https://openresty.org/package/pubkey.gpg | gpg --dearmor -o /usr/share/keyrings/openresty.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/openresty.gpg] http://openresty.org/package/ubuntu $(lsb_release -sc) main" > /etc/apt/sources.list.d/openresty.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends openresty \
    && rm -rf /var/lib/apt/lists/*

# ===== 1. 瀹夎缂栬瘧涓庤繍琛屼緷璧?=====
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    autoconf \
    automake \
    libtool \
    pkg-config \
    git \
    wget \
    curl \
    ca-certificates \
    libpcre3 \
    libpcre3-dev \
    libssl-dev \
    zlib1g-dev \
    libxml2-dev \
    libcurl4-openssl-dev \
    libyajl-dev \
    liblmdb-dev \
    libgeoip-dev \
    libmaxminddb-dev \
    lua5.3 \
    liblua5.3-dev \
    gettext \
    apache2-dev \
    flex \
    bison \
    && rm -rf /var/lib/apt/lists/*

# ===== 2. 缂栬瘧瀹夎 libmodsecurity v3 =====
WORKDIR /tmp
RUN wget -q "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v${MODSEC_VERSION}/modsecurity-v${MODSEC_VERSION}.tar.gz" -O modsecurity.tar.gz \
    && tar xzf modsecurity.tar.gz \
    && cd "modsecurity-v${MODSEC_VERSION}" \
    && ./build.sh \
    && ./configure --prefix=/usr/local/modsecurity --enable-parser-generation \
    && make -j"$(nproc)" \
    && make install \
    && ldconfig \
    && cd /tmp && rm -rf modsecurity.tar.gz "modsecurity-v${MODSEC_VERSION}"

# ===== 3. 涓嬭浇 modsecurity-nginx connector 涓?openresty 婧愮爜锛堢敤浜庣紪璇戝姩鎬佹ā鍧楋級 =====
RUN git clone --depth 1 --branch v${MODSEC_NGINX_VERSION} https://github.com/owasp-modsecurity/modsecurity-nginx.git /usr/src/modsecurity-nginx

# 鑾峰彇褰撳墠 openresty 瀵瑰簲鐨?nginx 鐗堟湰鍙峰苟涓嬭浇婧愮爜
RUN wget -q "https://nginx.org/download/nginx-1.31.1.tar.gz" -O nginx.tar.gz \
    && tar xzf nginx.tar.gz \
    && mv nginx-* /usr/src/nginx \
    && rm -f nginx.tar.gz

# ===== 4. 缂栬瘧 ModSecurity 鍔ㄦ€佹ā鍧?(.so) =====
RUN cd /usr/src/nginx \
    && ./configure --with-compat --add-dynamic-module=/usr/src/modsecurity-nginx \
    && make modules -j"$(nproc)" \
    && mkdir -p ${OPENRESTY_PREFIX}/nginx/modules \
    && cp objs/ngx_http_modsecurity_module.so ${OPENRESTY_PREFIX}/nginx/modules/ \
    && cd /tmp && rm -rf /usr/src/nginx /usr/src/modsecurity-nginx

# ===== 5. Install OWASP Core Rule Set (CRS) 3.3.4 =====
RUN git clone --depth 1 --branch v${CRS_VERSION} https://github.com/coreruleset/coreruleset.git /usr/local/modsecurity-crs \
    && cp /usr/local/modsecurity-crs/crs-setup.conf.example /usr/local/modsecurity-crs/crs-setup.conf

# ===== 6. 鍒涘缓鐩綍缁撴瀯 =====
RUN mkdir -p \
    /etc/nginx/conf.d \
    /etc/nginx/lua \
    /etc/modsecurity.d \
    /etc/modsecurity.d/rules \
    /var/log/modsecurity \
    /var/cache/nginx/static \
    /usr/local/openresty/nginx/conf/conf.d \
    /data/certs \
    /data/www

# ===== 7. 澶嶅埗閰嶇疆鏂囦欢 =====
COPY conf/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY conf/modsecurity.conf /etc/modsecurity.d/modsecurity.conf
COPY conf/crs-setup.conf /usr/local/modsecurity-crs/crs-setup.conf
COPY conf/default.conf.template /etc/nginx/templates/default.conf.template
COPY conf/upstream.conf.template /etc/nginx/templates/upstream.conf.template
COPY rules/custom-rules.conf /etc/modsecurity.d/rules/custom-rules.conf
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# ===== 8. 澶嶅埗 ModSecurity 鎺ㄨ崘鐨?unicode.mapping =====
RUN cp /usr/local/modsecurity/share/modsecurity/unicode.mapping /etc/modsecurity.d/ 2>/dev/null || true

# ===== 9. 鏉冮檺涓庡彲鎵ц =====
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && chown -R nobody:nogroup /var/cache/nginx /var/log/modsecurity \
    && ln -sf /dev/stdout /var/log/modsecurity/audit.log \
    && ln -sf /dev/stdout /var/log/modsecurity/debug.log

# ===== 10. 鏆撮湶绔彛 =====
EXPOSE 80 443

# ===== 11. 鍋ュ悍妫€鏌?=====
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1/health || exit 1

# ===== 12. 宸ヤ綔鐩綍涓庡叆鍙?=====
WORKDIR /usr/local/openresty/nginx

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["openresty", "-g", "daemon off;"]
