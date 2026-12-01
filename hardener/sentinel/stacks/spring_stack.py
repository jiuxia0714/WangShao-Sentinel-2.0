# -*- coding: utf-8 -*-
"""
Java Spring Boot 技术栈适配器。

生成一个 Servlet Filter 与自动配置类，通过 Spring Boot 的
AutoConfiguration.imports 自动生效，零侵入业务代码。
"""
import os
import re

from ..common import read_text_safe, walk_files, write_text
from .base import StackAdapter
from .static_checks import scan_file

BASE_PKG = "com.wangsao.sentinel"
PKG_PATH = BASE_PKG.replace(".", "/")

FILTER_JAVA = '''package com.wangsao.sentinel;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 望哨安全过滤器（自动生成，请勿删除）。
 * 叠加安全响应头、按 IP 限流与请求体大小限制，不修改业务逻辑。
 */
public class SentinelSecurityFilter extends OncePerRequestFilter {

    private static final long WINDOW_MS = 60_000L;
    private static final int MAX_REQUESTS = 120;
    private static final long MAX_BODY = 10L * 1024 * 1024;

    private static final Map<String, Deque<Long>> HITS = new ConcurrentHashMap<>();

    private static final String CSP =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
      + "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
      + "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp,
                                    FilterChain chain) throws ServletException, IOException {
        String ip = clientIp(req);

        if (!allow(ip)) {
            writeJson(resp, 429, "请求过于频繁，请稍后再试");
            return;
        }
        if (req.getContentLengthLong() > MAX_BODY) {
            writeJson(resp, 413, "请求体过大");
            return;
        }

        resp.setHeader("X-Content-Type-Options", "nosniff");
        resp.setHeader("X-Frame-Options", "DENY");
        resp.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
        resp.setHeader("X-XSS-Protection", "1; mode=block");
        resp.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
        resp.setHeader("Content-Security-Policy", CSP);

        chain.doFilter(req, resp);
    }

    private static String clientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isEmpty()) {
            return xff.split(",")[0].trim();
        }
        return req.getRemoteAddr();
    }

    private static boolean allow(String ip) {
        long now = System.currentTimeMillis();
        Deque<Long> dq = HITS.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (dq) {
            while (!dq.isEmpty() && now - dq.peekFirst() > WINDOW_MS) {
                dq.pollFirst();
            }
            if (dq.size() >= MAX_REQUESTS) {
                return false;
            }
            dq.addLast(now);
        }
        return true;
    }

    private static void writeJson(HttpServletResponse resp, int code, String msg)
            throws IOException {
        resp.setStatus(code);
        resp.setContentType("application/json;charset=UTF-8");
        resp.getWriter().write("{\\"code\\":" + code + ",\\"msg\\":\\"" + msg + "\\"}");
    }
}
'''

AUTOCONFIG_JAVA = '''package com.wangsao.sentinel;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;

/**
 * 望哨自动配置（自动生成）。注册安全过滤器，业务代码无需任何改动。
 */
@AutoConfiguration
public class SentinelAutoConfiguration {

    @Bean
    public FilterRegistrationBean<SentinelSecurityFilter> wangsaoSecurityFilter() {
        FilterRegistrationBean<SentinelSecurityFilter> bean = new FilterRegistrationBean<>();
        bean.setFilter(new SentinelSecurityFilter());
        bean.addUrlPatterns("/*");
        bean.setOrder(1);
        return bean;
    }
}
'''

IMPORTS_FILE = BASE_PKG + ".SentinelAutoConfiguration\n"

_POM_RE = re.compile(r"spring-boot", re.I)
_APP_RE = re.compile(r"@SpringBootApplication")
_JAVA_EXT = {".java", ".kt", ".gradle", ".xml", ".properties", ".yml", ".yaml"}


class SpringStack(StackAdapter):
    key = "spring"
    label = "Java Spring Boot"
    language = "java"

    def detect(self, project_dir):
        has_boot = False
        for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            p = os.path.join(project_dir, name)
            if os.path.isfile(p):
                content, _ = read_text_safe(p)
                if content and _POM_RE.search(content):
                    has_boot = True
                    break
        if not has_boot:
            return False
        for ap, rp in walk_files(project_dir):
            if rp.endswith(".java"):
                content, _ = read_text_safe(ap)
                if content and _APP_RE.search(content):
                    return True
        return has_boot

    def harden(self, project_dir, findings):
        # 静态检测
        for ap, rp in walk_files(project_dir):
            ext = os.path.splitext(rp)[1].lower()
            if ext in {".java", ".kt"}:
                content, _ = read_text_safe(ap)
                if content:
                    scan_file(rp, content, findings)

        # 源码根目录：优先 src/main/java，其次 src/main/kotlin
        src_root = os.path.join(project_dir, "src", "main", "java")
        if not os.path.isdir(src_root):
            src_root = os.path.join(project_dir, "src", "main", "kotlin")
        if not os.path.isdir(src_root):
            src_root = os.path.join(project_dir, "src", "main", "java")
        pkg_dir = os.path.join(src_root, *PKG_PATH.split("/"))

        write_text(os.path.join(pkg_dir, "SentinelSecurityFilter.java"), FILTER_JAVA)
        write_text(os.path.join(pkg_dir, "SentinelAutoConfiguration.java"), AUTOCONFIG_JAVA)

        # AutoConfiguration.imports 必须位于 classpath（src/main/resources），
        # 放在 src/main/java 下不会被 Spring Boot 发现。
        resources_root = os.path.join(project_dir, "src", "main", "resources")
        meta_dir = os.path.join(resources_root, "META-INF", "spring")
        write_text(
            os.path.join(meta_dir, "org.springframework.boot.autoconfigure.AutoConfiguration.imports"),
            IMPORTS_FILE,
        )

        artifacts = [
            "src/main/java/%s/SentinelSecurityFilter.java" % PKG_PATH,
            "src/main/java/%s/SentinelAutoConfiguration.java" % PKG_PATH,
            "src/main/resources/META-INF/spring/"
            "org.springframework.boot.autoconfigure.AutoConfiguration.imports",
        ]
        findings.add("info", "安全过滤器", artifacts[0],
                     "已生成 Spring 安全过滤器（安全头 / 限流 / 请求体限制）",
                     status="auto-fixed")
        findings.add("info", "自动配置", artifacts[2],
                     "已通过 AutoConfiguration.imports 自动装配，无需修改业务代码",
                     status="auto-fixed")
        findings.add("info", "兼容性提示", "/",
                     "生成代码使用 jakarta.servlet（Spring Boot 3.x）；若为 Boot 2.x 请改为 javax.servlet",
                     status="manual")

        return {"stack": self.key, "label": self.label, "entry": None,
                "artifacts": artifacts, "registered": True}
