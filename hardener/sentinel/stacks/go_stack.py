# -*- coding: utf-8 -*-
"""
Go 技术栈适配器（Gin / Echo）。

在入口文件同级生成中间件文件（保持同一 package），
并在路由初始化语句后自动 Use(...)，业务代码零改动。
"""
import os
import re

from ..common import read_text_safe, walk_files, write_text
from .base import StackAdapter
from .static_checks import scan_file

MARK = "wangsao-sentinel:installed"

GIN_MW = r"""package __PKG__

// 望哨安全中间件（自动生成，请勿删除）—— Gin 版本。
// 叠加安全响应头、按 IP 限流与请求体大小限制，不修改业务逻辑。

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	wangsaoWindow   = 60 * time.Second
	wangsaoLimit    = 120
	wangsaoMaxBody  = 10 * 1024 * 1024
	wangsaoCSP      = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)

var (
	wangsaoMu   sync.Mutex
	wangsaoHits = make(map[string][]time.Time)
)

func wangsaoClientIP(c *gin.Context) string {
	if xff := c.GetHeader("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return c.ClientIP()
}

// WangsaoSentinel 返回 Gin 全局中间件。
func WangsaoSentinel() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := wangsaoClientIP(c)
		now := time.Now()

		wangsaoMu.Lock()
		kept := wangsaoHits[ip][:0]
		for _, t := range wangsaoHits[ip] {
			if now.Sub(t) < wangsaoWindow {
				kept = append(kept, t)
			}
		}
		if len(kept) >= wangsaoLimit {
			wangsaoHits[ip] = kept
			wangsaoMu.Unlock()
			c.AbortWithStatusJSON(http.StatusTooManyRequests,
				gin.H{"code": 429, "msg": "请求过于频繁，请稍后再试"})
			return
		}
		wangsaoHits[ip] = append(kept, now)
		wangsaoMu.Unlock()

		if c.Request.ContentLength > wangsaoMaxBody {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge,
				gin.H{"code": 413, "msg": "请求体过大"})
			return
		}

		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Header("X-XSS-Protection", "1; mode=block")
		c.Header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		c.Header("Content-Security-Policy", wangsaoCSP)

		c.Next()
	}
}
"""

ECHO_MW = r"""package __PKG__

// 望哨安全中间件（自动生成，请勿删除）—— Echo 版本。
// 叠加安全响应头、按 IP 限流与请求体大小限制，不修改业务逻辑。

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

const (
	wangsaoWindow  = 60 * time.Second
	wangsaoLimit   = 120
	wangsaoMaxBody = 10 * 1024 * 1024
	wangsaoCSP     = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)

var (
	wangsaoMu   sync.Mutex
	wangsaoHits = make(map[string][]time.Time)
)

func wangsaoClientIP(c echo.Context) string {
	if xff := c.Request().Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return c.RealIP()
}

// WangsaoSentinelEcho 返回 Echo 全局中间件。
func WangsaoSentinelEcho(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		ip := wangsaoClientIP(c)
		now := time.Now()

		wangsaoMu.Lock()
		kept := wangsaoHits[ip][:0]
		for _, t := range wangsaoHits[ip] {
			if now.Sub(t) < wangsaoWindow {
				kept = append(kept, t)
			}
		}
		if len(kept) >= wangsaoLimit {
			wangsaoHits[ip] = kept
			wangsaoMu.Unlock()
			return c.JSON(http.StatusTooManyRequests,
				map[string]interface{}{"code": 429, "msg": "请求过于频繁，请稍后再试"})
		}
		wangsaoHits[ip] = append(kept, now)
		wangsaoMu.Unlock()

		if c.Request().ContentLength > wangsaoMaxBody {
			return c.JSON(http.StatusRequestEntityTooLarge,
				map[string]interface{}{"code": 413, "msg": "请求体过大"})
		}

		c.Response().Header().Set("X-Content-Type-Options", "nosniff")
		c.Response().Header().Set("X-Frame-Options", "DENY")
		c.Response().Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Response().Header().Set("X-XSS-Protection", "1; mode=block")
		c.Response().Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		c.Response().Header().Set("Content-Security-Policy", wangsaoCSP)

		return next(c)
	}
}
"""

GIN_ROUTER_RE = re.compile(
    r"^[ \t]*(\w+)\s*:?=\s*gin\.(?:Default|New)\s*\(\s*\)", re.M
)
ECHO_ROUTER_RE = re.compile(
    r"^[ \t]*(\w+)\s*:?=\s*echo\.New\s*\(\s*\)", re.M
)
PACKAGE_RE = re.compile(r"^package\s+(\w+)", re.M)


def _detect_framework(project_dir):
    for ap, rp in walk_files(project_dir):
        if not rp.endswith(".go") or "vendor/" in rp:
            continue
        content, _ = read_text_safe(ap)
        if not content:
            continue
        if "github.com/gin-gonic/gin" in content:
            return "gin"
        if "github.com/labstack/echo" in content:
            return "echo"
    mod = os.path.join(project_dir, "go.mod")
    if os.path.isfile(mod):
        content, _ = read_text_safe(mod)
        if content:
            if "gin-gonic/gin" in content:
                return "gin"
            if "labstack/echo" in content:
                return "echo"
    return None


def _find_main(project_dir):
    candidates = []
    for ap, rp in walk_files(project_dir):
        if not rp.endswith(".go") or "vendor/" in rp:
            continue
        content, _ = read_text_safe(ap)
        if not content:
            continue
        if re.search(r"func\s+main\s*\(\s*\)", content):
            candidates.append((rp, ap, content))
    for rp, ap, content in candidates:
        if GIN_ROUTER_RE.search(content) or ECHO_ROUTER_RE.search(content):
            return rp, ap, content
    if candidates:
        return candidates[0]
    return None, None, None


class GoStack(StackAdapter):
    key = "go"
    label = "Go (Gin/Echo)"
    language = "go"

    def detect(self, project_dir):
        return _detect_framework(project_dir) is not None

    def harden(self, project_dir, findings):
        framework = _detect_framework(project_dir) or "gin"

        for ap, rp in walk_files(project_dir):
            if rp.endswith(".go") and "vendor/" not in rp:
                content, _ = read_text_safe(ap)
                if content:
                    scan_file(rp, content, findings)

        entry_rp, entry_abs, content = _find_main(project_dir)
        artifacts = []
        registered = False

        if not entry_abs:
            findings.add("medium", "入口探测", "/",
                         "未找到包含 func main() 的 Go 入口文件", status="manual")
            return {"stack": self.key, "label": self.label, "entry": None,
                    "artifacts": [], "registered": False}

        m = PACKAGE_RE.search(content)
        pkg = m.group(1) if m else "main"
        mw_dir = os.path.dirname(entry_abs)
        mw_name = "wangsao_sentinel.go"
        template = GIN_MW if framework == "gin" else ECHO_MW
        write_text(os.path.join(mw_dir, mw_name), template.replace("__PKG__", pkg))
        artifacts.append(os.path.relpath(os.path.join(mw_dir, mw_name), project_dir)
                         .replace("\\", "/"))
        findings.add("info", "安全中间件", artifacts[0],
                     "已生成 Go 安全中间件（%s，安全头 / 限流 / 请求体限制）" % framework,
                     status="auto-fixed")

        if MARK in content:
            registered = True
        else:
            if framework == "gin":
                rm = GIN_ROUTER_RE.search(content)
                call = "%s.Use(WangsaoSentinel())" % (rm.group(1) if rm else "r")
            else:
                rm = ECHO_ROUTER_RE.search(content)
                call = "%s.Use(WangsaoSentinelEcho)" % (rm.group(1) if rm else "e")

            if rm:
                end = content.find("\n", rm.end())
                if end == -1:
                    end = len(content)
                content = content[:end + 1] + call + " /* %s */\n" % MARK + content[end + 1:]
                write_text(entry_abs, content)
                registered = True
                findings.add("info", "中间件注册", entry_rp,
                             "已在路由初始化后自动注册：%s" % call, status="auto-fixed")
            else:
                findings.add("medium", "中间件注册", entry_rp,
                             "未定位到路由初始化语句，请手动执行 %s" % call,
                             status="manual")

        return {"stack": self.key, "label": self.label, "entry": entry_rp,
                "artifacts": artifacts, "registered": registered}
