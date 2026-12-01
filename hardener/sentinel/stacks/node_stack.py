# -*- coding: utf-8 -*-
"""
Node.js 技术栈适配器（Express / Koa）。

生成一个 CommonJS 中间件文件，并在应用入口自动 app.use(...)，
支持 ESM（package.json type=module）与 CJS 两种模块体系。
"""
import json
import os
import re

from ..common import read_text_safe, walk_files, write_text
from .base import StackAdapter
from .static_checks import scan_file

MARK = "wangsao-sentinel:installed"

MIDDLEWARE = r"""/* 望哨安全中间件（自动生成，请勿删除）
 * 叠加安全响应头、按 IP 限流与请求体大小限制，不修改业务逻辑。
 */
'use strict';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-XSS-Protection': '1; mode=block',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " +
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
};

const DEFAULTS = { windowMs: 60000, maxRequests: 120, maxBody: 10 * 1024 * 1024 };
const hits = new Map();

function clientIp(req) {
  const xff = req.headers && req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function allow(ip, opt) {
  const now = Date.now();
  let arr = hits.get(ip);
  if (!arr) { arr = []; hits.set(ip, arr); }
  while (arr.length && now - arr[0] > opt.windowMs) arr.shift();
  if (arr.length >= opt.maxRequests) return false;
  arr.push(now);
  return true;
}

function setHeaders(res) {
  Object.keys(SECURITY_HEADERS).forEach((k) => {
    if (typeof res.setHeader === 'function') res.setHeader(k, SECURITY_HEADERS[k]);
  });
}

function express(options) {
  const opt = Object.assign({}, DEFAULTS, options || {});
  return function wangsaoExpress(req, res, next) {
    const ip = clientIp(req);
    if (!allow(ip, opt)) {
      res.status(429).json({ code: 429, msg: '请求过于频繁，请稍后再试' });
      return;
    }
    const len = parseInt((req.headers && req.headers['content-length']) || '0', 10);
    if (len > opt.maxBody) {
      res.status(413).json({ code: 413, msg: '请求体过大' });
      return;
    }
    setHeaders(res);
    next();
  };
}

function koa(options) {
  const opt = Object.assign({}, DEFAULTS, options || {});
  return async function wangsaoKoa(ctx, next) {
    const ip = clientIp(ctx.req);
    if (!allow(ip, opt)) {
      ctx.status = 429;
      ctx.body = { code: 429, msg: '请求过于频繁，请稍后再试' };
      return;
    }
    const len = parseInt(ctx.get('content-length') || '0', 10);
    if (len > opt.maxBody) {
      ctx.status = 413;
      ctx.body = { code: 413, msg: '请求体过大' };
      return;
    }
    await next();
    Object.keys(SECURITY_HEADERS).forEach((k) => ctx.set(k, SECURITY_HEADERS[k]));
  };
}

module.exports = { express, koa, SECURITY_HEADERS };
"""

EXPRESS_RE = re.compile(
    r"^[ \t]*(?:const|let|var)\s+(\w+)\s*=\s*(?:express\s*\(\s*\)|require\(\s*['\"]express['\"]\s*\)\s*\(\s*\))",
    re.M,
)
KOA_RE = re.compile(
    r"^[ \t]*(?:const|let|var)\s+(\w+)\s*=\s*new\s+Koa\s*\(\s*\)", re.M
)

ENTRY_CANDIDATES = [
    "app.js", "server.js", "index.js", "main.js",
    "src/app.js", "src/server.js", "src/index.js",
    "app.mjs", "src/app.mjs", "src/index.mjs",
]


def _read_package(project_dir):
    p = os.path.join(project_dir, "package.json")
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _find_entry(project_dir, pkg):
    main = pkg.get("main")
    if main and os.path.isfile(os.path.join(project_dir, main)):
        return main.replace("\\", "/")
    for name in ENTRY_CANDIDATES:
        if os.path.isfile(os.path.join(project_dir, name)):
            return name
    for ap, rp in walk_files(project_dir):
        if rp.endswith((".js", ".mjs", ".cjs")) and "node_modules/" not in rp:
            content, _ = read_text_safe(ap)
            if content and (EXPRESS_RE.search(content) or KOA_RE.search(content)):
                return rp
    return None


class NodeStack(StackAdapter):
    key = "node"
    label = "Node.js (Express/Koa)"
    language = "javascript"

    def detect(self, project_dir):
        pkg = _read_package(project_dir)
        deps = {}
        deps.update(pkg.get("dependencies") or {})
        deps.update(pkg.get("devDependencies") or {})
        if "express" in deps or "koa" in deps or "@koa/router" in deps:
            return True
        for ap, rp in walk_files(project_dir):
            if rp.endswith((".js", ".mjs")) and "node_modules/" not in rp:
                content, _ = read_text_safe(ap)
                if content and re.search(r"require\(\s*['\"](express|koa)['\"]\s*\)", content):
                    return True
        return False

    def harden(self, project_dir, findings):
        pkg = _read_package(project_dir)
        is_esm = pkg.get("type") == "module"
        entry_rp = _find_entry(project_dir, pkg)

        for ap, rp in walk_files(project_dir):
            if "node_modules/" in rp:
                continue
            if rp.endswith((".js", ".mjs", ".cjs", ".ts")):
                content, _ = read_text_safe(ap)
                if content:
                    scan_file(rp, content, findings)

        mw_rel = "wangsao-sentinel.cjs"
        write_text(os.path.join(project_dir, mw_rel), MIDDLEWARE)
        artifacts = [mw_rel]
        findings.add("info", "安全中间件", mw_rel,
                     "已生成 Node.js 安全中间件（安全头 / 限流 / 请求体限制）",
                     status="auto-fixed")

        registered = False
        if not entry_rp:
            findings.add("medium", "入口探测", "/",
                         "未找到 Express/Koa 应用入口，请手动 app.use(require('./wangsao-sentinel.cjs').express())",
                         status="manual")
        else:
            entry_abs = os.path.join(project_dir, entry_rp)
            content, _ = read_text_safe(entry_abs)
            if content and MARK in content:
                registered = True
            elif content:
                rel_mod = os.path.relpath(project_dir, os.path.dirname(entry_abs))
                rel_mod = rel_mod.replace("\\", "/")
                if not rel_mod.startswith("."):
                    rel_mod = "./" + rel_mod
                if rel_mod == ".":
                    rel_mod = "./wangsao-sentinel.cjs"
                elif not rel_mod.endswith(".cjs"):
                    rel_mod = rel_mod + "/wangsao-sentinel.cjs"

                m_express = EXPRESS_RE.search(content)
                m_koa = KOA_RE.search(content)
                m = m_express or m_koa
                if not m:
                    findings.add("medium", "中间件注册", entry_rp,
                                 "未能定位应用实例创建语句，已生成中间件文件，请手工注册",
                                 status="manual")
                else:
                    var = m.group(1)
                    kind = "express" if m_express else "koa"
                    if is_esm:
                        header = ('import wangsaoSentinel from "%s"; /* %s */\n'
                                  % (rel_mod, MARK))
                        content = header + content
                        call = "wangsaoSentinel.%s()" % kind
                    else:
                        call = 'require("%s").%s()' % (rel_mod, kind)
                    line = "app.use(%s); /* %s */" % (call, MARK)
                    line = line.replace("app.use", "%s.use" % var, 1)
                    # 重新定位插入点（ESM 已在头部插入一行，需重新计算）
                    m2 = (EXPRESS_RE.search(content) if kind == "express"
                          else KOA_RE.search(content))
                    insert_at = m2.end()
                    end_of_line = content.find("\n", insert_at)
                    if end_of_line == -1:
                        end_of_line = len(content)
                    content = content[:end_of_line + 1] + line + "\n" + content[end_of_line + 1:]
                    write_text(entry_abs, content)
                    registered = True
                    findings.add("info", "中间件注册", entry_rp,
                                 "已在入口自动注册安全中间件（变量 %s，%s）" % (var, kind),
                                 status="auto-fixed")

        return {"stack": self.key, "label": self.label, "entry": entry_rp,
                "artifacts": artifacts, "registered": registered}
