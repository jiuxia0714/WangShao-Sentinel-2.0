# -*- coding: utf-8 -*-
"""Python Flask 技术栈适配器：生成自包含安全中间件并自动注册。"""
import json
import os
import re

from ..common import read_text_safe, walk_files, write_text
from ..waf_assets import SECURITY_HEADERS
from .base import StackAdapter
from .static_checks import scan_file

FLASK_RE = re.compile(r"^[ \t]*(\w+)[ \t]*=[ \t]*Flask\s*\(", re.M)
MAIN_RE = re.compile(r"^[ \t]*if\s+__name__\s*==\s*[\"']__main__[\"']", re.M)
MARK = "望哨安全加固"
ENTRY_PRIORITY = ["app.py", "wsgi.py", "main.py", "run.py", "server.py", "application.py"]

MIDDLEWARE = '''# -*- coding: utf-8 -*-
"""
文件名：wangsao_security.py
望哨安全中间件（自动生成，请勿删除）。通过 install(app) 注册，
叠加安全响应头、请求体大小限制、速率限制与统一错误处理，不改动业务逻辑。
"""
import time
import threading
from collections import defaultdict, deque
from flask import request, jsonify, make_response

DEFAULT_CONFIG = {
    "max_content_length": 10 * 1024 * 1024,
    "rate_limit": 120,
    "rate_window": 60,
    "trust_proxy": True,
}

_SECURITY_HEADERS = __HEADERS__

_HITS = defaultdict(deque)
_LOCK = threading.Lock()


def _client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def install(app, config=None):
    cfg = dict(DEFAULT_CONFIG)
    if config:
        cfg.update(config)

    app.config["MAX_CONTENT_LENGTH"] = cfg["max_content_length"]
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    @app.before_request
    def _wangsao_before():
        now = time.time()
        with _LOCK:
            dq = _HITS[_client_ip()]
            while dq and dq[0] < now - cfg["rate_window"]:
                dq.popleft()
            if len(dq) >= cfg["rate_limit"]:
                resp = jsonify({"code": 429, "msg": "请求过于频繁，请稍后再试"})
                resp.status_code = 429
                return resp
            dq.append(now)
        return None

    @app.after_request
    def _wangsao_after(resp):
        for k, v in _SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        return resp

    def _safe_error(code, msg):
        if request.path.startswith("/api"):
            resp = jsonify({"code": code, "msg": msg})
            resp.status_code = code
            return resp
        return make_response("<h1>%d</h1><p>%s</p>" % (code, msg), code)

    @app.errorhandler(400)
    def _h400(e): return _safe_error(400, "请求参数错误")

    @app.errorhandler(403)
    def _h403(e): return _safe_error(403, "请求被拒绝")

    @app.errorhandler(404)
    def _h404(e): return _safe_error(404, "资源不存在")

    @app.errorhandler(500)
    def _h500(e): return _safe_error(500, "服务器内部错误")

    return app
'''


def _find_entry(py_files):
    hits = []
    for rp, content in py_files:
        m = FLASK_RE.search(content)
        if m:
            hits.append((rp, m.group(1)))
    if not hits:
        return None, None
    for name in ENTRY_PRIORITY:
        for rp, var in hits:
            if os.path.basename(rp).lower() == name:
                return rp, var
    return hits[0]


def _inject(content, app_var):
    if MARK in content:
        return content, False
    block = (
        "\n# ===== {mark}（自动注入，请勿删除）=====\n"
        "try:\n"
        "    import os as _wangsao_os, sys as _wangsao_sys\n"
        "    _wangsao_sys.path.insert(\n"
        "        0, _wangsao_os.path.dirname(_wangsao_os.path.abspath(__file__)))\n"
        "    from wangsao_security import install as _wangsao_install\n"
        "    _wangsao_install({var})\n"
        "except Exception:\n"
        "    pass\n"
        "# ===== {mark}结束 =====\n"
    ).format(mark=MARK, var=app_var)
    m = MAIN_RE.search(content)
    if m:
        i = m.start()
        return content[:i] + block + content[i:], True
    return content + block, True


class FlaskStack(StackAdapter):
    key = "flask"
    label = "Python Flask"
    language = "python"

    def detect(self, project_dir):
        for ap, rp in walk_files(project_dir):
            if not rp.lower().endswith(".py"):
                continue
            content, _ = read_text_safe(ap)
            if content and FLASK_RE.search(content):
                return True
        return False

    def harden(self, project_dir, findings):
        py_files = []
        for ap, rp in walk_files(project_dir):
            if not rp.lower().endswith(".py"):
                continue
            content, _ = read_text_safe(ap)
            if content is None:
                continue
            py_files.append((rp, content, ap))
            scan_file(rp, content, findings)

        entry_rp, app_var = _find_entry([(rp, c) for rp, c, _ in py_files])
        artifacts = []

        if entry_rp:
            # 中间件必须与入口文件同目录，否则 `import wangsao_security` 找不到
            entry_ap = next((ap for rp, _c, ap in py_files if rp == entry_rp), None)
            mw_dir = os.path.dirname(entry_ap) if entry_ap else project_dir
            mw = os.path.join(mw_dir, "wangsao_security.py")
            write_text(mw, MIDDLEWARE.replace(
                "__HEADERS__", json.dumps(SECURITY_HEADERS, ensure_ascii=False, indent=4)))
            mw_rp = os.path.relpath(mw, project_dir).replace("\\", "/")
            artifacts.append(mw_rp)
            findings.add("info", "安全中间件", mw_rp,
                         "已生成自包含安全中间件（安全头/限流/请求体限制/错误处理）",
                         status="auto-fixed")

            for rp, content, ap in py_files:
                if rp != entry_rp:
                    continue
                new_content, injected = _inject(content, app_var)
                if injected:
                    write_text(ap, new_content)
                    findings.add("info", "中间件注册", rp,
                                 "已在入口自动注册安全中间件（Flask 实例 %s）" % app_var,
                                 status="auto-fixed")
                break
        else:
            findings.add("medium", "入口探测", "/",
                         "未找到 Flask 应用实例，已跳过中间件注册", status="manual")

        return {"stack": self.key, "label": self.label, "entry": entry_rp,
                "artifacts": artifacts, "registered": bool(entry_rp)}
