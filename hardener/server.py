# -*- coding: utf-8 -*-
"""
望哨 Sentinel 2.0 · 本地服务 / Web 版 / 桌面窗口。

用法：
    python server.py                 启动桌面窗口（pywebview）
    python server.py --web           仅浏览器模式（本机）
    python server.py --web --host 0.0.0.0 --port 18765   Web 版（可被局域网访问）
"""
import argparse
import os
import sys
import tempfile
import threading
import time
import urllib.request

from flask import Flask, jsonify, request, send_file

BASE_DIR = getattr(sys, "_MEIPASS", os.path.abspath(os.path.dirname(__file__)))
WEB_DIR = os.path.join(BASE_DIR, "web")
WORK_BASE = os.path.join(tempfile.gettempdir(), "wangsao-work")
os.makedirs(WORK_BASE, exist_ok=True)

TASKS = {}
DEFAULT_PORT = 18765

app = Flask(__name__, static_folder=WEB_DIR, static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024


@app.route("/")
def index():
    return send_file(os.path.join(WEB_DIR, "index.html"))


@app.route("/api/version")
def version():
    from sentinel import __version__
    return jsonify({"code": 200, "version": __version__, "edition": "Sentinel 2.0"})


@app.route("/api/stacks")
def stacks():
    from sentinel.stacks import available_stacks
    return jsonify({"code": 200, "stacks": available_stacks()})


@app.route("/api/harden", methods=["POST"])
def api_harden():
    fe = request.files.get("frontend")
    be = request.files.get("backend")
    if not fe and not be:
        return jsonify({"code": 400, "msg": "请至少上传前端或后端代码"}), 400

    from sentinel.engine import run_hardening
    try:
        result = run_hardening(
            WORK_BASE,
            frontend_file=fe if fe else None,
            backend_file=be if be else None,
            stack=request.form.get("stack", "auto"),
            verify_url=(request.form.get("verify_url") or "").strip() or None,
            use_semgrep=request.form.get("semgrep", "1") != "0",
        )
    except Exception as e:  # 保证前端能拿到可读错误，而不是 500 空白
        return jsonify({"code": 500, "msg": "加固失败：%s" % e}), 500

    TASKS[result["task_id"]] = result
    return jsonify({
        "code": 200,
        "task_id": result["task_id"],
        "summary": result["summary"],
        "stats": result["stats"],
        "report": result["report"],
    })


@app.route("/api/download/<task_id>")
def download(task_id):
    r = TASKS.get(task_id)
    if not r or not os.path.exists(r["zip_path"]):
        return jsonify({"code": 404, "msg": "结果不存在或已被清理"}), 404
    return send_file(r["zip_path"], as_attachment=True, download_name="望哨加固结果.zip")


@app.route("/api/report/<task_id>")
def view_report(task_id):
    r = TASKS.get(task_id)
    if not r:
        return jsonify({"code": 404, "msg": "结果不存在"}), 404
    return send_file(os.path.join(r["output_dir"], r["report"]["html"]))


def main():
    parser = argparse.ArgumentParser(description="望哨 Sentinel 2.0 加固工具")
    parser.add_argument("--web", action="store_true", help="浏览器模式（不打开桌面窗口）")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="监听端口")
    parser.add_argument("--debug", action="store_true", help="调试模式")
    args = parser.parse_args()

    if args.web:
        print("望哨 Web 版：http://%s:%s/" % (args.host, args.port))
        app.run(host=args.host, port=args.port, threaded=True,
                use_reloader=False, debug=args.debug)
        return

    t = threading.Thread(target=lambda: app.run(
        host="127.0.0.1", port=args.port, threaded=True,
        use_reloader=False, debug=False), daemon=True)
    t.start()

    for _ in range(40):
        try:
            urllib.request.urlopen("http://127.0.0.1:%s/" % args.port, timeout=1)
            break
        except Exception:
            time.sleep(0.3)

    import webview
    webview.create_window(
        "望哨 Sentinel 2.0 · 自动加固工具",
        "http://127.0.0.1:%s/" % args.port,
        width=1200, height=860, min_size=(1000, 700),
        background_color="#0c1130",
    )
    webview.start()


if __name__ == "__main__":
    main()
