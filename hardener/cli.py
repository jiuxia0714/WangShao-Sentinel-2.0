# -*- coding: utf-8 -*-
"""
望哨 Sentinel 2.0 · 命令行加固入口。

示例：
    python cli.py --backend ./backend.zip --frontend ./frontend.zip --out ./out
    python cli.py --backend ./my-spring --stack spring
    python cli.py --backend ./api.zip --verify-url http://127.0.0.1:8080
"""
import argparse
import json
import os
import shutil
import sys

from sentinel.engine import run_hardening
from sentinel.stacks import available_stacks


def _print_summary(result):
    s = result["summary"]
    sev, st = s["by_severity"], s["by_status"]
    be = result["stats"]["backend"]
    fe = result["stats"]["frontend"]
    print("")
    print("=" * 62)
    print("  望哨 Sentinel 2.0 · 加固完成")
    print("=" * 62)
    print("  技术栈      : %s" % be.get("label", "-"))
    print("  加固入口    : %s" % (be.get("entry") or "-"))
    print("  前端框架    : %s（构建工具 %s）" % (fe.get("framework") or "未提供",
                                                fe.get("build_tool") or "-"))
    print("  问题总数    : %s" % s["total"])
    print("  已自动加固  : %s" % st["auto-fixed"])
    print("  需人工确认  : %s" % st["manual"])
    print("  严重/高危   : %s" % (sev["critical"] + sev["high"]))
    print("  中危        : %s" % sev["medium"])
    print("  静态扫描    : %s" % ("Semgrep" if result["stats"]["semgrep"].get("engine") == "semgrep"
                                  else "内置规则"))
    print("  加固后验证  : %s" % ("已执行" if result["stats"]["nuclei"].get("executed") else "未执行"))
    print("-" * 62)
    print("  结果目录    : %s" % result["output_dir"])
    print("  报告        : %s" % os.path.join(result["output_dir"], result["report"]["html"]))
    print("  结果压缩包  : %s" % result["zip_path"])
    print("=" * 62)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="wangsao",
        description="望哨 Sentinel 2.0 · Web 源代码自动加固工具",
    )
    parser.add_argument("--frontend", help="前端代码 ZIP 或目录")
    parser.add_argument("--backend", help="后端代码 ZIP 或目录")
    parser.add_argument("--out", default="./wangsao-out", help="工作目录（默认 ./wangsao-out）")
    parser.add_argument("--stack", default="auto",
                        help="指定后端技术栈：auto/flask/spring/node/php/go/generic")
    parser.add_argument("--verify-url", help="加固后验证地址（需要已运行的应用）")
    parser.add_argument("--no-semgrep", action="store_true", help="禁用 Semgrep，仅用内置规则")
    parser.add_argument("--semgrep-registry", help="追加 Semgrep 官方规则包，如 p/owasp-top-ten")
    parser.add_argument("--list-stacks", action="store_true", help="列出支持的技术栈")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出结果")
    args = parser.parse_args(argv)

    if args.list_stacks:
        for item in available_stacks():
            print("%-10s %s" % (item["key"], item["label"]))
        return 0

    if not args.frontend and not args.backend:
        parser.error("请至少提供 --frontend 或 --backend")

    for label, path in (("frontend", args.frontend), ("backend", args.backend)):
        if path and not os.path.exists(path):
            parser.error("%s 路径不存在：%s" % (label, path))

    os.makedirs(args.out, exist_ok=True)
    result = run_hardening(
        args.out,
        frontend_file=args.frontend,
        backend_file=args.backend,
        stack=args.stack,
        verify_url=args.verify_url,
        use_semgrep=not args.no_semgrep,
        semgrep_registry=args.semgrep_registry,
    )

    if args.json:
        print(json.dumps({
            "task_id": result["task_id"],
            "summary": result["summary"],
            "stats": result["stats"],
            "report": result["report"],
            "zip_path": result["zip_path"],
            "output_dir": result["output_dir"],
        }, ensure_ascii=False, indent=2))
    else:
        _print_summary(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
