# -*- coding: utf-8 -*-
"""
加固主流程：

    解压输入 → 前端加固 → 后端技术栈识别与加固 → WAF 资产
             → 静态扫描 / 加固后验证 → 报告 → 结果 ZIP

所有步骤只新增或叠加文件，不改变业务代码逻辑。
"""
import os

from .common import FindingList, Workspace, copy_tree, extract_upload, make_zip
from .frontend import harden_frontend
from .nuclei_verify import run_nuclei
from .report import build_report
from .semgrep_scan import run_semgrep
from .stacks import detect_stack, get_stack
from .waf_assets import generate_waf_assets


def run_hardening(work_base, frontend_file=None, backend_file=None,
                  stack="auto", verify_url=None,
                  use_semgrep=True, semgrep_registry=None):
    """
    frontend_file / backend_file：Werkzeug FileStorage 或本地路径，可只传其一。
    返回结果 dict（统计、报告路径、结果 ZIP 路径）。
    """
    ws = Workspace(work_base)
    findings = FindingList()

    has_fe = bool(frontend_file)
    has_be = bool(backend_file)

    if has_fe:
        extract_upload(frontend_file, ws.in_frontend)
    if has_be:
        extract_upload(backend_file, ws.in_backend)

    fe_stats = {"files": 0, "csp_injected": 0, "framework": None,
                "build_tool": None, "plugins": []}
    be_stats = {"stack": "generic", "label": "未提供后端", "entry": None,
                "artifacts": [], "registered": False}
    semgrep_stats = {"available": False, "engine": "builtin", "findings": 0,
                     "error": "未提供后端代码"}
    nuclei_stats = {"available": False, "executed": False, "target": verify_url,
                    "matched": 0, "error": "未提供验证地址"}

    if has_fe:
        fe_stats = harden_frontend(ws.in_frontend, ws.out_frontend, findings)

    waf_assets = []
    if has_be:
        # 静态扫描针对“原始代码”，结果更贴近用户实际项目
        semgrep_stats = run_semgrep(
            ws.in_backend, findings, enabled=use_semgrep, registry=semgrep_registry)

        copy_tree(ws.in_backend, ws.out_backend)
        adapter = get_stack(stack) or detect_stack(ws.out_backend)
        be_stats = adapter.harden(ws.out_backend, findings)

        waf_assets = generate_waf_assets(ws.out_root, stack=adapter.key)

        if verify_url:
            nuclei_stats = run_nuclei(verify_url, findings)

    meta = {
        "task_id": ws.task_id,
        "frontend_provided": has_fe,
        "backend_provided": has_be,
        "mode": "overlay",
        "stack": be_stats.get("stack"),
        "waf_assets": waf_assets,
    }
    report_files = build_report(ws.out_root, findings, {
        "frontend": fe_stats, "backend": be_stats,
        "semgrep": semgrep_stats, "nuclei": nuclei_stats,
    }, meta)

    zip_path = os.path.join(ws.root, "望哨加固结果.zip")
    make_zip(ws.out_root, zip_path)

    return {
        "task_id": ws.task_id,
        "summary": findings.summary(),
        "stats": {
            "frontend": fe_stats,
            "backend": be_stats,
            "semgrep": semgrep_stats,
            "nuclei": nuclei_stats,
            "waf_assets": waf_assets,
        },
        "report": report_files,
        "zip_path": zip_path,
        "output_dir": ws.out_root,
        "workspace": ws,
    }
