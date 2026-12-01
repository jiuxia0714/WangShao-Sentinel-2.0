# -*- coding: utf-8 -*-
"""
Semgrep 集成（可选增强）。

设计原则：
- 未安装 semgrep 时不报错，自动回退到内置规则，并明确记录；
- 默认使用仓库自带的离线规则集，无需联网；
- 传入 registry 时使用官方规则包（p/owasp-top-ten 等），需要网络。
"""
import json
import os
import shutil
import subprocess

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "rules", "semgrep")

_SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def semgrep_available():
    return shutil.which("semgrep") is not None


def run_semgrep(project_dir, findings, registry=None, timeout=180, enabled=True):
    """执行 Semgrep 扫描。

    返回统一结构 {'available', 'engine', 'findings', 'error'}，
    与 engine.py / report.py 的统计口径保持一致。
    """
    if not enabled:
        findings.add("info", "Semgrep", "/",
                     "已按配置关闭 Semgrep，仅使用内置规则完成检测", status="info")
        return {"available": False, "engine": "builtin", "findings": 0,
                "error": "disabled by user"}

    exe = shutil.which("semgrep")
    if not exe:
        findings.add("info", "Semgrep", "/",
                     "未检测到 Semgrep，已使用内置规则完成检测（安装后可获得污点分析能力）",
                     status="info")
        return {"available": False, "engine": "builtin", "findings": 0,
                "error": "semgrep not installed"}

    if registry:
        config_args = ["--config", registry]
    else:
        config_args = ["--config", RULES_DIR]

    cmd = [exe, "--json", "--quiet", "--no-git-ignore",
           "--timeout", "30", "--max-target-bytes", "2000000"] + config_args + [project_dir]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        findings.add("info", "Semgrep", "/", "Semgrep 执行失败：%s" % exc, status="info")
        return {"available": True, "engine": "semgrep", "findings": 0,
                "error": str(exc)}

    if not proc.stdout.strip():
        findings.add("info", "Semgrep", "/",
                     "Semgrep 未返回结果（可能规则集为空或项目无可扫描文件）", status="info")
        return {"available": True, "engine": "semgrep", "findings": 0,
                "error": "empty output"}

    try:
        data = json.loads(proc.stdout)
    except ValueError:
        findings.add("info", "Semgrep", "/", "Semgrep 输出解析失败", status="info")
        return {"available": True, "engine": "semgrep", "findings": 0,
                "error": "bad json"}

    hits = 0
    base = os.path.abspath(project_dir)
    for r in data.get("results", []):
        path = r.get("path", "")
        try:
            rel_path = os.path.relpath(path, base).replace("\\", "/")
        except ValueError:
            rel_path = path
        line = (r.get("start") or {}).get("line")
        extra = r.get("extra") or {}
        sev = _SEV_MAP.get(str(extra.get("severity", "")).upper(), "medium")
        msg = extra.get("message") or r.get("check_id", "Semgrep 命中")
        findings.add(sev, "Semgrep/" + str(r.get("check_id", "")).split(".")[-1],
                     rel_path, msg.strip(), status="manual", line=line)
        hits += 1

    findings.add("info", "Semgrep", "/",
                 "Semgrep 扫描完成，命中 %d 项（含污点分析）" % hits, status="info")
    return {"available": True, "engine": "semgrep", "findings": hits,
            "error": None}
