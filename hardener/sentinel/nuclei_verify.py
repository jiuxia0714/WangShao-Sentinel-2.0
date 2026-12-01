# -*- coding: utf-8 -*-
"""
Nuclei 加固后验证集成（可选）。

说明：验证对象必须是“已经运行起来”的实例，因此需要显式传入 --verify-url。
未安装 Nuclei 或未提供地址时，报告会明确标注“未执行”，不会伪造结果。
"""
import json
import re
import shutil
import subprocess

_URL_RE = re.compile(r"^https?://[^\s]+$", re.I)


def run_nuclei(target_url, findings, timeout=240):
    result = {"available": False, "executed": False, "target": None,
              "matched": 0, "error": None}

    if not target_url:
        result["error"] = "未提供验证地址"
        return result
    if not _URL_RE.match(target_url):
        result["error"] = "验证地址必须以 http:// 或 https:// 开头"
        findings.add("info", "加固验证", "/", result["error"], status="info")
        return result

    exe = shutil.which("nuclei") or shutil.which("nuclei.exe")
    if not exe:
        findings.add("info", "加固验证", "/",
                     "未检测到 Nuclei，已跳过加固后自动验证；"
                     "安装后可获得 POC 复测能力",
                     status="info")
        result["error"] = "未安装 Nuclei"
        return result

    result["available"] = True
    result["target"] = target_url
    cmd = [
        exe, "-u", target_url, "-jsonl", "-silent",
        "-severity", "critical,high,medium",
        "-tags", "cve,exposure,misconfig,default-login",
        "-timeout", "5", "-retries", "1",
    ]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError) as e:
        result["error"] = str(e)
        findings.add("info", "加固验证", "/", "Nuclei 执行失败：%s" % e, status="info")
        return result

    result["executed"] = True
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info", {}) or {}
        sev_raw = (info.get("severity") or "medium").lower()
        sev = sev_raw if sev_raw in ("critical", "high", "medium", "low", "info") else "medium"
        name = info.get("name") or item.get("template-id") or "未命名模板"
        matched = item.get("matched-at") or target_url
        findings.add(sev, "加固验证", matched,
                     "Nuclei 命中：%s（模板 %s）" % (name, item.get("template-id", "-")),
                     status="manual")
        result["matched"] += 1

    if result["matched"] == 0:
        findings.add("info", "加固验证", target_url,
                     "Nuclei 复测完成，未命中高危模板", status="info")

    return result
