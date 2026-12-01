# -*- coding: utf-8 -*-
"""加固报告生成：自包含 HTML + 机器可读 JSON。"""
import html
import json
import os
from datetime import datetime

from .common import write_text

CSS = """
:root{--bg:#0d1226;--card:#161d38;--line:#2a3358;--txt:#e8ecff;--mut:#98a2c8;
--ok:#3ddc84;--warn:#ffb020;--bad:#ff5c5c;--blue:#5b8cff}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;background:var(--bg);
color:var(--txt);padding:36px 28px;line-height:1.65}
.wrap{max-width:1080px;margin:0 auto}
h1{font-size:26px;letter-spacing:1px;margin-bottom:6px}
.sub{color:var(--mut);font-size:13px;margin-bottom:26px}
.cards{display:grid;grid-template-columns:repeat(5,1fr);gap:14px;margin-bottom:26px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 12px;text-align:center}
.card .v{font-size:27px;font-weight:700}
.card .l{font-size:12px;color:var(--mut);margin-top:4px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.blue{color:var(--blue)}
.box{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 24px;margin-bottom:20px}
.box h2{font-size:16px;margin-bottom:14px;color:#c7d3ff}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid rgba(255,255,255,.07);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px}
code{background:rgba(255,255,255,.08);padding:2px 6px;border-radius:5px;font-size:12px;word-break:break-all}
.pill{display:inline-block;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:600}
.p-critical,.p-high{background:rgba(255,92,92,.16);color:#ff8f8f}
.p-medium{background:rgba(255,176,32,.16);color:#ffc45c}
.p-low{background:rgba(91,140,255,.16);color:#8fb0ff}
.p-info{background:rgba(152,162,200,.16);color:#b9c2e0}
.s-auto{background:rgba(61,220,132,.16);color:#6ef0a5}
.s-manual{background:rgba(255,176,32,.16);color:#ffc45c}
.s-info{background:rgba(91,140,255,.16);color:#8fb0ff}
.mono{font-family:Consolas,monospace;font-size:12px}
.foot{color:var(--mut);font-size:12px;text-align:center;margin-top:26px}
"""

STATUS_LABEL = {"auto-fixed": "已自动加固", "manual": "需人工确认", "info": "提示"}


def _esc(v):
    return html.escape(str(v if v is not None else ""), quote=True)


def _rows(findings):
    out = []
    for it in findings.sorted_items():
        out.append(
            "<tr><td><span class='pill p-%s'>%s</span></td><td>%s</td>"
            "<td class='mono'>%s</td><td>%s</td><td><span class='pill s-%s'>%s</span></td></tr>"
            % (_esc(it["severity"]), _esc(it["severity_label"]),
               _esc(it["category"]), _esc(it["location"]), _esc(it["message"]),
               _esc(it["status"]), _esc(STATUS_LABEL.get(it["status"], it["status"])))
        )
    if not out:
        return "<tr><td colspan='5' style='color:#98a2c8'>未发现需要记录的问题</td></tr>"
    return "\n".join(out)


def build_report(out_dir, findings, stats, meta):
    summary = findings.summary()
    sev = summary["by_severity"]
    st = summary["by_status"]

    be = stats.get("backend", {})
    fe = stats.get("frontend", {})
    semgrep = stats.get("semgrep", {})
    nuclei = stats.get("nuclei", {})

    stack_label = be.get("label") or "未提供后端"
    artifacts = be.get("artifacts") or []
    fe_plugins = fe.get("plugins") or []

    artifact_rows = []
    for a in artifacts:
        artifact_rows.append("<tr><td class='mono'>%s</td><td>后端安全中间件</td></tr>" % _esc(a))
    for a in fe_plugins:
        artifact_rows.append("<tr><td class='mono'>%s</td><td>前端构建期插件</td></tr>" % _esc(a))
    for a in (meta.get("waf_assets") or []):
        artifact_rows.append("<tr><td class='mono'>%s</td><td>WAF / 部署资产</td></tr>" % _esc(a))
    if not artifact_rows:
        artifact_rows.append("<tr><td colspan='2' style='color:#98a2c8'>本次未生成额外资产</td></tr>")

    semgrep_text = ("已启用（引擎：Semgrep）" if semgrep.get("engine") == "semgrep"
                    else "未启用或未安装，已使用内置多语言规则")
    nuclei_text = ("已执行，命中 %s 项" % nuclei.get("matched", 0)
                   if nuclei.get("executed") else "未执行（%s）" % (nuclei.get("error") or "未提供验证地址"))

    body = f"""
<div class="wrap">
  <h1>望哨 Sentinel 2.0 · 加固报告</h1>
  <div class="sub">任务 {_esc(meta.get('task_id', '-'))} · 生成时间 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ·
    模式：叠加加固（未改动业务逻辑）</div>

  <div class="cards">
    <div class="card"><div class="v ok">{st['auto-fixed']}</div><div class="l">已自动加固</div></div>
    <div class="card"><div class="v warn">{st['manual']}</div><div class="l">需人工确认</div></div>
    <div class="card"><div class="v bad">{sev['critical'] + sev['high']}</div><div class="l">严重 / 高危</div></div>
    <div class="card"><div class="v blue">{sev['medium']}</div><div class="l">中危</div></div>
    <div class="card"><div class="v">{summary['total']}</div><div class="l">问题总数</div></div>
  </div>

  <div class="box">
    <h2>识别与加固概览</h2>
    <table>
      <tr><th style="width:150px">项目</th><th>结果</th></tr>
      <tr><td>后端技术栈</td><td>{_esc(stack_label)}</td></tr>
      <tr><td>前端框架</td><td>{_esc(fe.get('framework') or '未提供')}（构建工具：{_esc(fe.get('build_tool') or '-')}）</td></tr>
      <tr><td>前端 CSP 注入</td><td>{_esc(fe.get('csp_injected', 0))} 个 HTML 文件</td></tr>
      <tr><td>静态扫描</td><td>{_esc(semgrep_text)}，新增 {_esc(semgrep.get('findings', 0))} 项</td></tr>
      <tr><td>加固后验证</td><td>{_esc(nuclei_text)}</td></tr>
    </table>
  </div>

  <div class="box">
    <h2>生成的安全资产</h2>
    <table><tr><th style="width:70%">文件</th><th>类型</th></tr>
    {''.join(artifact_rows)}
    </table>
  </div>

  <div class="box">
    <h2>问题清单</h2>
    <table>
      <tr><th style="width:70px">级别</th><th style="width:110px">类别</th>
          <th style="width:24%">位置</th><th>说明</th><th style="width:100px">状态</th></tr>
      {_rows(findings)}
    </table>
  </div>

  <div class="foot">望哨 Sentinel 2.0 · 本报告由加固引擎自动生成，结论仅覆盖本次扫描范围</div>
</div>
"""

    page = ("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='UTF-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>望哨加固报告</title><style>" + CSS + "</style></head><body>"
            + body + "</body></html>")

    html_name = "加固报告.html"
    json_name = "report.json"
    write_text(os.path.join(out_dir, html_name), page)
    write_text(os.path.join(out_dir, json_name),
               json.dumps({
                   "task_id": meta.get("task_id"),
                   "generated_at": datetime.now().isoformat(timespec="seconds"),
                   "mode": "overlay",
                   "version": "2.0.0",
                   "stack": be.get("stack"),
                   "frontend": fe,
                   "summary": summary,
                   "findings": findings.sorted_items(),
                   "semgrep": semgrep,
                   "nuclei": nuclei,
               }, ensure_ascii=False, indent=2))
    return {"html": html_name, "json": json_name}
