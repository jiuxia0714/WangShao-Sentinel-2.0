# -*- coding: utf-8 -*-
"""
前端加固（叠加模式）。

覆盖范围：
- 原生 HTML / CSS / JavaScript：注入 CSP、检测危险写法；
- Vue / React / Angular：识别框架与构建工具（Vite / Webpack），
  生成构建期 CSP 插件，检测框架特有风险写法（v-html、dangerouslySetInnerHTML 等）；
- 子资源完整性（SRI）：识别缺少 integrity 的外链脚本 / 样式。
"""
import json
import os
import re

from .common import copy_tree, read_text_safe, walk_files, write_text
from .waf_assets import CSP

HTML_EXTS = {".html", ".htm", ".xhtml"}
JS_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue"}
STYLE_EXTS = {".css", ".scss", ".less"}

CSP_META = (
    '<meta http-equiv="Content-Security-Policy" content="{csp}">'
    '<!-- 望哨自动注入 -->'
).format(csp=CSP)

HTML_CHECKS = [
    (re.compile(r"\son\w+\s*=", re.I), "medium", "内联事件",
     "存在内联事件属性（如 onclick），建议改为 addEventListener 并配合 CSP"),
    (re.compile(r"javascript:\s*", re.I), "medium", "内联脚本",
     "存在 javascript: 协议，CSP 下会被拦截，建议改造"),
    (re.compile(r"<script(?![^>]*\bsrc\b)[^>]*>", re.I), "low", "内联脚本",
     "存在内联 <script>，建议抽离为外部 .js 文件"),
    (re.compile(r'(?:src|href)\s*=\s*["\']http://', re.I), "low", "混合内容",
     "页面引用了 http:// 资源，HTTPS 下会被判定为混合内容"),
    (re.compile(r'target\s*=\s*["\']_blank["\'](?![^>]*rel\s*=)', re.I), "info", "反向钓鱼",
     'target=_blank 建议补充 rel="noopener noreferrer"'),
]

JS_CHECKS = [
    (re.compile(r"\beval\s*\("), "high", "危险函数",
     "eval() 可执行任意代码，存在代码注入风险"),
    (re.compile(r"new\s+Function\s*\("), "high", "危险函数",
     "new Function() 等价于 eval，存在注入风险"),
    (re.compile(r"document\.write\s*\("), "medium", "危险API",
     "document.write 易导致 XSS 与渲染问题"),
    (re.compile(r"innerHTML\s*="), "medium", "XSS风险",
     "直接赋值 innerHTML 前应先做转义或净化"),
    (re.compile(r"dangerouslySetInnerHTML"), "high", "框架特有风险",
     "React dangerouslySetInnerHTML 会绕过转义，必须确保内容可信或先净化"),
    (re.compile(r"\bv-html\s*="), "high", "框架特有风险",
     "Vue v-html 会按 HTML 渲染，禁止渲染用户可控内容"),
    (re.compile(r"bypassSecurityTrust(Html|Script|Url|ResourceUrl)"), "high", "框架特有风险",
     "Angular 绕过安全上下文前必须确认数据来源可信"),
    (re.compile(r"\[innerHTML\]\s*="), "medium", "框架特有风险",
     "Angular [innerHTML] 绑定需配合 DomSanitizer 使用"),
]

# 外链资源但缺少 integrity：低危提示
_SRI_RE = re.compile(
    r"<(script|link)\b[^>]*(?:src|href)\s*=\s*[\"'](?:https?:)?//[^\"']+[\"'][^>]*>", re.I
)


def _inject_csp(content):
    if re.search(r"http-equiv\s*=\s*[\"']Content-Security-Policy", content, re.I):
        return content, False
    m = re.search(r"<head[^>]*>", content, re.I)
    if m:
        return content[:m.end()] + "\n    " + CSP_META + content[m.end():], True
    m = re.search(r"<html[^>]*>", content, re.I)
    if m:
        head = "\n<head>\n    " + CSP_META + "\n</head>"
        return content[:m.end()] + head + content[m.end():], True
    return content, False


def detect_frontend_stack(project_dir):
    """根据 package.json / 配置文件识别框架与构建工具。"""
    pkg = {}
    pkg_path = os.path.join(project_dir, "package.json")
    if os.path.isfile(pkg_path):
        try:
            with open(pkg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            pkg = data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            pkg = {}

    deps = {}
    deps.update(pkg.get("dependencies") or {})
    deps.update(pkg.get("devDependencies") or {})

    framework = "原生 / 未识别"
    if "@angular/core" in deps:
        framework = "Angular"
    elif "vue" in deps or "nuxt" in deps:
        framework = "Vue"
    elif "react" in deps or "next" in deps:
        framework = "React"

    build_tool = "未识别"
    if "vite" in deps or any(os.path.isfile(os.path.join(project_dir, n))
                             for n in ("vite.config.js", "vite.config.ts", "vite.config.mjs")):
        build_tool = "Vite"
    elif "webpack" in deps or any(os.path.isfile(os.path.join(project_dir, n))
                                  for n in ("webpack.config.js", "webpack.config.ts")):
        build_tool = "Webpack"

    return {"framework": framework, "build_tool": build_tool}


VITE_PLUGIN = """/**
 * 望哨 CSP 构建插件（Vite，自动生成）
 * 用法：在 vite.config.js 中
 *   import wangsaoCsp from './wangsao-csp-plugin.mjs'
 *   plugins: [wangsaoCsp()]
 */
const CSP = "__WANGSAO_CSP__";

export default function wangsaoCsp() {
  return {
    name: 'wangsao-csp',
    transformIndexHtml(html) {
      if (/http-equiv=["']Content-Security-Policy/i.test(html)) return html;
      const meta = `<meta http-equiv="Content-Security-Policy" content="${CSP}">`;
      return html.replace(/<head([^>]*)>/i, `<head$1>\\n    ${meta}`);
    },
  };
}
""".replace("__WANGSAO_CSP__", CSP)

WEBPACK_PLUGIN = """/**
 * 望哨 CSP 构建插件（Webpack，自动生成）
 * 用法：在 webpack.config.js 中
 *   const WangsaoCspPlugin = require('./wangsao-csp-plugin.cjs')
 *   plugins: [new WangsaoCspPlugin()]
 */
const CSP = "__WANGSAO_CSP__";

class WangsaoCspPlugin {
  apply(compiler) {
    compiler.hooks.compilation.tap('WangsaoCspPlugin', (compilation) => {
      const HtmlWebpackPlugin = compiler.options.plugins
        .map((p) => p.constructor)
        .find((C) => C && C.name === 'HtmlWebpackPlugin');
      if (!HtmlWebpackPlugin || !HtmlWebpackPlugin.getHooks) return;
      HtmlWebpackPlugin.getHooks(compilation).beforeEmit.tapAsync(
        'WangsaoCspPlugin',
        (data, cb) => {
          if (!/http-equiv=["']Content-Security-Policy/i.test(data.html)) {
            const meta = `<meta http-equiv="Content-Security-Policy" content="${CSP}">`;
            data.html = data.html.replace(/<head([^>]*)>/i, `<head$1>\\n    ${meta}`);
          }
          cb(null, data);
        }
      );
    });
  }
}

module.exports = WangsaoCspPlugin;
""".replace("__WANGSAO_CSP__", CSP)


def harden_frontend(in_dir, out_dir, findings):
    if not os.path.isdir(in_dir) or not os.listdir(in_dir):
        return {"files": 0, "csp_injected": 0, "framework": None, "build_tool": None,
                "plugins": []}

    copy_tree(in_dir, out_dir)
    info = detect_frontend_stack(out_dir)
    framework, build_tool = info["framework"], info["build_tool"]

    n_html = 0
    n_csp = 0
    plugins = []

    for ap, rp in walk_files(out_dir):
        ext = os.path.splitext(ap)[1].lower()

        if ext in HTML_EXTS:
            n_html += 1
            content, _enc = read_text_safe(ap)
            if content is None:
                continue
            new_content, injected = _inject_csp(content)
            if injected:
                write_text(ap, new_content)
                n_csp += 1
                findings.add("info", "安全头/CSP", rp,
                             "已自动注入 Content-Security-Policy 安全 meta",
                             status="auto-fixed")
            for rx, sev, cat, msg in HTML_CHECKS:
                if rx.search(new_content):
                    findings.add(sev, cat, rp, msg, status="manual")
            for m in _SRI_RE.finditer(new_content):
                if "integrity" not in m.group(0).lower():
                    findings.add("low", "SRI", rp,
                                 "外链资源缺少 integrity 子资源完整性校验",
                                 status="manual")

        elif ext in JS_EXTS:
            content, _enc = read_text_safe(ap)
            if content is None:
                continue
            for rx, sev, cat, msg in JS_CHECKS:
                if rx.search(content):
                    findings.add(sev, cat, rp, msg, status="manual")

    # 现代前端：生成构建期 CSP 插件
    if build_tool == "Vite":
        name = "wangsao-csp-plugin.mjs"
        write_text(os.path.join(out_dir, name), VITE_PLUGIN)
        plugins.append(name)
        findings.add("info", "构建期加固", name,
                     "已生成 Vite CSP 注入插件（在 vite.config 中注册后生效）",
                     status="auto-fixed")
    elif build_tool == "Webpack":
        name = "wangsao-csp-plugin.cjs"
        write_text(os.path.join(out_dir, name), WEBPACK_PLUGIN)
        plugins.append(name)
        findings.add("info", "构建期加固", name,
                     "已生成 Webpack CSP 注入插件（在 plugins 中注册后生效）",
                     status="auto-fixed")

    if framework != "原生 / 未识别":
        findings.add("info", "前端框架", "/",
                     "识别为 %s（构建工具：%s），已按框架风险规则检测" % (framework, build_tool),
                     status="info")

    return {
        "files": n_html,
        "csp_injected": n_csp,
        "framework": framework,
        "build_tool": build_tool,
        "plugins": plugins,
    }
