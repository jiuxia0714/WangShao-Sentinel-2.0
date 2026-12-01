# -*- coding: utf-8 -*-
"""
多语言静态检测规则（内置基线）。

2.0 起 Semgrep 作为可选增强：安装了 semgrep 时以 Semgrep 结果为主，
内置规则始终作为离线兜底，保证无网络、无依赖环境下仍可工作。
"""
import re

# (正则, 严重级别, 类别, 说明)
PYTHON_RULES = [
    (re.compile(r"\beval\s*\(|\bexec\s*\("), "high", "危险函数",
     "eval/exec 可执行任意代码，存在命令执行风险"),
    (re.compile(r"\bos\.system\s*\("), "high", "命令执行",
     "os.system 直接执行系统命令，建议改用 subprocess 并校验输入"),
    (re.compile(r"shell\s*=\s*True"), "high", "命令执行",
     "subprocess 使用 shell=True 存在命令注入风险"),
    (re.compile(r"pickle\.loads?\s*\("), "high", "反序列化",
     "pickle 反序列化不可信数据可导致任意代码执行"),
    (re.compile(r"yaml\.load\s*\((?![^)]*Loader\s*=\s*[A-Za-z]*SafeLoader)"),
     "medium", "反序列化", "yaml.load 建议使用 SafeLoader"),
    (re.compile(r"\.run\s*\([^)]*debug\s*=\s*True"), "medium", "调试模式",
     "生产环境 debug=True 会暴露堆栈与交互式调试器"),
    (re.compile(r"verify\s*=\s*False"), "low", "TLS校验",
     "关闭 TLS 证书校验存在中间人风险"),
    (re.compile(r"""\.execute\s*\(\s*(f["']|.*%|.*\.format\(|.*\+)"""),
     "high", "SQL注入", "execute() 内存在字符串拼接，建议改为参数化查询"),
    (re.compile(r"""(?ix)f["'][^"']*(select|insert|update|delete)"""),
     "high", "SQL注入", "SQL 语句通过 f-string 拼接，建议改为参数化查询"),
]

JAVA_RULES = [
    (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("), "high", "命令执行",
     "Runtime.exec 直接执行系统命令，存在命令注入风险"),
    (re.compile(r"new\s+ProcessBuilder\s*\("), "medium", "命令执行",
     "使用 ProcessBuilder 时需校验外部输入，禁止拼接 shell 参数"),
    (re.compile(r'setPersistenceStrategy\s*\(\s*new\s+FileSystemXmlApplicationContext'),
     "high", "反序列化", "XML 应用上下文加载外部配置存在代码执行风险"),
    (re.compile(r'permitAll\s*\(\s*\)'), "medium", "访问控制",
     "permitAll() 会放开该路径，请确认是否为公开资源"),
    (re.compile(r'management\.endpoints\.web\.exposure\.include\s*=\s*\*'),
     "high", "配置风险", "Actuator 暴露全部端点是高危配置"),
    (re.compile(r'password\s*=\s*["\'][^"\']{4,}["\']', re.I), "medium", "硬编码凭据",
     "存在硬编码口令，建议改用配置中心或环境变量"),
]

NODE_RULES = [
    (re.compile(r"\beval\s*\("), "high", "危险函数", "eval 可执行任意代码"),
    (re.compile(r"new\s+Function\s*\("), "high", "危险函数",
     "new Function 等价于 eval"),
    (re.compile(r"child_process[^\n]*exec\s*\([^)]*\+"), "high", "命令执行",
     "exec 拼接外部输入存在命令注入风险，建议改用 execFile 并校验参数"),
    (re.compile(r"innerHTML\s*="), "medium", "XSS风险",
     "直接赋值 innerHTML 前应先转义或净化"),
    (re.compile(r"sequelize\.query\s*\([^)]*\+"), "high", "SQL注入",
     "SQL 语句拼接外部输入，建议使用参数化查询"),
    (re.compile(r"""(?:password|secret|apiKey|token)\s*[:=]\s*["'][^"']{4,}["']""", re.I),
     "medium", "硬编码凭据", "存在硬编码密钥，建议改为环境变量"),
]

PHP_RULES = [
    (re.compile(r"\beval\s*\("), "high", "危险函数", "eval 可执行任意代码"),
    (re.compile(r"\b(assert|create_function)\s*\("), "high", "危险函数",
     "assert/create_function 可执行代码"),
    (re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\("),
     "high", "命令执行", "直接执行系统命令，存在命令注入风险"),
    (re.compile(r"\bunserialize\s*\("), "high", "反序列化",
     "unserialize 不可信数据可导致对象注入"),
    (re.compile(r"\$_(GET|POST|REQUEST|COOKIE)"), "low", "输入处理",
     "直接使用超全局变量，建议统一过滤与校验"),
    (re.compile(r"(?:SELECT|INSERT|UPDATE|DELETE)[^;]*\$_"), "high", "SQL注入",
     "SQL 语句直接拼接请求参数，建议使用预处理语句"),
    (re.compile(r"display_errors\s*=\s*(1|On)", re.I), "medium", "调试模式",
     "生产环境开启 display_errors 会泄露路径与堆栈"),
]

GO_RULES = [
    (re.compile(r'exec\.Command\s*\(\s*"(?:sh|bash|cmd|powershell)"'), "medium", "命令执行",
     "通过 shell 执行命令时需严格校验参数"),
    (re.compile(r'fmt\.Sprintf\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE)'),
     "high", "SQL注入", "SQL 语句使用 Sprintf 拼接，建议参数化查询"),
    (re.compile(r'(?:password|secret|apiKey|token)\s*:?=\s*"[^"]{4,}"', re.I),
     "medium", "硬编码凭据", "存在硬编码密钥，建议改为环境变量"),
    (re.compile(r"tls\.Config\{[^}]*InsecureSkipVerify\s*:\s*true"), "low", "TLS校验",
     "InsecureSkipVerify 会关闭证书校验"),
]

RULES_BY_EXT = {
    ".py": PYTHON_RULES,
    ".java": JAVA_RULES,
    ".kt": JAVA_RULES,
    ".js": NODE_RULES,
    ".mjs": NODE_RULES,
    ".cjs": NODE_RULES,
    ".ts": NODE_RULES,
    ".tsx": NODE_RULES,
    ".jsx": NODE_RULES,
    ".php": PHP_RULES,
    ".go": GO_RULES,
}


def scan_file(rel_path, content, findings, max_hits_per_rule=1):
    """对单个文件执行对应语言的规则检测。"""
    import os
    rules = RULES_BY_EXT.get(os.path.splitext(rel_path)[1].lower())
    if not rules:
        return 0
    hits = 0
    for rx, sev, cat, msg in rules:
        n = 0
        for m in rx.finditer(content):
            line = content[:m.start()].count("\n") + 1
            findings.add(sev, cat, rel_path, msg, status="manual", line=line)
            n += 1
            hits += 1
            if n >= max_hits_per_rule:
                break
    return hits
