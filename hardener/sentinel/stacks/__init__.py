# -*- coding: utf-8 -*-
"""
技术栈注册表。

自动识别顺序：Flask → Spring Boot → Node.js → PHP → Go。
Flask 的检测特征最精确（源码中出现 Flask( ），放在最前不会误判其他语言项目。
"""
from ..common import read_text_safe, walk_files
from .base import StackAdapter
from .flask_stack import FlaskStack
from .spring_stack import SpringStack
from .node_stack import NodeStack
from .php_stack import PhpStack
from .go_stack import GoStack
from .static_checks import scan_file

ADAPTERS = [FlaskStack(), SpringStack(), NodeStack(), PhpStack(), GoStack()]
BY_KEY = {a.key: a for a in ADAPTERS}


class GenericStack(StackAdapter):
    key = "generic"
    label = "通用项目"
    language = ""

    def harden(self, project_dir, findings):
        n = 0
        for ap, rp in walk_files(project_dir):
            if rp.endswith((".py", ".java", ".js", ".mjs", ".cjs", ".ts", ".php", ".go")):
                content, _ = read_text_safe(ap)
                if content:
                    n += scan_file(rp, content, findings)
        findings.add("info", "技术栈", "/",
                     "未识别到受支持的后端框架，已执行通用静态检测；"
                     "可在上传时手动指定技术栈以获得中间件加固",
                     status="info")
        return {"stack": self.key, "label": self.label, "entry": None,
                "artifacts": [], "registered": False, "static_hits": n}


BY_KEY["generic"] = GenericStack()


def available_stacks():
    """返回可选项列表，供 CLI / Web 界面展示。"""
    return [{"key": a.key, "label": a.label} for a in ADAPTERS] + [
        {"key": "generic", "label": "通用（仅静态检测）"}
    ]


def detect_stack(project_dir):
    for adapter in ADAPTERS:
        try:
            if adapter.detect(project_dir):
                return adapter
        except Exception:
            continue
    return GenericStack()


def get_stack(key):
    if not key or key == "auto":
        return None
    return BY_KEY.get(key)
