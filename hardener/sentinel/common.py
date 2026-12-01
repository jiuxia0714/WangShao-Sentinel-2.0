# -*- coding: utf-8 -*-
"""
公共工具：任务工作区、文件读写、解压、问题清单（Finding）。

2.0 起支持多技术栈，因此这里只保留与语言无关的基础能力。
"""
import io
import json
import os
import shutil
import tempfile
import uuid
import zipfile
from datetime import datetime

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}

# 判断“这是不是文本文件”的扩展名集合（用于跳过二进制）
TEXT_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".html", ".htm",
    ".css", ".scss", ".less", ".json", ".yml", ".yaml", ".xml", ".java", ".kt",
    ".go", ".php", ".rb", ".rs", ".cs", ".sql", ".conf", ".ini", ".env", ".md",
    ".txt", ".sh", ".ps1", ".gradle", ".properties", ".toml", ".lock",
}


class FindingList:
    """收集加固过程中发现的问题与已处理项。"""

    def __init__(self):
        self.items = []

    def add(self, severity, category, location, message, status="manual", line=None):
        self.items.append({
            "id": len(self.items) + 1,
            "severity": severity,
            "severity_label": SEVERITY_LABEL.get(severity, severity),
            "category": category,
            "location": location if line is None else "%s:%s" % (location, line),
            "message": message,
            "status": status,  # auto-fixed / manual / info
        })

    def count(self, severity=None, status=None):
        n = 0
        for it in self.items:
            if severity and it["severity"] != severity:
                continue
            if status and it["status"] != status:
                continue
            n += 1
        return n

    def summary(self):
        sev = {s: self.count(severity=s) for s in SEVERITY_ORDER}
        st = {x: self.count(status=x) for x in ("auto-fixed", "manual", "info")}
        return {"by_severity": sev, "by_status": st, "total": len(self.items)}

    def sorted_items(self):
        return sorted(
            self.items,
            key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["id"]),
        )


class Workspace:
    """一次加固任务的工作区：输入区（frontend/backend）与输出区。"""

    def __init__(self, base_dir):
        self.task_id = datetime.now().strftime("%Y%m%d_%H%M%S_") + uuid.uuid4().hex[:8]
        self.root = os.path.join(base_dir, self.task_id)
        self.in_frontend = os.path.join(self.root, "input", "frontend")
        self.in_backend = os.path.join(self.root, "input", "backend")
        self.out_frontend = os.path.join(self.root, "output", "frontend")
        self.out_backend = os.path.join(self.root, "output", "backend")
        self.out_root = os.path.join(self.root, "output")
        for p in (self.in_frontend, self.in_backend,
                  self.out_frontend, self.out_backend, self.out_root):
            os.makedirs(p, exist_ok=True)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def read_text_safe(path):
    """尽量正确读取文本，返回 (内容, 编码)；二进制/无法解码返回 (None, None)。"""
    for enc in ("utf-8-sig", "utf-8", "gb18030", "latin-1"):
        try:
            with io.open(path, "r", encoding=enc) as f:
                return f.read(), enc
        except (UnicodeDecodeError, UnicodeError):
            continue
    return None, None


def write_text(path, content, encoding="utf-8"):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with io.open(path, "w", encoding=encoding, newline="") as f:
        f.write(content)


def load_json(path, default=None):
    try:
        with io.open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def copy_tree(src, dst):
    """复制目录树（目标已存在时合并覆盖）。"""
    if not os.path.isdir(src):
        return
    for name in os.listdir(src):
        s = os.path.join(src, name)
        d = os.path.join(dst, name)
        if os.path.isdir(s):
            copy_tree(s, d)
        else:
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(s, d)


def walk_files(base):
    """生成 (绝对路径, 相对路径)，相对路径统一使用正斜杠。"""
    for root, _dirs, files in os.walk(base):
        for fn in files:
            ap = os.path.join(root, fn)
            yield ap, os.path.relpath(ap, base).replace("\\", "/")


def make_zip(source_dir, zip_path):
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for ap, rp in walk_files(source_dir):
            z.write(ap, rp)
    return zip_path


def rel(path, base):
    return os.path.relpath(path, base).replace("\\", "/")


def extract_upload(file_storage_or_path, target_dir):
    """
    释放上传内容到 target_dir。
    - ZIP：解压（含 zip-slip 防护），若只有一个顶层目录则自动展开；
    - 单文件：直接复制。
    """
    if isinstance(file_storage_or_path, (str, bytes, os.PathLike)):
        src = str(file_storage_or_path)
        if os.path.isdir(src):
            copy_tree(src, target_dir)
        elif zipfile.is_zipfile(src):
            _unzip(src, target_dir)
        else:
            shutil.copy2(src, os.path.join(target_dir, os.path.basename(src)))
    else:
        # 每次上传使用独立临时文件，避免并发任务互相覆盖
        fd, tmp = tempfile.mkstemp(prefix="wangsao_upload_", suffix=".bin",
                                   dir=os.path.abspath(os.path.join(target_dir, os.pardir)))
        os.close(fd)
        try:
            file_storage_or_path.save(tmp)
            if zipfile.is_zipfile(tmp):
                _unzip(tmp, target_dir)
            else:
                name = file_storage_or_path.filename or "upload.bin"
                shutil.copy2(tmp, os.path.join(target_dir, os.path.basename(name)))
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass

    _flatten_single_top(target_dir)
    return len(os.listdir(target_dir))


def _unzip(zip_path, target_dir):
    base = os.path.abspath(target_dir)
    with zipfile.ZipFile(zip_path) as z:
        for member in z.namelist():
            dest = os.path.abspath(os.path.join(target_dir, member))
            # 必须严格位于 target_dir 之内，防止 ../backend_evil 这类前缀绕过
            if dest != base and not dest.startswith(base + os.sep):
                continue
            z.extract(member, target_dir)


def _flatten_single_top(target_dir):
    entries = [e for e in os.listdir(target_dir)
               if not e.startswith(".") and not e.startswith("_")]
    if len(entries) == 1:
        only = os.path.join(target_dir, entries[0])
        if os.path.isdir(only):
            for child in os.listdir(only):
                shutil.move(os.path.join(only, child), os.path.join(target_dir, child))
            shutil.rmtree(only, ignore_errors=True)
