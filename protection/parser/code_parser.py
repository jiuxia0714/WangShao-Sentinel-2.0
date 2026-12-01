#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
code_parser.py
望哨系统 - 代码解析与自动配置生成引擎

功能：
1. 扫描输入目录，自动识别业务类型并分层（L1前端/L2后端/L3数据库）
2. 提取关键信息（端口、API路由、数据库配置、敏感字段等）
3. 自动生成三层防护模板配置文件
4. 输出资产清单、配置说明、部署参数清单

用法：
    python code_parser.py <代码包目录> <输出目录>

依赖：仅使用Python标准库，无需第三方依赖
"""

import os
import sys
import re
import json
import hashlib
import shutil
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Set
from dataclasses import dataclass, field, asdict
from collections import defaultdict

# ============================================================================
# 日志配置
# ============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('望哨Parser')

# ============================================================================
# 数据结构定义
# ============================================================================

@dataclass
class FileInfo:
    """文件信息"""
    path: str
    name: str
    ext: str
    size: int
    md5: str = ""

@dataclass
class FrontendInfo:
    """L1前端信息"""
    detected: bool = False
    framework: str = ""  # vue, react, angular, static
    framework_version: str = ""
    entry_page: str = "index.html"
    static_paths: List[str] = field(default_factory=list)
    api_prefix: str = "/api"
    default_port: int = 80
    dependencies: Dict[str, str] = field(default_factory=dict)
    files: List[str] = field(default_factory=list)

@dataclass
class BackendInfo:
    """L2后端信息"""
    detected: bool = False
    language: str = ""  # java, python, nodejs, go
    framework: str = ""  # springboot, django, flask, express, gin
    framework_version: str = ""
    service_port: int = 8080
    api_routes: List[Dict[str, str]] = field(default_factory=list)
    db_config: Dict[str, str] = field(default_factory=dict)
    start_command: str = ""
    dependencies: Dict[str, str] = field(default_factory=dict)
    files: List[str] = field(default_factory=list)

@dataclass
class DatabaseField:
    """数据库字段"""
    name: str
    type: str
    is_sensitive: bool = False
    sensitive_type: str = ""  # password, phone, id_card, email, bank_card, name, address

@dataclass
class DatabaseTable:
    """数据库表"""
    name: str
    fields: List[DatabaseField] = field(default_factory=list)

@dataclass
class DatabaseInfo:
    """L3数据库信息"""
    detected: bool = False
    db_type: str = "mysql"
    database_name: str = "business_db"
    tables: List[DatabaseTable] = field(default_factory=list)
    sensitive_fields: List[Dict[str, str]] = field(default_factory=list)
    sql_files: List[str] = field(default_factory=list)

@dataclass
class AssetInventory:
    """资产清单"""
    total_files: int = 0
    total_size: int = 0
    frontend: FrontendInfo = field(default_factory=FrontendInfo)
    backend: BackendInfo = field(default_factory=BackendInfo)
    database: DatabaseInfo = field(default_factory=DatabaseInfo)
    all_files: List[FileInfo] = field(default_factory=list)

@dataclass
class DeployParams:
    """部署参数清单"""
    l1_ports: List[int] = field(default_factory=list)
    l2_ports: List[int] = field(default_factory=list)
    l3_ports: List[int] = field(default_factory=list)
    l1_env: Dict[str, str] = field(default_factory=dict)
    l2_env: Dict[str, str] = field(default_factory=dict)
    l3_env: Dict[str, str] = field(default_factory=dict)
    l1_mounts: List[str] = field(default_factory=list)
    l2_mounts: List[str] = field(default_factory=list)
    l3_mounts: List[str] = field(default_factory=list)

# ============================================================================
# 敏感字段识别规则
# ============================================================================
SENSITIVE_FIELD_PATTERNS: List[Tuple[str, List[str]]] = [
    ("password", ["password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
                   "private_key", "secret_key", "access_key", "access_token", "refresh_token",
                   "session_key", "session_token", "auth_token", "credentials", "hash", "salt"]),
    ("phone", ["phone", "mobile", "tel", "telephone", "cellphone", "cell_phone",
               "phone_number", "mobile_number", "contact_phone", "contact_number",
               "user_phone", "user_mobile"]),
    ("id_card", ["id_card", "idcard", "identity_card", "id_no", "idno", "cert_no", "certno",
                 "identity_no", "identity_number", "personal_id", "citizen_id", "resident_id",
                 "id_number"]),
    ("email", ["email", "e_mail", "mail", "email_address", "mail_address",
               "user_email", "contact_email", "login_email", "account_email"]),
    ("bank_card", ["bank_card", "bankcard", "card_no", "cardno", "credit_card", "cc_no",
                    "account_no", "acct_no", "bank_account", "account_number", "card_number",
                    "debit_card", "payment_card"]),
    ("name", ["real_name", "realname", "full_name", "fullname", "true_name", "truename",
              "legal_name", "legalname", "person_name", "personname", "customer_name",
              "customername", "user_name", "username", "nickname", "display_name", "displayname"]),
    ("address", ["address", "addr", "home_address", "homeaddr", "contact_address", "contactaddr",
                 "shipping_address", "shippingaddr", "billing_address", "billingaddr",
                 "location", "detail_address", "detailed_address", "street_address", "streetaddr"]),
    ("id_document", ["passport", "passport_no", "passportno", "visa_no", "visano",
                     "permit_no", "permitno", "license_no", "licenseno", "certificate_no",
                     "certificateno", "driver_license", "driverlicense"]),
    ("social_security", ["social_security", "ssn", "social_security_no", "social_security_number",
                         "insurance_no", "insuranceno", "insurance_number", "medical_no", "medicalno",
                         "medical_number", "medicare_no", "medicareno", "pension_no", "pensionno"]),
    ("biometric", ["fingerprint", "face", "face_data", "face_image", "iris", "retina",
                    "voice", "voiceprint", "palm", "palm_print", "dna", "genetic_data",
                    "biometric", "biometric_data"]),
    ("health", ["health", "medical", "disease", "illness", "diagnosis", "symptom",
                "treatment", "medication", "prescription", "allergy", "blood_type", "bloodtype",
                "height", "weight", "bmi", "mental_health", "mentalhealth", "disability", "disabled"]),
    ("salary", ["salary", "wage", "income", "revenue", "earnings", "payroll", "base_pay",
                 "compensation", "bonus", "allowance", "subsidy", "commission", "net_worth",
                 "asset", "assets", "balance", "fund", "funds"]),
]

# ============================================================================
# 工具函数
# ============================================================================

def get_file_md5(filepath: str) -> str:
    """计算文件MD5"""
    try:
        with open(filepath, 'rb') as f:
            return hashlib.md5(f.read()).hexdigest()
    except Exception:
        return ""

def read_file_safe(filepath: str, encoding: str = 'utf-8') -> str:
    """安全读取文件内容"""
    try:
        with open(filepath, 'r', encoding=encoding, errors='ignore') as f:
            return f.read()
    except Exception:
        return ""

def is_binary_file(filepath: str) -> bool:
    """判断是否为二进制文件"""
    try:
        with open(filepath, 'rb') as f:
            chunk = f.read(8192)
            return b'\x00' in chunk
    except Exception:
        return True

def find_files_by_name(directory: str, filenames: List[str]) -> List[str]:
    """按文件名查找文件"""
    results = []
    for root, _, files in os.walk(directory):
        for f in files:
            if f.lower() in [name.lower() for name in filenames]:
                results.append(os.path.join(root, f))
    return results

def find_files_by_ext(directory: str, exts: List[str]) -> List[str]:
    """按扩展名查找文件"""
    results = []
    for root, _, files in os.walk(directory):
        for f in files:
            if os.path.splitext(f)[1].lower() in [e.lower() for e in exts]:
                results.append(os.path.join(root, f))
    return results

def detect_sensitive_field(field_name: str) -> Tuple[bool, str]:
    """检测字段是否为敏感字段"""
    field_lower = field_name.lower().strip()
    for sensitive_type, patterns in SENSITIVE_FIELD_PATTERNS:
        for pattern in patterns:
            if pattern == field_lower or field_lower.startswith(pattern + "_") or field_lower.endswith("_" + pattern):
                return True, sensitive_type
    return False, ""

# ============================================================================
# 文件扫描器
# ============================================================================

class FileScanner:
    """文件扫描器"""

    # 忽略的目录
    IGNORE_DIRS = {'.git', '.svn', '.hg', 'node_modules', '__pycache__', '.idea',
                   '.vscode', 'target', 'build', 'dist', 'vendor', 'venv', '.venv',
                   'env', '.env', 'logs', 'log', 'tmp', 'temp', '.cache', '.tox',
                   '.mypy_cache', '.pytest_cache', '.gradle', '.mvn', 'coverage',
                   'htmlcov', '.next', '.nuxt', '.output', '.svelte-kit'}

    # 忽略的文件
    IGNORE_FILES = {'.DS_Store', 'Thumbs.db', 'desktop.ini', '.gitignore',
                     '.gitattributes', '.editorconfig', '.prettierrc', '.eslintrc',
                     '.babelrc', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
                     'composer.lock', 'poetry.lock', 'Pipfile.lock', 'go.sum',
                     'Cargo.lock', 'mix.lock', 'rebar.lock', 'erlang.mk'}

    def __init__(self, input_dir: str):
        self.input_dir = os.path.abspath(input_dir)
        self.files: List[FileInfo] = []
        self.dirs: List[str] = []

    def scan(self) -> List[FileInfo]:
        """扫描目录下所有文件"""
        logger.info(f"开始扫描目录: {self.input_dir}")

        if not os.path.isdir(self.input_dir):
            logger.error(f"输入目录不存在: {self.input_dir}")
            sys.exit(1)

        for root, dirs, files in os.walk(self.input_dir):
            # 过滤忽略目录
            dirs[:] = [d for d in dirs if d not in self.IGNORE_DIRS and not d.startswith('.')]

            for filename in files:
                if filename in self.IGNORE_FILES or filename.startswith('.'):
                    continue

                filepath = os.path.join(root, filename)
                rel_path = os.path.relpath(filepath, self.input_dir)

                try:
                    stat = os.stat(filepath)
                    ext = os.path.splitext(filename)[1].lower()

                    file_info = FileInfo(
                        path=rel_path,
                        name=filename,
                        ext=ext,
                        size=stat.st_size,
                        md5=get_file_md5(filepath)
                    )
                    self.files.append(file_info)
                except Exception as e:
                    logger.warning(f"跳过文件 {rel_path}: {e}")

        logger.info(f"扫描完成，共发现 {len(self.files)} 个文件")
        return self.files

    def get_files_by_ext(self, ext: str) -> List[FileInfo]:
        """按扩展名获取文件"""
        return [f for f in self.files if f.ext == ext.lower()]

    def get_files_by_name(self, name: str) -> List[FileInfo]:
        """按文件名获取文件"""
        return [f for f in self.files if f.name.lower() == name.lower()]

    def get_abs_path(self, rel_path: str) -> str:
        """获取绝对路径"""
        return os.path.join(self.input_dir, rel_path)

# ============================================================================
# L1 前端识别器
# ============================================================================

class FrontendDetector:
    """L1前端识别器"""

    def __init__(self, scanner: FileScanner):
        self.scanner = scanner
        self.info = FrontendInfo()

    def detect(self) -> FrontendInfo:
        """识别前端项目"""
        logger.info("开始识别 L1 前端项目...")

        # 检查 package.json
        package_json_files = self.scanner.get_files_by_name('package.json')
        if package_json_files:
            self._detect_by_package_json(package_json_files[0])

        # 检查前端框架特征文件
        self._detect_framework_features()

        # 检查静态资源
        self._detect_static_resources()

        # 检查入口页面
        self._detect_entry_page()

        # 检查API路由前缀
        self._detect_api_prefix()

        if self.info.detected:
            logger.info(f"L1 前端识别完成: 框架={self.info.framework}, 端口={self.info.default_port}")
        else:
            logger.info("未检测到 L1 前端项目")

        return self.info

    def _detect_by_package_json(self, file_info: FileInfo):
        """通过 package.json 识别前端框架"""
        abs_path = self.scanner.get_abs_path(file_info.path)
        content = read_file_safe(abs_path)

        try:
            pkg = json.loads(content)
            self.info.files.append(file_info.path)

            dependencies = {}
            dependencies.update(pkg.get('dependencies', {}))
            dependencies.update(pkg.get('devDependencies', {}))
            self.info.dependencies = dependencies

            # 识别 Vue
            if 'vue' in dependencies:
                self.info.detected = True
                self.info.framework = 'vue'
                self.info.framework_version = dependencies.get('vue', 'unknown')
                self.info.default_port = 5173  # Vite 默认端口
                if 'vue-cli-service' in dependencies or '@vue/cli-service' in dependencies:
                    self.info.default_port = 8080

            # 识别 React
            elif 'react' in dependencies:
                self.info.detected = True
                self.info.framework = 'react'
                self.info.framework_version = dependencies.get('react', 'unknown')
                self.info.default_port = 3000
                if 'next' in dependencies or 'next' in dependencies.get('next', {}):
                    self.info.default_port = 3000

            # 识别 Angular
            elif '@angular/core' in dependencies:
                self.info.detected = True
                self.info.framework = 'angular'
                self.info.framework_version = dependencies.get('@angular/core', 'unknown')
                self.info.default_port = 4200

            # 识别 Svelte
            elif 'svelte' in dependencies:
                self.info.detected = True
                self.info.framework = 'svelte'
                self.info.default_port = 5173

            # 纯静态前端（有前端依赖但无框架）
            elif any(k in dependencies for k in ['webpack', 'vite', 'rollup', 'parcel', 'gulp']):
                self.info.detected = True
                self.info.framework = 'static'
                self.info.default_port = 8080

            # 从 scripts 中提取端口
            scripts = pkg.get('scripts', {})
            for script_name in ['dev', 'serve', 'start', 'preview']:
                script_cmd = scripts.get(script_name, '')
                port_match = re.search(r'--port\s+(\d+)|-p\s+(\d+)|:(\d{4})', script_cmd)
                if port_match:
                    port = int(port_match.group(1) or port_match.group(2) or port_match.group(3))
                    if 1000 < port < 65535:
                        self.info.default_port = port
                        break

        except json.JSONDecodeError:
            logger.warning(f"package.json 解析失败: {file_info.path}")

    def _detect_framework_features(self):
        """检测框架特征文件"""
        # Vue 特征
        vue_files = self.scanner.get_files_by_ext('.vue')
        if vue_files:
            self.info.detected = True
            if not self.info.framework:
                self.info.framework = 'vue'
            self.info.files.extend([f.path for f in vue_files[:10]])

        # React 特征
        jsx_files = self.scanner.get_files_by_ext('.jsx') + self.scanner.get_files_by_ext('.tsx')
        if jsx_files:
            self.info.detected = True
            if not self.info.framework:
                self.info.framework = 'react'
            self.info.files.extend([f.path for f in jsx_files[:10]])

        # Angular 特征
        if self.scanner.get_files_by_name('angular.json') or self.scanner.get_files_by_name('.angular-cli.json'):
            self.info.detected = True
            if not self.info.framework:
                self.info.framework = 'angular'

        # 检查 vue.config.js / vite.config.js
        for config_file in ['vue.config.js', 'vite.config.js', 'vite.config.ts', 'next.config.js', 'nuxt.config.js']:
            files = self.scanner.get_files_by_name(config_file)
            if files:
                self.info.files.append(files[0].path)
                content = read_file_safe(self.scanner.get_abs_path(files[0].path))
                port_match = re.search(r'port\s*:\s*(\d+)', content)
                if port_match:
                    self.info.default_port = int(port_match.group(1))

    def _detect_static_resources(self):
        """检测静态资源目录"""
        static_dirs = ['static', 'public', 'assets', 'dist', 'build', 'img', 'images',
                       'css', 'js', 'fonts', 'media', 'uploads']

        for file_info in self.scanner.files:
            path_parts = file_info.path.replace('\\', '/').split('/')
            for part in path_parts:
                if part.lower() in static_dirs:
                    static_path = '/'.join(path_parts[:path_parts.index(part) + 1])
                    if static_path not in self.info.static_paths:
                        self.info.static_paths.append(static_path)
                    break

        # 检测静态资源文件
        static_exts = ['.html', '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg',
                        '.ico', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.webm', '.mp3']
        static_files = [f for f in self.scanner.files if f.ext in static_exts]
        if static_files and not self.info.detected:
            # 纯静态页面
            html_files = [f for f in static_files if f.ext == '.html']
            if html_files:
                self.info.detected = True
                self.info.framework = 'static'
                self.info.default_port = 80
                self.info.files.extend([f.path for f in html_files[:5]])

    def _detect_entry_page(self):
        """检测入口页面"""
        entry_candidates = ['index.html', 'index.htm', 'default.html', 'main.html', 'home.html']
        for name in entry_candidates:
            files = self.scanner.get_files_by_name(name)
            if files:
                # 优先选择根目录或 public/dist 下的
                for f in files:
                    if f.path.count(os.sep) <= 1 or any(d in f.path for d in ['public', 'dist', 'build', 'static']):
                        self.info.entry_page = f.path
                        return
                self.info.entry_page = files[0].path
                return

    def _detect_api_prefix(self):
        """检测API路由前缀"""
        # 从前端代码中提取 API 前缀
        api_patterns = [
            r'(?:baseURL|baseUrl|apiPrefix|api_prefix|API_PREFIX)\s*[:=]\s*["\']([^"\']+)["\']',
            r'(?:axios|fetch|ajax)\.(?:create|defaults)\s*\(\s*\{[^}]*baseURL\s*:\s*["\']([^"\']+)["\']',
            r'proxy\s*:\s*\{[^}]*["\'](/[^"\']+)["\']\s*:',
        ]

        js_files = self.scanner.get_files_by_ext('.js') + self.scanner.get_files_by_ext('.ts')
        js_files += self.scanner.get_files_by_ext('.vue') + self.scanner.get_files_by_ext('.jsx')
        js_files += self.scanner.get_files_by_ext('.tsx')

        for file_info in js_files[:50]:  # 限制扫描文件数
            content = read_file_safe(self.scanner.get_abs_path(file_info.path))
            for pattern in api_patterns:
                match = re.search(pattern, content)
                if match:
                    prefix = match.group(1)
                    if prefix and prefix != '/' and len(prefix) < 50:
                        self.info.api_prefix = prefix.rstrip('/')
                        return

        # 默认 /api
        if not self.info.api_prefix:
            self.info.api_prefix = "/api"

# ============================================================================
# L2 后端识别器
# ============================================================================

class BackendDetector:
    """L2后端识别器"""

    def __init__(self, scanner: FileScanner):
        self.scanner = scanner
        self.info = BackendInfo()

    def detect(self) -> BackendInfo:
        """识别后端项目"""
        logger.info("开始识别 L2 后端项目...")

        # 按语言检测（按优先级顺序，检测到即停止）
        if not self.info.detected:
            self._detect_java()
        if not self.info.detected:
            self._detect_python()
        if not self.info.detected:
            self._detect_nodejs()
        if not self.info.detected:
            self._detect_go()

        # 提取 API 路由
        if self.info.detected:
            self._extract_api_routes()
            self._extract_db_config()
            self._generate_start_command()
            logger.info(f"L2 后端识别完成: 语言={self.info.language}, 框架={self.info.framework}, 端口={self.info.service_port}")
        else:
            logger.info("未检测到 L2 后端项目")

        return self.info

    def _detect_java(self):
        """检测 Java 项目"""
        pom_files = self.scanner.get_files_by_name('pom.xml')
        build_gradle_files = self.scanner.get_files_by_name('build.gradle') + self.scanner.get_files_by_name('build.gradle.kts')

        if pom_files or build_gradle_files:
            self.info.detected = True
            self.info.language = 'java'
            self.info.files.extend([f.path for f in pom_files])
            self.info.files.extend([f.path for f in build_gradle_files])

            # 检测 Spring Boot
            for pom_file in pom_files:
                content = read_file_safe(self.scanner.get_abs_path(pom_file.path))
                if 'spring-boot' in content.lower() or 'springboot' in content.lower():
                    self.info.framework = 'springboot'
                    self.info.default_port = 8080
                    # 提取版本
                    version_match = re.search(r'<spring-boot\.version>([^<]+)</spring-boot\.version>', content)
                    if version_match:
                        self.info.framework_version = version_match.group(1)
                    break

            if not self.info.framework:
                self.info.framework = 'java-other'
                self.info.default_port = 8080

            # 检测 application.properties/yml
            for config_name in ['application.properties', 'application.yml', 'application.yaml']:
                config_files = self.scanner.get_files_by_name(config_name)
                for cf in config_files:
                    self.info.files.append(cf.path)
                    content = read_file_safe(self.scanner.get_abs_path(cf.path))
                    # 提取端口
                    if config_name.endswith('.properties'):
                        port_match = re.search(r'server\.port\s*=\s*(\d+)', content)
                    else:
                        port_match = re.search(r'port\s*:\s*(\d+)', content)
                    if port_match:
                        self.info.service_port = int(port_match.group(1))

            # Java 文件
            java_files = self.scanner.get_files_by_ext('.java')
            self.info.files.extend([f.path for f in java_files[:10]])

    def _detect_python(self):
        """检测 Python 项目"""
        py_files = self.scanner.get_files_by_ext('.py')
        requirements_files = self.scanner.get_files_by_name('requirements.txt')
        setup_files = self.scanner.get_files_by_name('setup.py') + self.scanner.get_files_by_name('pyproject.toml')
        manage_py = self.scanner.get_files_by_name('manage.py')

        if py_files and (requirements_files or setup_files or manage_py):
            self.info.detected = True
            self.info.language = 'python'
            self.info.files.extend([f.path for f in requirements_files])
            self.info.files.extend([f.path for f in setup_files])
            self.info.files.extend([f.path for f in manage_py])

            # 读取依赖
            for req_file in requirements_files:
                content = read_file_safe(self.scanner.get_abs_path(req_file.path))
                for line in content.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        pkg_match = re.match(r'([a-zA-Z0-9_-]+)([=<>!~]+[^;]+)?', line)
                        if pkg_match:
                            self.info.dependencies[pkg_match.group(1).lower()] = pkg_match.group(2) or ''

            # 检测 Django
            if manage_py or 'django' in self.info.dependencies:
                self.info.framework = 'django'
                self.info.service_port = 8000
                # 检测 settings.py
                settings_files = self.scanner.get_files_by_name('settings.py')
                for sf in settings_files:
                    self.info.files.append(sf.path)
                    content = read_file_safe(self.scanner.get_abs_path(sf.path))
                    # 提取端口（通常在 manage.py 或启动命令中）
            # 检测 Flask
            elif 'flask' in self.info.dependencies:
                self.info.framework = 'flask'
                self.info.service_port = 5000
            # 检测 FastAPI
            elif 'fastapi' in self.info.dependencies:
                self.info.framework = 'fastapi'
                self.info.service_port = 8000
            # 检测 Tornado
            elif 'tornado' in self.info.dependencies:
                self.info.framework = 'tornado'
                self.info.service_port = 8888
            else:
                self.info.framework = 'python-other'
                self.info.service_port = 8000

            # 从代码中提取端口
            for py_file in py_files[:20]:
                content = read_file_safe(self.scanner.get_abs_path(py_file.path))
                port_match = re.search(r'(?:port|PORT)\s*=\s*(\d{4,5})', content)
                if port_match:
                    port = int(port_match.group(1))
                    if 1000 < port < 65535:
                        self.info.service_port = port
                        break
                # Flask app.run(port=)
                run_match = re.search(r'app\.run\s*\([^)]*port\s*=\s*(\d+)', content)
                if run_match:
                    self.info.service_port = int(run_match.group(1))
                    break

            self.info.files.extend([f.path for f in py_files[:10]])

    def _detect_nodejs(self):
        """检测 Node.js 项目"""
        package_json_files = self.scanner.get_files_by_name('package.json')
        js_files = self.scanner.get_files_by_ext('.js')
        ts_files = self.scanner.get_files_by_ext('.ts')

        if package_json_files and (js_files or ts_files):
            # 检查是否为纯前端（已有前端检测处理）
            # 后端 Node.js 通常有 server.js/app.js/index.js 且包含 express/koa/nest
            abs_path = self.scanner.get_abs_path(package_json_files[0].path)
            content = read_file_safe(abs_path)

            try:
                pkg = json.loads(content)
                dependencies = {}
                dependencies.update(pkg.get('dependencies', {}))
                dependencies.update(pkg.get('devDependencies', {}))

                # 检测后端框架
                backend_frameworks = ['express', 'koa', 'nest', '@nestjs/core', 'hapi', 'fastify',
                                      'sails', 'loopback', 'adonis', 'egg', 'midway', 'thinkjs',
                                      'mysql', 'mysql2', 'pg', 'mongodb', 'mongoose', 'sequelize',
                                      'typeorm', 'prisma', 'redis', 'ioredis']

                has_backend_dep = any(fw in dependencies for fw in backend_frameworks)
                has_server_file = any(f.name.lower() in ['server.js', 'app.js', 'index.js', 'main.js', 'server.ts', 'app.ts'] for f in js_files + ts_files)

                if has_backend_dep or has_server_file:
                    self.info.detected = True
                    self.info.language = 'nodejs'
                    self.info.dependencies = dependencies
                    self.info.files.append(package_json_files[0].path)

                    if 'express' in dependencies:
                        self.info.framework = 'express'
                        self.info.service_port = 3000
                    elif 'koa' in dependencies:
                        self.info.framework = 'koa'
                        self.info.service_port = 3000
                    elif '@nestjs/core' in dependencies or 'nest' in dependencies:
                        self.info.framework = 'nestjs'
                        self.info.service_port = 3000
                    elif 'fastify' in dependencies:
                        self.info.framework = 'fastify'
                        self.info.service_port = 3000
                    elif 'egg' in dependencies:
                        self.info.framework = 'egg'
                        self.info.service_port = 7001
                    else:
                        self.info.framework = 'nodejs-other'
                        self.info.service_port = 3000

                    # 从代码中提取端口
                    for js_file in js_files[:20] + ts_files[:20]:
                        content = read_file_safe(self.scanner.get_abs_path(js_file.path))
                        listen_match = re.search(r'(?:app|server|http)\.listen\s*\(\s*(\d{4,5})', content)
                        if listen_match:
                            self.info.service_port = int(listen_match.group(1))
                            break
                        port_match = re.search(r'(?:port|PORT)\s*[:=]\s*(\d{4,5})', content)
                        if port_match:
                            port = int(port_match.group(1))
                            if 1000 < port < 65535:
                                self.info.service_port = port
                                break

                    self.info.files.extend([f.path for f in js_files[:5]])
                    self.info.files.extend([f.path for f in ts_files[:5]])

            except json.JSONDecodeError:
                pass

    def _detect_go(self):
        """检测 Go 项目"""
        go_mod_files = self.scanner.get_files_by_name('go.mod')
        go_files = self.scanner.get_files_by_ext('.go')

        if go_mod_files and go_files:
            self.info.detected = True
            self.info.language = 'go'
            self.info.files.extend([f.path for f in go_mod_files])

            # 读取 go.mod
            content = read_file_safe(self.scanner.get_abs_path(go_mod_files[0].path))
            for line in content.split('\n'):
                line = line.strip()
                if line and not line.startswith('//') and not line.startswith('module') and not line.startswith('go '):
                    parts = line.split()
                    if parts:
                        self.info.dependencies[parts[0]] = parts[1] if len(parts) > 1 else ''

            # 检测 Gin
            if any('gin-gonic/gin' in dep for dep in self.info.dependencies):
                self.info.framework = 'gin'
                self.info.service_port = 8080
            elif any('echo' in dep for dep in self.info.dependencies):
                self.info.framework = 'echo'
                self.info.service_port = 8080
            elif any('fiber' in dep for dep in self.info.dependencies):
                self.info.framework = 'fiber'
                self.info.service_port = 3000
            elif any('beego' in dep for dep in self.info.dependencies):
                self.info.framework = 'beego'
                self.info.service_port = 8080
            else:
                self.info.framework = 'go-other'
                self.info.service_port = 8080

            # 从代码中提取端口
            for go_file in go_files[:20]:
                content = read_file_safe(self.scanner.get_abs_path(go_file.path))
                run_match = re.search(r'(?:router|r|engine)\.Run\s*\(\s*"?:(\d{4,5})"?\s*\)', content)
                if run_match:
                    self.info.service_port = int(run_match.group(1))
                    break
                listen_match = re.search(r'ListenAndServe\s*\(\s*":(\d{4,5})"', content)
                if listen_match:
                    self.info.service_port = int(listen_match.group(1))
                    break

            self.info.files.extend([f.path for f in go_files[:10]])

    def _extract_api_routes(self):
        """提取 API 路由"""
        route_patterns = {
            'springboot': [
                r'@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*["\']([^"\']+)["\']',
                r'@(?:Get|Post|Put|Delete|Patch)Mapping\s*\(\s*value\s*=\s*["\']([^"\']+)["\']',
            ],
            'django': [
                r'path\s*\(\s*["\']([^"\']+)["\']',
                r'url\s*\(\s*["\']([^"\']+)["\']',
                r're_path\s*\(\s*["\']([^"\']+)["\']',
            ],
            'flask': [
                r'@app\.route\s*\(\s*["\']([^"\']+)["\']',
                r'@(?:bp|blueprint)\.route\s*\(\s*["\']([^"\']+)["\']',
            ],
            'fastapi': [
                r'@app\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
                r'@router\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            ],
            'express': [
                r'app\.(?:get|post|put|delete|patch|use)\s*\(\s*["\']([^"\']+)["\']',
                r'router\.(?:get|post|put|delete|patch|use)\s*\(\s*["\']([^"\']+)["\']',
            ],
            'koa': [
                r'router\.(?:get|post|put|delete|patch|all)\s*\(\s*["\']([^"\']+)["\']',
            ],
            'nestjs': [
                r'@(?:Get|Post|Put|Delete|Patch|All)\s*\(\s*["\']?([^"\')]*)["\']?\s*\)',
                r'@Controller\s*\(\s*["\']([^"\']+)["\']',
            ],
            'gin': [
                r'(?:r|router|engine)\.(?:GET|POST|PUT|DELETE|PATCH|Any|Group)\s*\(\s*"([^"]+)"',
            ],
            'echo': [
                r'(?:e|echo)\.(?:GET|POST|PUT|DELETE|PATCH|Any)\s*\(\s*"([^"]+)"',
            ],
        }

        patterns = route_patterns.get(self.info.framework, [])
        if not patterns:
            return

        # 获取相关源代码文件
        source_exts = {
            'java': ['.java'],
            'python': ['.py'],
            'nodejs': ['.js', '.ts'],
            'go': ['.go'],
        }.get(self.info.language, [])

        source_files = []
        for ext in source_exts:
            source_files.extend(self.scanner.get_files_by_ext(ext))

        routes = []
        for file_info in source_files[:50]:
            content = read_file_safe(self.scanner.get_abs_path(file_info.path))
            for pattern in patterns:
                matches = re.findall(pattern, content)
                for route in matches:
                    if route and route not in [r['path'] for r in routes]:
                        # 推断 HTTP 方法
                        method = 'GET'
                        if re.search(r'@PostMapping|\.post\(|POST\(', content[max(0, content.find(route) - 50):content.find(route) + 50]):
                            method = 'POST'
                        elif re.search(r'@PutMapping|\.put\(|PUT\(', content[max(0, content.find(route) - 50):content.find(route) + 50]):
                            method = 'PUT'
                        elif re.search(r'@DeleteMapping|\.delete\(|DELETE\(', content[max(0, content.find(route) - 50):content.find(route) + 50]):
                            method = 'DELETE'

                        routes.append({
                            'path': route,
                            'method': method,
                            'file': file_info.path
                        })

        self.info.api_routes = routes[:50]  # 限制数量
        logger.info(f"提取到 {len(self.info.api_routes)} 个 API 路由")

    def _extract_db_config(self):
        """提取数据库连接配置"""
        db_patterns = {
            'springboot': [
                r'spring\.datasource\.url\s*=\s*([^\s]+)',
                r'spring\.datasource\.username\s*=\s*([^\s]+)',
                r'spring\.datasource\.password\s*=\s*([^\s]+)',
                r'url\s*:\s*jdbc:mysql://([^:/]+):(\d+)/([^\s?]+)',
            ],
            'django': [
                r'["\']ENGINE["\']\s*:\s*["\']([^"\']+)["\']',
                r'["\']NAME["\']\s*:\s*["\']([^"\']+)["\']',
                r'["\']USER["\']\s*:\s*["\']([^"\']+)["\']',
                r'["\']PASSWORD["\']\s*:\s*["\']([^"\']+)["\']',
                r'["\']HOST["\']\s*:\s*["\']([^"\']+)["\']',
                r'["\']PORT["\']\s*:\s*["\']?(\d+)',
            ],
            'flask': [
                r'SQLALCHEMY_DATABASE_URI\s*=\s*["\']([^"\']+)["\']',
                r'DATABASE_URL\s*=\s*["\']([^"\']+)["\']',
                r'mysql://([^:]+):([^@]+)@([^:/]+):(\d+)/([^\s?]+)',
            ],
            'fastapi': [
                r'DATABASE_URL\s*=\s*["\']([^"\']+)["\']',
                r'SQLALCHEMY_DATABASE_URL\s*=\s*["\']([^"\']+)["\']',
            ],
            'express': [
                r'(?:createConnection|createPool)\s*\(\s*\{[^}]*host\s*:\s*["\']([^"\']+)["\']',
                r'host\s*:\s*["\']([^"\']+)["\']',
                r'port\s*:\s*(\d+)',
                r'user\s*:\s*["\']([^"\']+)["\']',
                r'password\s*:\s*["\']([^"\']+)["\']',
                r'database\s*:\s*["\']([^"\']+)["\']',
            ],
            'nestjs': [
                r'host\s*:\s*["\']([^"\']+)["\']',
                r'port\s*:\s*(\d+)',
                r'username\s*:\s*["\']([^"\']+)["\']',
                r'password\s*:\s*["\']([^"\']+)["\']',
                r'database\s*:\s*["\']([^"\']+)["\']',
            ],
            'gin': [
                r'([^:]+):([^@]+)@tcp\(([^:]+):(\d+)\)/([^\s?]+)',
                r'DSN\s*=\s*"([^"]+)"',
                r'USER\s*=\s*"([^"]+)"',
                r'PASSWORD\s*=\s*"([^"]+)"',
                r'HOST\s*=\s*"([^"]+)"',
                r'PORT\s*=\s*"(\d+)"',
                r'DBNAME\s*=\s*"([^"]+)"',
            ],
        }

        patterns = db_patterns.get(self.info.framework, [])
        if not patterns:
            # 通用模式
            patterns = [
                r'mysql://([^:]+):([^@]+)@([^:/]+):(\d+)/([^\s?]+)',
                r'jdbc:mysql://([^:/]+):(\d+)/([^\s?]+)',
                r'host\s*[:=]\s*["\']?([^"\'\s,]+)',
                r'port\s*[:=]\s*(\d+)',
                r'database\s*[:=]\s*["\']?([^"\'\s,]+)',
                r'username\s*[:=]\s*["\']?([^"\'\s,]+)',
                r'password\s*[:=]\s*["\']?([^"\'\s,]+)',
            ]

        # 扫描配置文件和源代码
        config_files = []
        for name in ['application.properties', 'application.yml', 'application.yaml',
                     'settings.py', 'config.py', 'database.py', 'db.py',
                     '.env', 'config.json', 'config.yaml', 'config.yml',
                     'ormconfig.json', 'typeorm.config.ts', 'prisma/schema.prisma']:
            config_files.extend(self.scanner.get_files_by_name(name))

        source_exts = ['.java', '.py', '.js', '.ts', '.go']
        source_files = []
        for ext in source_exts:
            source_files.extend(self.scanner.get_files_by_ext(ext))

        all_files = config_files + source_files[:30]

        for file_info in all_files:
            content = read_file_safe(self.scanner.get_abs_path(file_info.path))
            for pattern in patterns:
                matches = re.findall(pattern, content)
                for match in matches:
                    if isinstance(match, tuple):
                        # 多组匹配
                        if len(match) >= 5:
                            self.info.db_config['username'] = match[0]
                            self.info.db_config['password'] = match[1]
                            self.info.db_config['host'] = match[2]
                            self.info.db_config['port'] = match[3]
                            self.info.db_config['database'] = match[4]
                        elif len(match) == 3:
                            self.info.db_config['host'] = match[0]
                            self.info.db_config['port'] = match[1]
                            self.info.db_config['database'] = match[2]
                    else:
                        # 单组匹配，根据模式判断
                        if 'username' in pattern.lower() or 'user' in pattern.lower():
                            self.info.db_config['username'] = match
                        elif 'password' in pattern.lower():
                            self.info.db_config['password'] = match
                        elif 'host' in pattern.lower():
                            self.info.db_config['host'] = match
                        elif 'port' in pattern.lower() and match.isdigit():
                            self.info.db_config['port'] = match
                        elif 'database' in pattern.lower() or 'dbname' in pattern.lower():
                            self.info.db_config['database'] = match

        # 设置默认值
        self.info.db_config.setdefault('type', 'mysql')
        self.info.db_config.setdefault('host', '127.0.0.1')
        self.info.db_config.setdefault('port', '3306')
        self.info.db_config.setdefault('database', 'business_db')
        self.info.db_config.setdefault('username', 'app_user')
        self.info.db_config.setdefault('password', 'app_password')

    def _generate_start_command(self):
        """生成启动命令"""
        commands = {
            'springboot': 'java -jar app.jar --server.port={port}',
            'django': 'python3 manage.py runserver 0.0.0.0:{port}',
            'flask': 'python3 app.py',
            'fastapi': 'uvicorn main:app --host 0.0.0.0 --port {port}',
            'tornado': 'python3 app.py',
            'express': 'node server.js',
            'koa': 'node app.js',
            'nestjs': 'node dist/main.js',
            'gin': './app',
            'echo': './app',
        }

        cmd_template = commands.get(self.info.framework, 'python3 app.py')
        self.info.start_command = cmd_template.format(port=self.info.service_port)

# ============================================================================
# L3 数据库识别器
# ============================================================================

class DatabaseDetector:
    """L3数据库识别器"""

    def __init__(self, scanner: FileScanner):
        self.scanner = scanner
        self.info = DatabaseInfo()

    def detect(self) -> DatabaseInfo:
        """识别数据库脚本"""
        logger.info("开始识别 L3 数据库脚本...")

        sql_files = self.scanner.get_files_by_ext('.sql')
        if not sql_files:
            logger.info("未检测到 SQL 脚本文件")
            return self.info

        self.info.detected = True
        self.info.sql_files = [f.path for f in sql_files]

        # 解析每个 SQL 文件
        for sql_file in sql_files:
            self._parse_sql_file(sql_file)

        # 识别敏感字段
        self._identify_sensitive_fields()

        # 提取数据库名
        self._extract_database_name()

        logger.info(f"L3 数据库识别完成: {len(self.info.tables)} 个表, {len(self.info.sensitive_fields)} 个敏感字段")
        return self.info

    def _parse_sql_file(self, file_info: FileInfo):
        """解析 SQL 文件，提取表结构"""
        content = read_file_safe(self.scanner.get_abs_path(file_info.path))

        # 移除注释
        content = re.sub(r'--[^\n]*', '', content)
        content = re.sub(r'/\*.*?\*/', '', content, flags=re.DOTALL)

        # 使用手动括号匹配提取 CREATE TABLE 语句（避免字段类型括号干扰）
        create_table_start = re.compile(
            r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"]?(\w+)[`"]?\s*\(',
            re.IGNORECASE
        )

        pos = 0
        while True:
            match = create_table_start.search(content, pos)
            if not match:
                break

            table_name = match.group(1)
            start_pos = match.end()  # 左括号之后的位置

            # 手动匹配括号，找到对应的右括号
            depth = 1
            i = start_pos
            while i < len(content) and depth > 0:
                if content[i] == '(':
                    depth += 1
                elif content[i] == ')':
                    depth -= 1
                i += 1

            if depth == 0:
                table_body = content[start_pos:i - 1]
                pos = i  # 从右括号之后继续搜索
            else:
                # 括号不匹配，跳过
                pos = match.end()
                continue

            # 跳过系统表
            if table_name.lower() in ['mysql', 'information_schema', 'performance_schema', 'sys']:
                continue

            table = DatabaseTable(name=table_name)

            # 解析字段
            field_pattern = re.compile(
                r'[`"]?(\w+)[`"]?\s+([A-Za-z]+(?:\s*\([^)]*\))?(?:\s+UNSIGNED)?)',
                re.IGNORECASE
            )

            # 按行分割，跳过约束行
            lines = table_body.split(',')
            for line in lines:
                line = line.strip()
                # 跳过约束和索引定义
                if re.match(r'^(PRIMARY|UNIQUE|KEY|INDEX|CONSTRAINT|FOREIGN|FULLTEXT|SPATIAL|CHECK)', line, re.IGNORECASE):
                    continue

                field_match = field_pattern.match(line)
                if field_match:
                    field_name = field_match.group(1)
                    field_type = field_match.group(2).strip()

                    # 跳过关键字
                    if field_name.upper() in ['PRIMARY', 'UNIQUE', 'KEY', 'INDEX', 'CONSTRAINT',
                                                'FOREIGN', 'FULLTEXT', 'SPATIAL', 'CHECK',
                                                'DEFAULT', 'AUTO_INCREMENT', 'COMMENT',
                                                'CHARACTER', 'COLLATE', 'ENGINE']:
                        continue

                    is_sensitive, sensitive_type = detect_sensitive_field(field_name)
                    table.fields.append(DatabaseField(
                        name=field_name,
                        type=field_type,
                        is_sensitive=is_sensitive,
                        sensitive_type=sensitive_type
                    ))

            if table.fields:
                # 避免重复表
                if not any(t.name == table_name for t in self.info.tables):
                    self.info.tables.append(table)

    def _identify_sensitive_fields(self):
        """识别敏感字段并汇总"""
        for table in self.info.tables:
            for field in table.fields:
                if field.is_sensitive:
                    self.info.sensitive_fields.append({
                        'table': table.name,
                        'field': field.name,
                        'type': field.sensitive_type,
                        'data_type': field.type
                    })

    def _extract_database_name(self):
        """提取数据库名称"""
        for sql_file in self.info.sql_files:
            content = read_file_safe(self.scanner.get_abs_path(sql_file))
            match = re.search(r'CREATE\s+DATABASE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"]?(\w+)[`"]?', content, re.IGNORECASE)
            if match:
                self.info.database_name = match.group(1)
                return

        # 从 USE 语句提取
        for sql_file in self.info.sql_files:
            content = read_file_safe(self.scanner.get_abs_path(sql_file))
            match = re.search(r'USE\s+[`"]?(\w+)[`"]?', content, re.IGNORECASE)
            if match:
                self.info.database_name = match.group(1)
                return

# ============================================================================
# 配置生成器
# ============================================================================

class ConfigGenerator:
    """配置生成器"""

    def __init__(self, inventory: AssetInventory, output_dir: str):
        self.inventory = inventory
        self.output_dir = os.path.abspath(output_dir)
        self.l1_dir = os.path.join(self.output_dir, 'L1')
        self.l2_dir = os.path.join(self.output_dir, 'L2')
        self.l3_dir = os.path.join(self.output_dir, 'L3')
        self.deploy_params = DeployParams()

    def generate(self):
        """生成所有配置"""
        logger.info("开始生成三层防护配置...")

        # 创建目录
        for d in [self.l1_dir, self.l2_dir, self.l3_dir]:
            os.makedirs(d, exist_ok=True)

        # 生成各层配置
        self._generate_l1_config()
        self._generate_l2_config()
        self._generate_l3_config()

        # 生成资产清单和部署参数
        self._generate_asset_inventory()
        self._generate_deploy_params()
        self._generate_config_readme()

        logger.info("配置生成完成")

    def _generate_l1_config(self):
        """生成 L1 配置"""
        frontend = self.inventory.frontend
        if not frontend.detected:
            logger.info("无 L1 前端，跳过 L1 配置生成")
            return

        config = {
            'layer': 'L1',
            'type': 'frontend',
            'framework': frontend.framework,
            'framework_version': frontend.framework_version,
            'entry_page': frontend.entry_page,
            'api_prefix': frontend.api_prefix,
            'default_port': frontend.default_port,
            'static_paths': frontend.static_paths,
            'reverse_proxy': {
                'enabled': True,
                'routes': []
            },
            'rate_limit': {
                'enabled': True,
                'requests_per_second': 10,
                'burst': 20
            },
            'security_headers': {
                'HSTS': 'max-age=63072000; includeSubDomains; preload',
                'X-Frame-Options': 'SAMEORIGIN',
                'X-Content-Type-Options': 'nosniff',
                'CSP': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'"
            },
            'static_cache': {
                'enabled': True,
                'extensions': ['.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff', '.woff2', '.ttf', '.eot'],
                'cache_time': '7d'
            }
        }

        # 生成反向代理路由（如果有后端）
        backend = self.inventory.backend
        if backend.detected:
            config['reverse_proxy']['routes'].append({
                'path': backend.api_routes[0]['path'] if backend.api_routes else '/api',
                'backend': f'http://l2-backend:{backend.service_port}',
                'description': f'转发 {backend.framework} 后端 API'
            })
            # 通用 API 前缀转发
            if frontend.api_prefix:
                config['reverse_proxy']['routes'].append({
                    'path': frontend.api_prefix,
                    'backend': f'http://l2-backend:{backend.service_port}',
                    'description': 'API 前缀转发到 L2 后端'
                })

        # 写入配置
        config_path = os.path.join(self.l1_dir, 'l1-config.json')
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        # 生成 nginx 配置片段
        nginx_config = self._generate_l1_nginx_config(config)
        nginx_path = os.path.join(self.l1_dir, 'nginx-location.conf')
        with open(nginx_path, 'w', encoding='utf-8') as f:
            f.write(nginx_config)

        # 记录部署参数
        self.deploy_params.l1_ports.append(80)
        self.deploy_params.l1_ports.append(443)
        self.deploy_params.l1_env = {
            'SERVER_NAME': '_',
            'RATE_LIMIT_RPS': '10',
            'RATE_LIMIT_BURST': '20'
        }
        self.deploy_params.l1_mounts = [
            f'./frontend:/app:ro',
            f'./L1/nginx-location.conf:/etc/nginx/conf.d/default.conf:ro'
        ]

        logger.info(f"L1 配置已生成: {config_path}")

    def _generate_l1_nginx_config(self, config: dict) -> str:
        """生成 L1 nginx 配置片段"""
        lines = [
            '# 望哨 L1 Nginx 配置 - 自动生成',
            f'# 前端框架: {config["framework"]}',
            f'# 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            'server {',
            '    listen 80;',
            '    server_name _;',
            '',
            '    # 安全响应头',
            '    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
            '    add_header X-Frame-Options "SAMEORIGIN" always;',
            '    add_header X-Content-Type-Options "nosniff" always;',
            '    add_header Content-Security-Policy "default-src \'self\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: https:; font-src \'self\' data:;" always;',
            '',
            '    # 隐藏服务指纹',
            '    server_tokens off;',
            '',
            '    # 限流',
            '    limit_req zone=req_limit_per_ip burst=20 nodelay;',
            '',
        ]

        # 静态资源缓存
        if config['static_cache']['enabled']:
            exts = '|'.join(e.lstrip('.') for e in config['static_cache']['extensions'])
            lines.extend([
                f'    # 静态资源缓存',
                f'    location ~* \\.({exts})$ {{',
                f'        root /app;',
                f'        expires 7d;',
                f'        add_header Cache-Control "public, immutable";',
                f'    }}',
                '',
            ])

        # 反向代理路由
        for route in config['reverse_proxy']['routes']:
            lines.extend([
                f'    # API 转发: {route["description"]}',
                f'    location {route["path"]} {{',
                f'        proxy_pass {route["backend"]};',
                f'        proxy_set_header Host $host;',
                f'        proxy_set_header X-Real-IP $remote_addr;',
                f'        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
                f'        proxy_set_header X-Forwarded-Proto $scheme;',
                f'    }}',
                '',
            ])

        # 前端入口（统一使用正斜杠路径）
        entry_page = config["entry_page"].replace('\\', '/')
        lines.extend([
            '    # 前端入口',
            f'    location / {{',
            f'        root /app;',
            f'        index {entry_page};',
            f'        try_files $uri $uri/ /{entry_page};',
            f'    }}',
            '',
            '    # 健康检查',
            '    location = /health {',
            '        access_log off;',
            '        default_type text/plain;',
            '        return 200 "OK\\n";',
            '    }',
            '}',
        ])

        return '\n'.join(lines)

    def _generate_l2_config(self):
        """生成 L2 配置"""
        backend = self.inventory.backend
        if not backend.detected:
            logger.info("无 L2 后端，跳过 L2 配置生成")
            return

        config = {
            'layer': 'L2',
            'type': 'backend',
            'language': backend.language,
            'framework': backend.framework,
            'framework_version': backend.framework_version,
            'service_port': backend.service_port,
            'start_command': backend.start_command,
            'api_routes': backend.api_routes,
            'database_config': backend.db_config,
            'process_whitelist': self._generate_process_whitelist(backend),
            'network_policy': {
                'inbound': {
                    'allowed_sources': ['l1-gateway'],
                    'allowed_ports': [backend.service_port]
                },
                'outbound': {
                    'allowed_destinations': [],
                    'allowed_ports': []
                }
            },
            'resource_limits': {
                'cpu': '2.0',
                'memory': '1G',
                'max_processes': 256,
                'max_open_files': 65536
            }
        }

        # L3 数据库访问白名单
        db = self.inventory.database
        if db.detected:
            config['network_policy']['outbound']['allowed_destinations'].append('l3-database')
            config['network_policy']['outbound']['allowed_ports'].append(6033)

        # 写入配置
        config_path = os.path.join(self.l2_dir, 'l2-config.json')
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        # 生成环境变量文件
        env_config = self._generate_l2_env_config(backend)
        env_path = os.path.join(self.l2_dir, 'app.env')
        with open(env_path, 'w', encoding='utf-8') as f:
            f.write(env_config)

        # 记录部署参数
        self.deploy_params.l2_ports.append(backend.service_port)
        self.deploy_params.l2_env = {
            'APP_START_CMD': backend.start_command,
            'APP_WORKDIR': '/app',
            'BUSINESS_PORTS': str(backend.service_port),
            'L3_DB_PROXY_HOST': 'l3-database',
            'L3_DB_PROXY_PORT': '6033',
            'RATE_LIMIT_RPS': '100',
            'MAX_RESULT_ROWS': '1000'
        }
        self.deploy_params.l2_mounts = [
            f'./backend:/app:ro',
            f'./L2/app.env:/app/.env:ro'
        ]

        logger.info(f"L2 配置已生成: {config_path}")

    def _generate_process_whitelist(self, backend: BackendInfo) -> List[str]:
        """生成进程白名单"""
        whitelists = {
            'java': ['java', 'javac', 'jar', 'mvn', 'gradle'],
            'python': ['python3', 'python', 'pip', 'pip3', 'uvicorn', 'gunicorn', 'celery'],
            'nodejs': ['node', 'nodejs', 'npm', 'npx', 'pm2', 'nodemon', 'ts-node'],
            'go': ['go', 'app', 'server'],
        }
        return whitelists.get(backend.language, [backend.language])

    def _generate_l2_env_config(self, backend: BackendInfo) -> str:
        """生成 L2 环境变量配置"""
        lines = [
            '# 望哨 L2 环境变量配置 - 自动生成',
            f'# 语言: {backend.language}',
            f'# 框架: {backend.framework}',
            f'# 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            f'# 服务配置',
            f'APP_PORT={backend.service_port}',
            f'APP_HOST=0.0.0.0',
            f'APP_ENV=production',
            '',
            f'# 数据库配置（通过 L3 ProxySQL 代理）',
            f'DB_HOST=l3-database',
            f'DB_PORT=6033',
            f'DB_NAME={backend.db_config.get("database", "business_db")}',
            f'DB_USER={backend.db_config.get("username", "app_user")}',
            f'DB_PASSWORD={backend.db_config.get("password", "app_password")}',
            '',
            f'# 数据库连接字符串',
            f'DATABASE_URL=mysql://{backend.db_config.get("username", "app_user")}:{backend.db_config.get("password", "app_password")}@l3-database:6033/{backend.db_config.get("database", "business_db")}',
            '',
            f'# 安全配置',
            f'SECRET_KEY=blueshield_generated_secret_key_change_me',
            f'JWT_SECRET=blueshield_jwt_secret_change_me',
            '',
        ]
        return '\n'.join(lines)

    def _generate_l3_config(self):
        """生成 L3 配置"""
        db = self.inventory.database
        if not db.detected:
            logger.info("无 L3 数据库，跳过 L3 配置生成")
            return

        config = {
            'layer': 'L3',
            'type': 'database',
            'db_type': db.db_type,
            'database_name': db.database_name,
            'tables': [{'name': t.name, 'field_count': len(t.fields)} for t in db.tables],
            'sensitive_fields': db.sensitive_fields,
            'accounts': [
                {
                    'username': 'app_user',
                    'password': 'Blueshield@App2024',
                    'privileges': ['SELECT'],
                    'databases': [db.database_name],
                    'max_connections': 100,
                    'max_queries_per_hour': 6000
                },
                {
                    'username': 'readonly_user',
                    'password': 'Blueshield@ReadOnly2024',
                    'privileges': ['SELECT'],
                    'databases': [db.database_name],
                    'max_connections': 50,
                    'max_queries_per_hour': 3000
                }
            ],
            'masking_rules': self._generate_masking_rules(db),
            'sql_injection_protection': {
                'enabled': True,
                'rules_count': 100
            },
            'audit': {
                'enabled': True,
                'log_all_queries': True,
                'log_format': 'JSON'
            },
            'fuse': {
                'rate_limit_per_minute': 100,
                'max_result_rows': 1000,
                'bulk_export_threshold': 5000,
                'account_lock_duration': 300
            }
        }

        # 写入配置
        config_path = os.path.join(self.l3_dir, 'l3-config.json')
        with open(config_path, 'w', encoding='utf-8') as f:
            json.dump(config, f, indent=2, ensure_ascii=False)

        # 生成 SQL 初始化脚本
        init_sql = self._generate_l3_init_sql(db)
        sql_path = os.path.join(self.l3_dir, 'init-business.sql')
        with open(sql_path, 'w', encoding='utf-8') as f:
            f.write(init_sql)

        # 生成脱敏规则配置
        mask_conf = self._generate_l3_mask_config(db)
        mask_path = os.path.join(self.l3_dir, 'mask-rules.conf')
        with open(mask_path, 'w', encoding='utf-8') as f:
            f.write(mask_conf)

        # 记录部署参数
        self.deploy_params.l3_ports.append(6033)
        self.deploy_params.l3_ports.append(6032)
        self.deploy_params.l3_env = {
            'MYSQL_DATABASE': db.database_name,
            'MYSQL_USER': 'app_user',
            'MYSQL_PASSWORD': 'Blueshield@App2024',
            'RATE_LIMIT_PER_MINUTE': '100',
            'MAX_RESULT_ROWS': '1000',
            'BULK_EXPORT_THRESHOLD': '5000'
        }
        self.deploy_params.l3_mounts = [
            f'./L3/init-business.sql:/docker-entrypoint-initdb.d/init-business.sql:ro',
            f'./L3/mask-rules.conf:/etc/blueshield/mask-rules.conf:ro',
            f'l3-data:/var/lib/mysql'
        ]

        logger.info(f"L3 配置已生成: {config_path}")

    def _generate_masking_rules(self, db: DatabaseInfo) -> List[dict]:
        """生成脱敏规则"""
        rules = []
        for sf in db.sensitive_fields:
            rule = {
                'table': sf['table'],
                'field': sf['field'],
                'type': sf['type'],
                'method': self._get_mask_method(sf['type'])
            }
            rules.append(rule)
        return rules

    def _get_mask_method(self, sensitive_type: str) -> str:
        """获取脱敏方法"""
        methods = {
            'password': 'forbid',
            'phone': 'mask:3:4:*',
            'id_card': 'mask:4:4:*',
            'email': 'mask_email:2:***',
            'bank_card': 'mask:4:4:*',
            'name': 'mask_name',
            'address': 'mask_address',
            'id_document': 'mask:2:2:*',
            'social_security': 'mask:3:4:*',
            'biometric': 'forbid',
            'health': 'keep',
            'salary': 'keep',
        }
        return methods.get(sensitive_type, 'mask:2:2:*')

    def _generate_l3_init_sql(self, db: DatabaseInfo) -> str:
        """生成 L3 数据库初始化 SQL"""
        lines = [
            '-- 望哨 L3 数据库初始化脚本 - 自动生成',
            f'-- 数据库: {db.database_name}',
            f'-- 表数量: {len(db.tables)}',
            f'-- 敏感字段: {len(db.sensitive_fields)}',
            f'-- 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            f'CREATE DATABASE IF NOT EXISTS `{db.database_name}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;',
            f'USE `{db.database_name}`;',
            '',
            '-- 创建业务账号（仅 SELECT 权限）',
            f"CREATE USER IF NOT EXISTS 'app_user'@'%' IDENTIFIED BY 'Blueshield@App2024';",
            f"GRANT SELECT ON `{db.database_name}`.* TO 'app_user'@'%';",
            f"ALTER USER 'app_user'@'%' MAX_QUERIES_PER_HOUR 6000 MAX_CONNECTIONS_PER_HOUR 1000 MAX_USER_CONNECTIONS 100;",
            '',
            '-- 创建只读账号',
            f"CREATE USER IF NOT EXISTS 'readonly_user'@'%' IDENTIFIED BY 'Blueshield@ReadOnly2024';",
            f"GRANT SELECT ON `{db.database_name}`.* TO 'readonly_user'@'%';",
            f"ALTER USER 'readonly_user'@'%' MAX_QUERIES_PER_HOUR 3000 MAX_USER_CONNECTIONS 50;",
            '',
            'FLUSH PRIVILEGES;',
            '',
        ]

        # 生成脱敏视图
        if db.sensitive_fields:
            lines.extend([
                '-- 创建脱敏视图',
            ])
            # 按表分组
            tables_with_sensitive = set(sf['table'] for sf in db.sensitive_fields)
            for table_name in tables_with_sensitive:
                table = next((t for t in db.tables if t.name == table_name), None)
                if table:
                    view_fields = []
                    for field in table.fields:
                        if field.is_sensitive:
                            if field.sensitive_type == 'password':
                                view_fields.append(f"'********' AS `{field.name}`")
                            elif field.sensitive_type == 'phone':
                                view_fields.append(f"CONCAT(LEFT(`{field.name}`,3),'****',RIGHT(`{field.name}`,4)) AS `{field.name}`")
                            elif field.sensitive_type == 'id_card':
                                view_fields.append(f"CONCAT(LEFT(`{field.name}`,4),'********',RIGHT(`{field.name}`,4)) AS `{field.name}`")
                            elif field.sensitive_type == 'email':
                                view_fields.append(f"CONCAT(LEFT(`{field.name}`,2),'***',SUBSTRING(`{field.name}`,LOCATE('@',`{field.name}`))) AS `{field.name}`")
                            elif field.sensitive_type == 'bank_card':
                                view_fields.append(f"CONCAT(LEFT(`{field.name}`,4),'********',RIGHT(`{field.name}`,4)) AS `{field.name}`")
                            elif field.sensitive_type == 'name':
                                view_fields.append(f"CONCAT(LEFT(`{field.name}`,1),'*') AS `{field.name}`")
                            else:
                                view_fields.append(f"`{field.name}`")
                        else:
                            view_fields.append(f"`{field.name}`")

                    lines.extend([
                        f'CREATE OR REPLACE VIEW `{table_name}_masked` AS',
                        f'SELECT {", ".join(view_fields)}',
                        f'FROM `{table_name}`;',
                        '',
                    ])

        lines.extend([
            '-- 初始化完成',
            'SELECT "望哨 L3 business database initialized successfully" AS status;',
        ])

        return '\n'.join(lines)

    def _generate_l3_mask_config(self, db: DatabaseInfo) -> str:
        """生成 L3 脱敏规则配置"""
        lines = [
            '# 望哨 L3 数据脱敏规则配置 - 自动生成',
            f'# 数据库: {db.database_name}',
            f'# 敏感字段数: {len(db.sensitive_fields)}',
            f'# 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            '[global]',
            'enabled = true',
            'log_masking = true',
            'default_action = keep',
            '',
        ]

        # 按敏感类型分组
        by_type = defaultdict(list)
        for sf in db.sensitive_fields:
            by_type[sf['type']].append(sf)

        for sensitive_type, fields in by_type.items():
            lines.extend([
                f'[{sensitive_type}_fields]',
                f'patterns = {", ".join(set(f["field"] for f in fields))}',
                f'method = {self._get_mask_method(sensitive_type)}',
                f'tables = {", ".join(set(f["table"] for f in fields))}',
                '',
            ])

        # 自定义字段
        lines.extend([
            '[custom_sensitive_fields]',
        ])
        for sf in db.sensitive_fields:
            lines.append(f'{sf["table"]}.{sf["field"]} = {self._get_mask_method(sf["type"])}')

        return '\n'.join(lines)

    def _generate_asset_inventory(self):
        """生成资产清单"""
        inventory = {
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'total_files': self.inventory.total_files,
            'total_size': self.inventory.total_size,
            'layers': {
                'L1_frontend': asdict(self.inventory.frontend) if self.inventory.frontend.detected else None,
                'L2_backend': asdict(self.inventory.backend) if self.inventory.backend.detected else None,
                'L3_database': {
                    'detected': self.inventory.database.detected,
                    'db_type': self.inventory.database.db_type,
                    'database_name': self.inventory.database.database_name,
                    'tables': [asdict(t) for t in self.inventory.database.tables],
                    'sensitive_fields': self.inventory.database.sensitive_fields,
                    'sql_files': self.inventory.database.sql_files
                } if self.inventory.database.detected else None
            },
            'all_files': [asdict(f) for f in self.inventory.all_files[:100]]  # 限制数量
        }

        inventory_path = os.path.join(self.output_dir, 'asset-inventory.json')
        with open(inventory_path, 'w', encoding='utf-8') as f:
            json.dump(inventory, f, indent=2, ensure_ascii=False)

        logger.info(f"资产清单已生成: {inventory_path}")

    def _generate_deploy_params(self):
        """生成部署参数清单"""
        deploy = {
            'generate_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'ports': {
                'L1': self.deploy_params.l1_ports,
                'L2': self.deploy_params.l2_ports,
                'L3': self.deploy_params.l3_ports
            },
            'environment_variables': {
                'L1': self.deploy_params.l1_env,
                'L2': self.deploy_params.l2_env,
                'L3': self.deploy_params.l3_env
            },
            'mount_paths': {
                'L1': self.deploy_params.l1_mounts,
                'L2': self.deploy_params.l2_mounts,
                'L3': self.deploy_params.l3_mounts
            },
            'docker_compose': self._generate_docker_compose()
        }

        deploy_path = os.path.join(self.output_dir, 'deploy-params.json')
        with open(deploy_path, 'w', encoding='utf-8') as f:
            json.dump(deploy, f, indent=2, ensure_ascii=False)

        # 生成 docker-compose.yml
        compose_path = os.path.join(self.output_dir, 'docker-compose.yml')
        with open(compose_path, 'w', encoding='utf-8') as f:
            f.write(deploy['docker_compose'])

        logger.info(f"部署参数清单已生成: {deploy_path}")

    def _generate_docker_compose(self) -> str:
        """生成 docker-compose.yml"""
        lines = [
            '# 望哨 三层防护 docker-compose.yml - 自动生成',
            f'# 生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            'version: "3.8"',
            '',
            'networks:',
            '  blueshield-internal:',
            '    driver: bridge',
            '    internal: true',
            '',
            'volumes:',
            '  l3-data:',
            '',
        ]

        # L1 服务
        if self.inventory.frontend.detected:
            lines.extend([
                'services:',
                '  blueshield-l1:',
                '    image: blueshield-l1:latest',
                '    container_name: blueshield-l1',
                '    restart: unless-stopped',
                '    networks:',
                '      - blueshield-internal',
                '    ports:',
                '      # 仅绑宿主回环，外部经宿主边缘代理(Caddy :80)进入并透传真实访客IP',
                '      - "127.0.0.1:8088:80"',
                '      - "127.0.0.1:8443:443"',
                '    volumes:',
            ])
            for mount in self.deploy_params.l1_mounts:
                lines.append(f'      - {mount}')
            lines.extend([
                '    environment:',
            ])
            for k, v in self.deploy_params.l1_env.items():
                lines.append(f'      - {k}={v}')
            lines.append('')

        # L2 服务
        if self.inventory.backend.detected:
            lines.extend([
                '  blueshield-l2:',
                '    image: blueshield-l2:latest',
                '    container_name: blueshield-l2',
                '    restart: unless-stopped',
                '    networks:',
                '      - blueshield-internal',
                '    ports:',
                f'      - "{self.inventory.backend.service_port}:{self.inventory.backend.service_port}"',
                '    volumes:',
            ])
            for mount in self.deploy_params.l2_mounts:
                lines.append(f'      - {mount}')
            lines.extend([
                '    environment:',
            ])
            for k, v in self.deploy_params.l2_env.items():
                lines.append(f'      - {k}={v}')
            lines.append('')

        # L3 服务
        if self.inventory.database.detected:
            lines.extend([
                '  blueshield-l3:',
                '    image: blueshield-l3:latest',
                '    container_name: blueshield-l3',
                '    restart: unless-stopped',
                '    networks:',
                '      - blueshield-internal',
                '    ports:',
                '      - "6033:6033"',
                '      - "6032:6032"',
                '    volumes:',
            ])
            for mount in self.deploy_params.l3_mounts:
                lines.append(f'      - {mount}')
            lines.extend([
                '    environment:',
            ])
            for k, v in self.deploy_params.l3_env.items():
                lines.append(f'      - {k}={v}')
            lines.append('')

        return '\n'.join(lines)

    def _generate_config_readme(self):
        """生成配置说明文件"""
        lines = [
            '# 望哨 三层防护配置说明',
            '',
            f'生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '',
            '## 目录结构',
            '',
            '```',
            'output/',
            '├── L1/                          # L1 前端防护配置',
            '│   ├── l1-config.json          # L1 完整配置',
            '│   └── nginx-location.conf     # Nginx 配置片段',
            '├── L2/                          # L2 后端防护配置',
            '│   ├── l2-config.json          # L2 完整配置',
            '│   └── app.env                 # 应用环境变量',
            '├── L3/                          # L3 数据库防护配置',
            '│   ├── l3-config.json          # L3 完整配置',
            '│   ├── init-business.sql       # 数据库初始化脚本',
            '│   └── mask-rules.conf         # 数据脱敏规则',
            '├── asset-inventory.json         # 资产清单',
            '├── deploy-params.json           # 部署参数清单',
            '├── docker-compose.yml           # Docker Compose 编排文件',
            '└── README.md                    # 本说明文件',
            '```',
            '',
            '## 识别结果',
            '',
        ]

        if self.inventory.frontend.detected:
            lines.extend([
                '### L1 前端',
                f'- 框架: {self.inventory.frontend.framework}',
                f'- 版本: {self.inventory.frontend.framework_version}',
                f'- 默认端口: {self.inventory.frontend.default_port}',
                f'- 入口页面: {self.inventory.frontend.entry_page}',
                f'- API 前缀: {self.inventory.frontend.api_prefix}',
                f'- 静态资源路径: {", ".join(self.inventory.frontend.static_paths[:5])}',
                '',
            ])

        if self.inventory.backend.detected:
            lines.extend([
                '### L2 后端',
                f'- 语言: {self.inventory.backend.language}',
                f'- 框架: {self.inventory.backend.framework}',
                f'- 版本: {self.inventory.backend.framework_version}',
                f'- 服务端口: {self.inventory.backend.service_port}',
                f'- 启动命令: {self.inventory.backend.start_command}',
                f'- API 路由数: {len(self.inventory.backend.api_routes)}',
                f'- 数据库: {self.inventory.backend.db_config.get("database", "unknown")}',
                '',
            ])

        if self.inventory.database.detected:
            lines.extend([
                '### L3 数据库',
                f'- 类型: {self.inventory.database.db_type}',
                f'- 数据库名: {self.inventory.database.database_name}',
                f'- 表数量: {len(self.inventory.database.tables)}',
                f'- 敏感字段数: {len(self.inventory.database.sensitive_fields)}',
                f'- SQL 文件数: {len(self.inventory.database.sql_files)}',
                '',
                '#### 敏感字段清单',
                '',
                '| 表名 | 字段名 | 类型 | 脱敏方式 |',
                '|------|--------|------|----------|',
            ])
            for sf in self.inventory.database.sensitive_fields:
                lines.append(f'| {sf["table"]} | {sf["field"]} | {sf["type"]} | {self._get_mask_method(sf["type"])} |')
            lines.append('')

        lines.extend([
            '## 部署方式',
            '',
            '```bash',
            '# 一键启动三层防护',
            'docker-compose up -d',
            '',
            '# 查看服务状态',
            'docker-compose ps',
            '',
            '# 查看日志',
            'docker-compose logs -f',
            '```',
            '',
            '## 配置注入方式',
            '',
            '生成的配置文件可直接注入对应的三层防护模板：',
            '',
            '- **L1**: 将 `L1/nginx-location.conf` 挂载到 L1 镜像的 `/etc/nginx/conf.d/default.conf`',
            '- **L2**: 将 `L2/app.env` 挂载到 L2 镜像的 `/app/.env`，通过环境变量注入配置',
            '- **L3**: 将 `L3/init-business.sql` 挂载到 L3 镜像的 `/docker-entrypoint-initdb.d/`，自动初始化',
            '',
            '## 安全策略',
            '',
            '### L1 前端防护',
            '- 反向代理：API 请求转发到 L2 后端',
            '- 静态资源缓存：JS/CSS/图片等缓存 7 天',
            '- 安全响应头：HSTS、X-Frame-Options、CSP 等',
            '- 限流：单 IP 每秒 10 次请求',
            '- 指纹隐藏：隐藏 Server、X-Powered-By 等',
            '',
            '### L2 后端防护',
            '- 进程白名单：仅允许指定语言运行时进程',
            '- 网络隔离：仅允许 L1 入站，仅允许 L3 数据库出站',
            '- 资源限制：CPU 2核、内存 1G',
            '- Shell 防护：禁止 bash/sh 执行',
            '- 行为审计：所有进程、文件、网络操作记录',
            '',
            '### L3 数据库防护',
            '- 权限最小化：业务账号仅 SELECT',
            '- SQL 注入防护：100+ 条注入检测规则',
            '- 数据脱敏：敏感字段自动打码/禁止查询',
            '- 查询限制：禁止整表查询、限制结果集 1000 行',
            '- 限流熔断：单账号 100 次/分钟，超限锁账号 5 分钟',
            '- 全量审计：所有 SQL 操作记录，JSON 格式',
            '',
        ])

        readme_path = os.path.join(self.output_dir, 'README.md')
        with open(readme_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))

        logger.info(f"配置说明已生成: {readme_path}")

# ============================================================================
# 主函数
# ============================================================================

def main():
    """主函数"""
    if len(sys.argv) != 3:
        print("用法: python code_parser.py <代码包目录> <输出目录>")
        print("示例: python code_parser.py ./sample-app ./output")
        sys.exit(1)

    input_dir = sys.argv[1]
    output_dir = sys.argv[2]

    if not os.path.isdir(input_dir):
        logger.error(f"输入目录不存在: {input_dir}")
        sys.exit(1)

    # 创建输出目录
    os.makedirs(output_dir, exist_ok=True)

    print("=" * 70)
    print("  望哨 代码解析与自动配置生成引擎")
    print("=" * 70)
    print(f"  输入目录: {input_dir}")
    print(f"  输出目录: {output_dir}")
    print("=" * 70)
    print()

    # 1. 扫描文件
    scanner = FileScanner(input_dir)
    files = scanner.scan()

    # 2. 识别各层
    inventory = AssetInventory(
        total_files=len(files),
        total_size=sum(f.size for f in files),
        all_files=files
    )

    frontend_detector = FrontendDetector(scanner)
    inventory.frontend = frontend_detector.detect()

    backend_detector = BackendDetector(scanner)
    inventory.backend = backend_detector.detect()

    database_detector = DatabaseDetector(scanner)
    inventory.database = database_detector.detect()

    # 3. 生成配置
    generator = ConfigGenerator(inventory, output_dir)
    generator.generate()

    # 4. 输出结果
    print()
    print("=" * 70)
    print("  解析结果汇总")
    print("=" * 70)
    print(f"  总文件数: {inventory.total_files}")
    print(f"  总大小: {inventory.total_size / 1024:.2f} KB")
    print()

    if inventory.frontend.detected:
        print(f"  [L1 前端] 框架: {inventory.frontend.framework}, 端口: {inventory.frontend.default_port}")
    else:
        print(f"  [L1 前端] 未检测到")

    if inventory.backend.detected:
        print(f"  [L2 后端] 语言: {inventory.backend.language}, 框架: {inventory.backend.framework}, 端口: {inventory.backend.service_port}")
        print(f"           API 路由: {len(inventory.backend.api_routes)} 个")
    else:
        print(f"  [L2 后端] 未检测到")

    if inventory.database.detected:
        print(f"  [L3 数据库] 表: {len(inventory.database.tables)} 个, 敏感字段: {len(inventory.database.sensitive_fields)} 个")
    else:
        print(f"  [L3 数据库] 未检测到")

    print()
    print("=" * 70)
    print("  生成的配置文件")
    print("=" * 70)

    for root, dirs, filenames in os.walk(output_dir):
        level = root.replace(output_dir, '').count(os.sep)
        indent = '  ' * level
        print(f'{indent}{os.path.basename(root)}/')
        subindent = '  ' * (level + 1)
        for filename in sorted(filenames):
            filepath = os.path.join(root, filename)
            size = os.path.getsize(filepath)
            print(f'{subindent}{filename} ({size} bytes)')

    print()
    print("=" * 70)
    print("  配置生成成功！")
    print(f"  输出目录: {os.path.abspath(output_dir)}")
    print("=" * 70)


if __name__ == '__main__':
    main()
