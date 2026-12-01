#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
望哨 前置扫描与自动加固模块
调用 Nmap 进行端口扫描，Nuclei 进行漏洞扫描
自动匹配风险层级并生成对应加固规则文件
输出 HTML 扫描报告 + 可直接执行的加固脚本
"""

import os
import sys
import re
import json
import time
import shutil
import logging
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

# ============================================================================
# 日志配置
# ============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('blueshield-scanner')


# ============================================================================
# 数据结构
# ============================================================================
@dataclass
class PortInfo:
    """端口信息"""
    port: int
    protocol: str
    state: str
    service: str
    version: str
    product: str = ""
    extra_info: str = ""


@dataclass
class Vulnerability:
    """漏洞信息"""
    vuln_id: str
    name: str
    severity: str  # critical, high, medium, low, info
    description: str
    matched_at: str
    template: str
    tags: List[str] = field(default_factory=list)
    layer: str = ""  # L1, L2, L3
    fix_type: str = ""  # waf_rule, iptables, syscall, file_perm, db_perm, mask, virtual_patch
    fix_suggestion: str = ""


@dataclass
class ScanResult:
    """扫描结果汇总"""
    target: str
    scan_time: str
    ports: List[PortInfo] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    nmap_raw: str = ""
    nuclei_raw: str = ""


# ============================================================================
# 工具检测
# ============================================================================
class ToolChecker:
    """检测安全工具是否安装"""

    @staticmethod
    def check_nmap() -> Tuple[bool, str]:
        """检测 Nmap"""
        try:
            result = subprocess.run(
                ["nmap", "--version"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                version = result.stdout.split('\n')[0].strip()
                return True, version
            return False, "Nmap 执行失败"
        except FileNotFoundError:
            return False, "Nmap 未安装，请运行: apt install nmap 或 brew install nmap"
        except Exception as e:
            return False, f"Nmap 检测失败: {e}"

    @staticmethod
    def check_nuclei() -> Tuple[bool, str]:
        """检测 Nuclei"""
        try:
            result = subprocess.run(
                ["nuclei", "-version"],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                version = result.stdout.strip().split('\n')[-1].strip()
                return True, version
            return False, "Nuclei 执行失败"
        except FileNotFoundError:
            return False, "Nuclei 未安装，请参考: https://github.com/projectdiscovery/nuclei"
        except Exception as e:
            return False, f"Nuclei 检测失败: {e}"

    @staticmethod
    def update_nuclei_templates() -> bool:
        """更新 Nuclei 模板库"""
        try:
            logger.info("更新 Nuclei 模板库...")
            result = subprocess.run(
                ["nuclei", "-update-templates"],
                capture_output=True, text=True, timeout=120
            )
            return result.returncode == 0
        except Exception as e:
            logger.warning(f"Nuclei 模板更新失败: {e}")
            return False


# ============================================================================
# Nmap 扫描器
# ============================================================================
class NmapScanner:
    """Nmap 端口与服务扫描器"""

    def __init__(self, target: str, output_dir: str):
        self.target = target
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def scan(self, fast_mode: bool = False) -> List[PortInfo]:
        """执行端口扫描"""
        logger.info(f"[Nmap] 开始扫描目标: {self.target}")

        xml_output = self.output_dir / "nmap_result.xml"

        # 扫描参数优化：速度与准确率平衡
        if fast_mode:
            # 快速模式：Top 1000 端口
            args = [
                "nmap", "-sV", "-sC", "-O",
                "-T4", "--top-ports", "1000",
                "--open",
                "-oX", str(xml_output),
                self.target
            ]
        else:
            # 全端口模式
            args = [
                "nmap", "-sV", "-sC", "-O",
                "-T4", "-p-",
                "--min-rate", "1000",
                "--open",
                "-oX", str(xml_output),
                self.target
            ]

        logger.info(f"[Nmap] 扫描参数: {' '.join(args[1:6])} ...")
        start_time = time.time()

        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=600  # 最长10分钟
            )
            elapsed = time.time() - start_time
            logger.info(f"[Nmap] 扫描完成，耗时 {elapsed:.1f}s")

            if result.returncode != 0 and not xml_output.exists():
                logger.error(f"[Nmap] 扫描失败: {result.stderr[:200]}")
                return []

        except subprocess.TimeoutExpired:
            logger.warning("[Nmap] 扫描超时，尝试解析已有结果")
        except FileNotFoundError:
            logger.error("[Nmap] 未找到 nmap 命令，请先安装 Nmap")
            return []
        except Exception as e:
            logger.error(f"[Nmap] 扫描异常: {e}")
            return []

        # 解析 XML 结果
        ports = self._parse_xml(str(xml_output))
        logger.info(f"[Nmap] 发现 {len(ports)} 个开放端口")

        for p in ports:
            logger.info(f"  端口 {p.port}/{p.protocol} - {p.service} {p.version}")

        return ports

    def _parse_xml(self, xml_path: str) -> List[PortInfo]:
        """解析 Nmap XML 输出"""
        ports = []
        if not os.path.exists(xml_path):
            return ports

        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()

            for host in root.findall('host'):
                ports_elem = host.find('ports')
                if ports_elem is None:
                    continue

                for port_elem in ports_elem.findall('port'):
                    state_elem = port_elem.find('state')
                    if state_elem is None or state_elem.get('state') != 'open':
                        continue

                    port_id = int(port_elem.get('portid', 0))
                    protocol = port_elem.get('protocol', 'tcp')

                    service_elem = port_elem.find('service')
                    service_name = ""
                    service_version = ""
                    product = ""
                    extra_info = ""

                    if service_elem is not None:
                        service_name = service_elem.get('name', '')
                        product = service_elem.get('product', '')
                        service_version = service_elem.get('version', '')
                        extra_info = service_elem.get('extrainfo', '')

                    ports.append(PortInfo(
                        port=port_id,
                        protocol=protocol,
                        state='open',
                        service=service_name,
                        version=service_version,
                        product=product,
                        extra_info=extra_info
                    ))

        except ET.ParseError as e:
            logger.error(f"[Nmap] XML 解析失败: {e}")
        except Exception as e:
            logger.error(f"[Nmap] 结果解析异常: {e}")

        return ports


# ============================================================================
# Nuclei 漏洞扫描器
# ============================================================================
class NucleiScanner:
    """Nuclei 漏洞扫描器"""

    def __init__(self, target: str, output_dir: str, ports: List[PortInfo] = None):
        self.target = target
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.ports = ports or []

    def scan(self) -> List[Vulnerability]:
        """执行漏洞扫描"""
        logger.info(f"[Nuclei] 开始漏洞扫描: {self.target}")

        json_output = self.output_dir / "nuclei_result.jsonl"

        # 构建目标URL列表（基于开放端口）
        targets = self._build_targets()

        if not targets:
            logger.warning("[Nuclei] 无可用目标，跳过扫描")
            return []

        # 写入临时目标文件
        targets_file = self.output_dir / "nuclei_targets.txt"
        with open(targets_file, 'w', encoding='utf-8') as f:
            for t in targets:
                f.write(t + '\n')

        # Nuclei 扫描参数
        args = [
            "nuclei",
            "-l", str(targets_file),
            "-o", str(json_output),
            "-jsonl",
            "-severity", "critical,high,medium,low",
            "-rate-limit", "50",
            "-concurrency", "25",
            "-timeout", "10",
            "-retries", "1",
            "-silent",
            "-no-color"
        ]

        logger.info(f"[Nuclei] 扫描目标数: {len(targets)}")
        start_time = time.time()

        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=900  # 最长15分钟
            )
            elapsed = time.time() - start_time
            logger.info(f"[Nuclei] 扫描完成，耗时 {elapsed:.1f}s")

        except subprocess.TimeoutExpired:
            logger.warning("[Nuclei] 扫描超时，尝试解析已有结果")
        except FileNotFoundError:
            logger.error("[Nuclei] 未找到 nuclei 命令，请先安装 Nuclei")
            return []
        except Exception as e:
            logger.error(f"[Nuclei] 扫描异常: {e}")
            return []

        # 解析 JSONL 结果
        vulns = self._parse_jsonl(str(json_output))
        logger.info(f"[Nuclei] 发现 {len(vulns)} 个漏洞")

        # 按严重程度统计
        severity_count = defaultdict(int)
        for v in vulns:
            severity_count[v.severity] += 1
        for sev in ['critical', 'high', 'medium', 'low', 'info']:
            if severity_count[sev]:
                logger.info(f"  {sev.upper()}: {severity_count[sev]}")

        return vulns

    def _build_targets(self) -> List[str]:
        """基于开放端口构建扫描目标"""
        targets = []

        # Web 服务端口
        web_ports = {80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090, 7001, 7002}

        for port_info in self.ports:
            port = port_info.port
            service = port_info.service.lower()

            # 识别 Web 服务
            is_web = (
                'http' in service or
                'ssl' in service or
                port in web_ports or
                port in {80, 443, 8080, 8443}
            )

            if is_web:
                scheme = "https" if (port == 443 or 'ssl' in service or 'https' in service) else "http"
                targets.append(f"{scheme}://{self.target}:{port}")

        # 如果没有识别到 Web 服务，默认扫描 80 和 443
        if not targets:
            targets.append(f"http://{self.target}:80")
            targets.append(f"https://{self.target}:443")

        return list(set(targets))

    def _parse_jsonl(self, jsonl_path: str) -> List[Vulnerability]:
        """解析 Nuclei JSONL 输出"""
        vulns = []
        if not os.path.exists(jsonl_path):
            return vulns

        try:
            with open(jsonl_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        vuln = Vulnerability(
                            vuln_id=data.get('templateID', data.get('id', '')),
                            name=data.get('info', {}).get('name', ''),
                            severity=data.get('info', {}).get('severity', 'info'),
                            description=data.get('info', {}).get('description', ''),
                            matched_at=data.get('matched-at', ''),
                            template=data.get('template', ''),
                            tags=data.get('info', {}).get('tags', '').split(',') if data.get('info', {}).get('tags') else []
                        )
                        vulns.append(vuln)
                    except json.JSONDecodeError:
                        continue
        except Exception as e:
            logger.error(f"[Nuclei] 结果解析异常: {e}")

        return vulns


# ============================================================================
# 风险分类器
# ============================================================================
class RiskClassifier:
    """风险分类与层级匹配"""

    # L1 层关键词：边界、Web、HTTP
    L1_KEYWORDS = {
        'sql-injection', 'xss', 'csrf', 'ssrf', 'rce', 'lfi', 'rfi',
        'path-traversal', 'directory-traversal', 'file-upload', 'unrestricted-upload',
        'open-redirect', 'clickjacking', 'cors', 'misconfiguration',
        'exposed', 'debug', 'info-leak', 'default-credentials', 'weak-password',
        'http', 'web', 'nginx', 'apache', 'iis', 'tomcat', 'jetty',
        'cve-2021', 'cve-2022', 'cve-2023', 'cve-2024',
        'log4j', 'spring4shell', 'struts', 'thinkphp', 'wordpress',
        'phpmyadmin', 'swagger', 'api', 'graphql'
    }

    # L2 层关键词：系统、服务、进程、权限
    L2_KEYWORDS = {
        'ssh', 'ftp', 'smtp', 'pop3', 'imap', 'dns', 'smb', 'rdp',
        'vnc', 'telnet', 'snmp', 'ldap', 'kerberos', 'nfs', 'rpc',
        'mysql', 'redis', 'mongodb', 'memcached', 'elasticsearch',
        'docker', 'kubernetes', 'jenkins', 'gitlab', 'samba',
        'privilege-escalation', 'local-privilege', 'sudo', 'setuid',
        'kernel', 'os-command', 'command-injection', 'buffer-overflow',
        'weak-crypto', 'ssl', 'tls', 'certificate', 'cipher'
    }

    # L3 层关键词：数据库、数据、权限
    L3_KEYWORDS = {
        'mysql', 'postgresql', 'oracle', 'mssql', 'sql-server',
        'mongodb', 'redis', 'cassandra', 'elasticsearch',
        'database', 'db', 'sql', 'no-sql', 'nosql',
        'weak-password', 'default-credentials', 'brute-force',
        'unauthenticated', 'unauthorized', 'permission', 'privilege',
        'data-exposure', 'data-leak', 'sensitive-data', 'pii',
        'backup', 'dump', 'export', 'config-file'
    }

    def classify(self, vuln: Vulnerability) -> str:
        """将漏洞匹配到对应层级"""
        text = f"{vuln.vuln_id} {vuln.name} {vuln.description} {' '.join(vuln.tags)}".lower()

        # 计算各层匹配分数
        l1_score = sum(1 for kw in self.L1_KEYWORDS if kw in text)
        l2_score = sum(1 for kw in self.L2_KEYWORDS if kw in text)
        l3_score = sum(1 for kw in self.L3_KEYWORDS if kw in text)

        # 选择最高分的层级
        scores = {'L1': l1_score, 'L2': l2_score, 'L3': l3_score}
        max_score = max(scores.values())

        if max_score == 0:
            # 默认根据严重程度分配
            if vuln.severity in ('critical', 'high'):
                return 'L1'  # 高危默认L1拦截
            else:
                return 'L2'

        return max(scores, key=scores.get)

    def determine_fix_type(self, vuln: Vulnerability) -> str:
        """确定修复类型"""
        text = f"{vuln.vuln_id} {vuln.name} {' '.join(vuln.tags)}".lower()

        if vuln.layer == 'L1':
            if any(kw in text for kw in ['sql-injection', 'xss', 'rce', 'lfi', 'rfi', 'traversal']):
                return 'virtual_patch'
            elif any(kw in text for kw in ['exposed', 'debug', 'info-leak', 'default']):
                return 'access_control'
            else:
                return 'waf_rule'

        elif vuln.layer == 'L2':
            if any(kw in text for kw in ['ssh', 'ftp', 'telnet', 'rdp', 'vnc']):
                return 'iptables'
            elif any(kw in text for kw in ['privilege', 'sudo', 'setuid', 'kernel']):
                return 'syscall'
            elif any(kw in text for kw in ['ssl', 'tls', 'certificate', 'cipher']):
                return 'file_perm'
            else:
                return 'iptables'

        elif vuln.layer == 'L3':
            if any(kw in text for kw in ['weak-password', 'default', 'brute']):
                return 'db_perm'
            elif any(kw in text for kw in ['data-exposure', 'data-leak', 'sensitive', 'pii']):
                return 'mask'
            elif any(kw in text for kw in ['unauthenticated', 'unauthorized']):
                return 'db_perm'
            else:
                return 'db_perm'

        return 'virtual_patch'

    def generate_fix_suggestion(self, vuln: Vulnerability) -> str:
        """生成修复建议"""
        suggestions = {
            'sql-injection': "使用参数化查询/预编译语句，禁止字符串拼接SQL；WAF层启用SQL注入防护规则",
            'xss': "对用户输入进行HTML转义，设置Content-Security-Policy响应头；WAF层启用XSS防护规则",
            'csrf': "启用CSRF Token验证，设置SameSite Cookie属性",
            'ssrf': "限制出站请求目标地址，使用白名单机制；禁止访问内网地址段",
            'rce': "禁用危险函数（eval/exec/system），升级存在漏洞的组件；WAF层启用命令注入防护规则",
            'lfi': "限制文件包含路径，使用白名单机制；WAF层启用目录遍历防护规则",
            'path-traversal': "规范化文件路径，禁止../序列；WAF层启用路径遍历防护规则",
            'file-upload': "限制上传文件类型和大小，存储在非Web可访问目录，重命名文件",
            'weak-password': "强制密码复杂度策略，启用账户锁定机制，修改默认凭据",
            'default-credentials': "立即修改默认账号密码，删除测试账号",
            'exposed': "关闭不必要的端口和服务，限制管理后台访问IP",
            'debug': "关闭生产环境调试模式，移除调试接口",
            'misconfiguration': "按照安全基线重新配置服务，关闭不必要的功能",
            'unauthenticated': "启用身份认证，限制未授权访问",
            'unauthorized': "实施最小权限原则，收紧访问控制",
            'ssl': "升级到TLS 1.2+，禁用弱加密算法，配置HSTS",
            'tls': "升级到TLS 1.2+，禁用弱加密算法，配置HSTS",
        }

        text = f"{vuln.vuln_id} {vuln.name}".lower()
        for keyword, suggestion in suggestions.items():
            if keyword in text:
                return suggestion

        # 默认建议
        severity_advice = {
            'critical': "立即修复，升级相关组件到最新版本，临时启用WAF虚拟补丁拦截",
            'high': "尽快修复，升级相关组件，配置访问控制限制暴露面",
            'medium': "计划修复，加强监控，配置相应防护规则",
            'low': "低风险，纳入常规安全加固计划",
            'info': "信息类，确认是否为预期行为"
        }
        return severity_advice.get(vuln.severity, "建议升级相关组件并配置防护规则")


# ============================================================================
# L1 加固规则生成器
# ============================================================================
class L1RuleGenerator:
    """L1 外域接入层加固规则生成器"""

    def __init__(self, vulns: List[Vulnerability], ports: List[PortInfo], output_dir: str):
        self.vulns = [v for v in vulns if v.layer == 'L1']
        self.ports = ports
        self.output_dir = Path(output_dir) / "L1"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> Dict[str, str]:
        """生成所有 L1 加固规则"""
        files = {}

        files['waf-rules.conf'] = self._generate_waf_rules()
        files['ip-blacklist.conf'] = self._generate_ip_blacklist()
        files['access-control.conf'] = self._generate_access_control()
        files['virtual-patch.conf'] = self._generate_virtual_patch()
        files['harden.sh'] = self._generate_harden_script()

        logger.info(f"[L1] 生成 {len(files)} 个加固规则文件")
        return files

    def _generate_waf_rules(self) -> str:
        """生成 WAF 自定义规则"""
        lines = [
            "# ============================================================",
            "# 望哨 L1 WAF 自动加固规则",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"# 基于 {len(self.vulns)} 个 L1 层漏洞自动生成",
            "# ============================================================",
            "",
            "SecRuleEngine On",
            "SecRuleDefaultAction \"deny,status:403,log,auditlog\"",
            "",
            "# --- 基于漏洞特征的拦截规则 ---",
            ""
        ]

        rule_id = 900100
        for vuln in self.vulns:
            if vuln.fix_type not in ('waf_rule', 'virtual_patch'):
                continue

            rule_id += 1
            vuln_text = f"{vuln.vuln_id} {vuln.name}".lower()

            # 根据漏洞类型生成匹配规则
            if 'sql-injection' in vuln_text or 'sql' in vuln_text:
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name}")
                lines.append(f"SecRule ARGS \"(?:union.*select|select.*from|insert.*into|delete.*from|drop.*table|update.*set)\" \\")
                lines.append(f"    \"id:{rule_id},phase:2,deny,status:403,log,auditlog,msg:'SQL Injection - {vuln.vuln_id}'\"")
                lines.append("")

            elif 'xss' in vuln_text or 'cross-site' in vuln_text:
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name}")
                lines.append(f"SecRule ARGS \"<script.*?>|javascript:|onerror=|onload=|alert\\(\" \\")
                lines.append(f"    \"id:{rule_id},phase:2,deny,status:403,log,auditlog,msg:'XSS Attack - {vuln.vuln_id}'\"")
                lines.append("")

            elif 'rce' in vuln_text or 'command-injection' in vuln_text or 'os-command' in vuln_text:
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name}")
                lines.append(f"SecRule ARGS \"(?:;|\\|\\||&&|`).*(?:cat|ls|id|whoami|uname|nc|bash|sh|python|perl|ruby)\" \\")
                lines.append(f"    \"id:{rule_id},phase:2,deny,status:403,log,auditlog,msg:'Command Injection - {vuln.vuln_id}'\"")
                lines.append("")

            elif 'traversal' in vuln_text or 'lfi' in vuln_text:
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name}")
                lines.append(f"SecRule ARGS \"(?:\\.\\./|\\.\\.\\\\|/etc/passwd|/proc/self|/etc/shadow)\" \\")
                lines.append(f"    \"id:{rule_id},phase:2,deny,status:403,log,auditlog,msg:'Path Traversal - {vuln.vuln_id}'\"")
                lines.append("")

            elif 'file-upload' in vuln_text or 'upload' in vuln_text:
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name}")
                lines.append(f"SecRule FILES_NAMES \"\\.(?:php|phtml|php3|php4|php5|jsp|jspx|asp|aspx|sh|py|pl|rb)$\" \\")
                lines.append(f"    \"id:{rule_id},phase:2,deny,status:403,log,auditlog,msg:'Malicious File Upload - {vuln.vuln_id}'\"")
                lines.append("")

        # 通用安全头加固
        lines.extend([
            "# --- 安全响应头加固 ---",
            "",
            "SecRule RESPONSE_HEADERS:Server \".*\" \\",
            "    \"id:900200,phase:3,pass,nolog,setvar:tx.server_header=%{RESPONSE_HEADERS:Server}\"",
            "",
            "Header always unset Server",
            "Header always unset X-Powered-By",
            "Header always unset X-AspNet-Version",
            "Header always set X-Content-Type-Options \"nosniff\"",
            "Header always set X-Frame-Options \"SAMEORIGIN\"",
            "Header always set Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\"",
            "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'\"",
            "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "Header always set Permissions-Policy \"geolocation=(), microphone=(), camera=()\"",
            ""
        ])

        return '\n'.join(lines)

    def _generate_ip_blacklist(self) -> str:
        """生成 IP 黑名单配置"""
        lines = [
            "# ============================================================",
            "# 望哨 L1 IP 黑名单配置",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "# 用法: include 到 nginx http 块中",
            "# ============================================================",
            "",
            "# 恶意扫描器 IP 黑名单（基于攻击源自动添加）",
            "geo $blocked_ip {",
            "    default 0;",
            "    # 在此添加已知恶意IP:",
            "    # 192.168.1.100 1;",
            "}",
            "",
            "# 在 server 块中使用:",
            "# if ($blocked_ip) { return 403; }",
            ""
        ]
        return '\n'.join(lines)

    def _generate_access_control(self) -> str:
        """生成访问控制策略"""
        lines = [
            "# ============================================================",
            "# 望哨 L1 访问控制策略",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "# ============================================================",
            "",
            "# --- 管理后台访问限制 ---",
            "location ~* /(admin|manager|dashboard|console|wp-admin|phpmyadmin|adminer) {",
            "    allow 10.0.0.0/8;",
            "    allow 172.16.0.0/12;",
            "    allow 192.168.0.0/16;",
            "    deny all;",
            "    proxy_pass http://backend;",
            "}",
            "",
            "# --- 敏感文件禁止访问 ---",
            "location ~* /(\\.git|\\.svn|\\.hg|\\.env|\\.htaccess|\\.htpasswd|composer\\.json|package\\.json|README\\.md|CHANGELOG) {",
            "    deny all;",
            "    return 404;",
            "}",
            "",
            "# --- 备份文件禁止访问 ---",
            "location ~* \\.(bak|backup|old|orig|save|swp|tmp|sql|tar|gz|zip|rar)$ {",
            "    deny all;",
            "    return 404;",
            "}",
            "",
            "# --- 调试接口禁止访问 ---",
            "location ~* /(debug|phpinfo|test|info|status|server-status|server-info) {",
            "    deny all;",
            "    return 404;",
            "}",
            ""
        ]
        return '\n'.join(lines)

    def _generate_virtual_patch(self) -> str:
        """生成虚拟补丁规则（针对无法立即修复的高危漏洞）"""
        lines = [
            "# ============================================================",
            "# 望哨 L1 虚拟补丁规则",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "# 针对无法立即修复的高危漏洞，在WAF层拦截利用",
            "# ============================================================",
            ""
        ]

        rule_id = 910100
        critical_vulns = [v for v in self.vulns if v.severity in ('critical', 'high') and v.fix_type == 'virtual_patch']

        if not critical_vulns:
            lines.append("# 当前无需要虚拟补丁的高危漏洞")
        else:
            for vuln in critical_vulns:
                rule_id += 1
                lines.append(f"# [{vuln.severity.upper()}] {vuln.name} ({vuln.vuln_id})")
                lines.append(f"# 漏洞描述: {vuln.description[:100]}")
                lines.append(f"# 匹配位置: {vuln.matched_at}")
                lines.append(f"SecRule REQUEST_URI \"{re.escape(vuln.matched_at.split('://')[-1] if '://' in vuln.matched_at else vuln.matched_at)}\" \\")
                lines.append(f"    \"id:{rule_id},phase:1,deny,status:403,log,auditlog,msg:'Virtual Patch - {vuln.vuln_id}'\"")
                lines.append("")

        return '\n'.join(lines)

    def _generate_harden_script(self) -> str:
        """生成 L1 加固脚本"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        return f"""#!/bin/bash
# ============================================================
# 望哨 L1 外域接入层自动加固脚本
# 生成时间: {timestamp}
# ============================================================
set -e

echo "[L1] 开始外域接入层加固..."

# 1. 应用 WAF 规则
WAF_RULES_DIR="/etc/nginx/modsecurity/rules"
mkdir -p "$WAF_RULES_DIR"
cp ./waf-rules.conf "$WAF_RULES_DIR/auto-harden.conf"
cp ./virtual-patch.conf "$WAF_RULES_DIR/virtual-patch.conf"
echo "[L1] WAF 规则已部署"

# 2. 应用访问控制
ACCESS_CONF="/etc/nginx/conf.d/access-control.conf"
cp ./access-control.conf "$ACCESS_CONF"
echo "[L1] 访问控制策略已部署"

# 3. 配置 IP 黑名单
cp ./ip-blacklist.conf /etc/nginx/conf.d/ip-blacklist.conf
echo "[L1] IP 黑名单配置已部署"

# 4. 隐藏服务指纹
if ! grep -q "server_tokens off" /etc/nginx/nginx.conf; then
    sed -i '/http {{/a\\    server_tokens off;' /etc/nginx/nginx.conf
fi
echo "[L1] 服务指纹已隐藏"

# 5. 测试并重载 Nginx
nginx -t && nginx -s reload
echo "[L1] Nginx 配置已重载"

echo "[L1] 加固完成！"
"""


# ============================================================================
# L2 加固规则生成器
# ============================================================================
class L2RuleGenerator:
    """L2 核心业务层加固规则生成器"""

    def __init__(self, vulns: List[Vulnerability], ports: List[PortInfo], output_dir: str):
        self.vulns = [v for v in vulns if v.layer == 'L2']
        self.ports = ports
        self.output_dir = Path(output_dir) / "L2"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> Dict[str, str]:
        """生成所有 L2 加固规则"""
        files = {}

        files['iptables-rules.sh'] = self._generate_iptables()
        files['seccomp-filter.json'] = self._generate_seccomp()
        files['file-permissions.sh'] = self._generate_file_permissions()
        files['harden.sh'] = self._generate_harden_script()

        logger.info(f"[L2] 生成 {len(files)} 个加固规则文件")
        return files

    def _generate_iptables(self) -> str:
        """生成 iptables 防火墙规则"""
        lines = [
            "#!/bin/bash",
            "# ============================================================",
            "# 望哨 L2 iptables 防火墙规则",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"# 基于 {len(self.vulns)} 个 L2 层漏洞自动生成",
            "# ============================================================",
            "",
            "set -e",
            "",
            "# 清空现有规则",
            "iptables -F",
            "iptables -X",
            "iptables -Z",
            "",
            "# 默认策略：拒绝所有",
            "iptables -P INPUT DROP",
            "iptables -P FORWARD DROP",
            "iptables -P OUTPUT DROP",
            "",
            "# 允许回环接口",
            "iptables -A INPUT -i lo -j ACCEPT",
            "iptables -A OUTPUT -o lo -j ACCEPT",
            "",
            "# 允许已建立和相关的连接",
            "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            "iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            "",
            "# --- 入站规则（仅允许 L1 网关访问业务端口）---",
            ""
        ]

        # 业务端口（从扫描结果中提取）
        business_ports = set()
        for p in self.ports:
            if p.service not in ('ssh',) and p.port not in (22,):
                business_ports.add(p.port)

        for port in sorted(business_ports):
            lines.append(f"# 业务端口 {port}")
            lines.append(f"iptables -A INPUT -p tcp --dport {port} -s 10.0.0.0/8 -j ACCEPT")
            lines.append(f"iptables -A INPUT -p tcp --dport {port} -s 172.16.0.0/12 -j ACCEPT")
            lines.append(f"iptables -A INPUT -p tcp --dport {port} -s 192.168.0.0/16 -j ACCEPT")
            lines.append("")

        # SSH 限制
        lines.extend([
            "# --- SSH 访问限制（仅管理网段）---",
            "iptables -A INPUT -p tcp --dport 22 -s 10.0.0.0/8 -m state --state NEW -m recent --set --name SSH",
            "iptables -A INPUT -p tcp --dport 22 -s 10.0.0.0/8 -m state --state NEW -m recent --update --seconds 60 --hitcount 4 --name SSH -j DROP",
            "iptables -A INPUT -p tcp --dport 22 -s 10.0.0.0/8 -j ACCEPT",
            "",
            "# --- 出站规则（仅允许访问 L3 数据库代理）---",
            "iptables -A OUTPUT -p tcp --dport 6033 -d 10.0.0.0/8 -j ACCEPT",
            "iptables -A OUTPUT -p tcp --dport 3306 -d 127.0.0.1 -j ACCEPT",
            "",
            "# --- DNS 解析（如需）---",
            "iptables -A OUTPUT -p udp --dport 53 -j ACCEPT",
            "iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT",
            "",
            "# --- 记录被拒绝的包 ---",
            "iptables -A INPUT -j LOG --log-prefix \"[BLUESHIELD-DROP-IN] \" --log-level 4",
            "iptables -A OUTPUT -j LOG --log-prefix \"[BLUESHIELD-DROP-OUT] \" --log-level 4",
            "",
            "echo \"[L2] iptables 规则已加载\"",
            "iptables -L -n -v",
            ""
        ])

        return '\n'.join(lines)

    def _generate_seccomp(self) -> str:
        """生成 Seccomp 系统调用过滤配置"""
        config = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": [
                "SCMP_ARCH_X86_64",
                "SCMP_ARCH_X86",
                "SCMP_ARCH_X32"
            ],
            "syscalls": [
                {
                    "names": [
                        "read", "write", "readv", "writev", "pread64", "pwrite64",
                        "close", "fstat", "lstat", "stat", "newfstatat",
                        "open", "openat", "creat",
                        "mmap", "mprotect", "munmap", "mremap", "msync",
                        "brk", "sbrk",
                        "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
                        "ioctl", "fcntl", "flock", "ftruncate", "truncate",
                        "getdents", "getdents64", "lseek", "llseek",
                        "access", "faccessat", "faccessat2",
                        "pipe", "pipe2", "dup", "dup2", "dup3",
                        "select", "pselect6", "poll", "ppoll", "epoll_create", "epoll_create1",
                        "epoll_ctl", "epoll_wait", "epoll_pwait",
                        "socket", "socketpair", "bind", "listen", "accept", "accept4",
                        "connect", "sendto", "recvfrom", "sendmsg", "recvmsg",
                        "shutdown", "getsockname", "getpeername", "setsockopt", "getsockopt",
                        "clone", "clone3", "fork", "vfork",
                        "execve", "execveat",
                        "exit", "exit_group", "wait4", "waitpid",
                        "uname", "sysinfo", "times", "time", "gettimeofday", "clock_gettime",
                        "getpid", "getppid", "getuid", "geteuid", "getgid", "getegid",
                        "gettid", "set_tid_address", "set_robust_list", "get_robust_list",
                        "arch_prctl", "prctl",
                        "getrlimit", "setrlimit", "getrusage",
                        "umask", "chdir", "fchdir", "getcwd",
                        "readlink", "readlinkat", "symlink", "symlinkat", "link", "linkat",
                        "unlink", "unlinkat", "rename", "renameat", "renameat2",
                        "mkdir", "mkdirat", "rmdir",
                        "chmod", "fchmod", "fchmodat",
                        "chown", "fchown", "fchownat", "lchown",
                        "utime", "utimes", "utimensat", "futimesat",
                        "getrandom", "memfd_create",
                        "fadvise64", "readahead", "madvise",
                        "mincore", "mlock", "munlock", "mlockall", "munlockall",
                        "sched_yield", "sched_getaffinity", "sched_setaffinity",
                        "nanosleep", "clock_nanosleep",
                        "futex", "set_robust_list",
                        "restart_syscall",
                        "eventfd", "eventfd2", "signalfd", "signalfd4", "timerfd_create",
                        "timerfd_settime", "timerfd_gettime",
                        "inotify_init", "inotify_init1", "inotify_add_watch", "inotify_rm_watch",
                        "fallocate", "posix_fadvise",
                        "sync_file_range", "tee", "splice", "vmsplice",
                        "getcpu", "get_mempolicy", "set_mempolicy",
                        "mbind", "migrate_pages", "move_pages",
                        "kcmp", "pidfd_open", "pidfd_send_signal",
                        "close_range", "openat2", "pidfd_getfd",
                        "process_madvise", "process_mrelease",
                        "epoll_pwait2", "quotactl_fd",
                        "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
                        "memfd_secret"
                    ],
                    "action": "SCMP_ACT_ALLOW"
                },
                {
                    "names": [
                        "ptrace", "kexec_load", "kexec_file_load",
                        "init_module", "finit_module", "delete_module",
                        "mount", "umount", "umount2", "pivot_root",
                        "swapon", "swapoff",
                        "reboot", "halt", "poweroff", "reboot",
                        "iopl", "ioperm", "vm86", "vm86old",
                        "modify_ldt",
                        "personality",
                        "ustat", "sysfs",
                        "nfsservctl",
                        "vhangup",
                        "uselib",
                        "acct",
                        "settimeofday", "stime",
                        "adjtimex", "clock_adjtime", "clock_settime",
                        "setuid", "setgid", "setreuid", "setregid",
                        "setresuid", "setresgid", "setfsuid", "setfsgid",
                        "setgroups",
                        "capset", "capget",
                        "bpf", "perf_event_open",
                        "unshare", "setns",
                        "keyctl", "add_key", "request_key",
                        "lookup_dcookie",
                        "quotactl",
                        "get_kernel_syms",
                        "create_module",
                        "getpmsg", "putpmsg",
                        "afs_syscall", "tuxcall", "security",
                        "readahead",
                        "set_thread_area", "get_thread_area",
                        "io_setup", "io_destroy", "io_getevents", "io_submit", "io_cancel",
                        "getpmsg", "putpmsg",
                        "vserver",
                        "mbind",
                        "set_mempolicy",
                        "get_mempolicy",
                        "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive",
                        "mq_notify", "mq_getsetattr",
                        "kexec_load",
                        "waitid",
                        "add_key",
                        "request_key",
                        "keyctl",
                        "ioprio_set", "ioprio_get",
                        "inotify_init",
                        "inotify_add_watch",
                        "inotify_rm_watch",
                        "migrate_pages",
                        "mknod", "mknodat",
                        "fremovexattr", "removexattr", "fsetxattr", "setxattr",
                        "flistxattr", "listxattr", "fgetxattr", "getxattr",
                        "splice",
                        "sync", "syncfs", "fdatasync", "fsync",
                        "sync_file_range",
                        "tee",
                        "vmsplice",
                        "rt_tgsigqueueinfo", "rt_sigqueueinfo", "rt_sigpending",
                        "tkill", "tgkill", "kill",
                        "tkill",
                        "name_to_handle_at", "open_by_handle_at",
                        "clock_adjtime",
                        "syncfs",
                        "sendmmsg", "recvmmsg",
                        "setns",
                        "process_vm_readv", "process_vm_writev",
                        "kcmp",
                        "finit_module",
                        "sched_setattr", "sched_getattr",
                        "renameat2",
                        "seccomp",
                        "getrandom",
                        "memfd_create",
                        "bpf",
                        "execveat",
                        "userfaultfd",
                        "membarrier",
                        "mlock2",
                        "copy_file_range",
                        "preadv2", "pwritev2",
                        "pkey_mprotect", "pkey_alloc", "pkey_free",
                        "statx",
                        "io_pgetevents",
                        "rseq",
                        "pidfd_send_signal",
                        "io_uring_setup", "io_uring_enter", "io_uring_register",
                        "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick",
                        "pidfd_open", "clone3",
                        "close_range",
                        "openat2",
                        "pidfd_getfd",
                        "faccessat2",
                        "process_madvise",
                        "epoll_pwait2",
                        "mount_setattr",
                        "quotactl_fd",
                        "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
                        "process_mrelease",
                        "futex_waitv",
                        "set_mempolicy_home_node",
                        "cachestat",
                        "futex_wake", "futex_wait", "futex_requeue",
                        "statmount", "listmount",
                        "lsm_get_self_attr", "lsm_set_self_attr", "lsm_list_modules",
                        "mseal",
                        "map_shadow_stack",
                        "futex2_wait", "futex2_wake", "futex2_requeue"
                    ],
                    "action": "SCMP_ACT_ERRNO"
                }
            ],
            "comment": f"望哨 L2 Seccomp 过滤规则 - 生成时间 {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        }
        return json.dumps(config, indent=2, ensure_ascii=False)

    def _generate_file_permissions(self) -> str:
        """生成文件权限加固脚本"""
        return f"""#!/bin/bash
# ============================================================
# 望哨 L2 文件权限加固脚本
# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
# ============================================================
set -e

echo "[L2] 开始文件权限加固..."

# 1. 敏感目录权限
chmod 700 /root
chmod 700 /boot
chmod 750 /etc/sudoers.d
chmod 440 /etc/sudoers

# 2. 敏感文件权限
chmod 600 /etc/shadow
chmod 600 /etc/gshadow
chmod 644 /etc/passwd
chmod 644 /etc/group
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
chmod 700 /root/.ssh 2>/dev/null || true

# 3. 禁止其他用户修改系统关键目录
chmod 755 /etc
chmod 755 /usr
chmod 755 /bin
chmod 755 /sbin
chmod 755 /lib
chmod 755 /lib64

# 4. 业务目录权限（仅业务用户可读写）
if [ -d /app ]; then
    chown -R appuser:appuser /app 2>/dev/null || true
    chmod -R 750 /app
    find /app -type f -name "*.py" -exec chmod 640 {{}} \\; 2>/dev/null || true
    find /app -type f -name "*.js" -exec chmod 640 {{}} \\; 2>/dev/null || true
    find /app -type f -name "*.jar" -exec chmod 640 {{}} \\; 2>/dev/null || true
fi

# 5. 日志目录权限
if [ -d /var/log ]; then
    chmod 755 /var/log
    find /var/log -type f -exec chmod 640 {{}} \\; 2>/dev/null || true
fi

# 6. 临时目录加固
chmod 1777 /tmp
chmod 1777 /var/tmp

# 7. 移除危险的 SUID/SGID 文件
find / -perm /6000 -type f -exec chmod u-s,g-s {{}} \\; 2>/dev/null || true

# 8. 禁止 core dump
ulimit -c 0
echo "* hard core 0" >> /etc/security/limits.conf

echo "[L2] 文件权限加固完成"
"""

    def _generate_harden_script(self) -> str:
        """生成 L2 综合加固脚本"""
        return f"""#!/bin/bash
# ============================================================
# 望哨 L2 核心业务层综合加固脚本
# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
# ============================================================
set -e

echo "[L2] 开始核心业务层综合加固..."

# 1. 加载 iptables 规则
chmod +x ./iptables-rules.sh
bash ./iptables-rules.sh
echo "[L2] 防火墙规则已加载"

# 2. 部署 Seccomp 配置
mkdir -p /etc/blueshield/seccomp
cp ./seccomp-filter.json /etc/blueshield/seccomp/profile.json
echo "[L2] Seccomp 配置已部署"

# 3. 执行文件权限加固
chmod +x ./file-permissions.sh
bash ./file-permissions.sh
echo "[L2] 文件权限加固完成"

# 4. 禁用不必要的服务
for svc in telnet.socket rsh.socket rlogin.socket rexec.socket vsftpd xinetd; do
    systemctl disable $svc 2>/dev/null || true
    systemctl stop $svc 2>/dev/null || true
done
echo "[L2] 不必要服务已禁用"

# 5. 配置 SSH 安全
if [ -f /etc/ssh/sshd_config ]; then
    sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
    sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
    sed -i 's/^#*ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config
    sed -i 's/^#*ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
fi
echo "[L2] SSH 安全配置完成"

# 6. 内核参数加固
cat >> /etc/sysctl.conf << 'EOF'

# 望哨 内核安全加固
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_probes = 3
net.ipv4.tcp_keepalive_intvl = 30
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 2
fs.suid_dumpable = 0
EOF
sysctl -p 2>/dev/null || true
echo "[L2] 内核参数加固完成"

echo "[L2] 综合加固完成！"
"""


# ============================================================================
# L3 加固规则生成器
# ============================================================================
class L3RuleGenerator:
    """L3 数据禁区层加固规则生成器"""

    def __init__(self, vulns: List[Vulnerability], ports: List[PortInfo], output_dir: str):
        self.vulns = [v for v in vulns if v.layer == 'L3']
        self.ports = ports
        self.output_dir = Path(output_dir) / "L3"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> Dict[str, str]:
        """生成所有 L3 加固规则"""
        files = {}

        files['permission-hardening.sql'] = self._generate_permissions()
        files['mask-rules-addition.conf'] = self._generate_mask_rules()
        files['audit-config.sql'] = self._generate_audit_config()
        files['harden.sh'] = self._generate_harden_script()

        logger.info(f"[L3] 生成 {len(files)} 个加固规则文件")
        return files

    def _generate_permissions(self) -> str:
        """生成数据库权限收紧 SQL"""
        lines = [
            "-- ============================================================",
            "-- 望哨 L3 数据库权限收紧脚本",
            f"-- 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"-- 基于 {len(self.vulns)} 个 L3 层漏洞自动生成",
            "-- ============================================================",
            "",
            "SET SESSION sql_log_bin = 0;",
            "",
            "-- 1. 回收业务账号的危险权限",
            "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'app_user'@'%';",
            "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'app_user'@'localhost';",
            "",
            "-- 2. 仅授予最小必要权限（SELECT）",
            "GRANT SELECT ON business_db.* TO 'app_user'@'%';",
            "",
            "-- 3. 禁止访问系统库",
            "REVOKE SELECT ON mysql.* FROM 'app_user'@'%';",
            "REVOKE SELECT ON information_schema.* FROM 'app_user'@'%';",
            "REVOKE SELECT ON performance_schema.* FROM 'app_user'@'%';",
            "REVOKE SELECT ON sys.* FROM 'app_user'@'%';",
            "",
            "-- 4. 禁止 FILE 权限（防止文件读写）",
            "REVOKE FILE ON *.* FROM 'app_user'@'%';",
            "",
            "-- 5. 禁止 PROCESS 权限（防止查看其他连接）",
            "REVOKE PROCESS ON *.* FROM 'app_user'@'%';",
            "",
            "-- 6. 禁止 SUPER 权限",
            "REVOKE SUPER ON *.* FROM 'app_user'@'%';",
            "",
            "-- 7. 禁止 SHUTDOWN 权限",
            "REVOKE SHUTDOWN ON *.* FROM 'app_user'@'%';",
            "",
            "-- 8. 禁止 CREATE USER 权限",
            "REVOKE CREATE USER ON *.* FROM 'app_user'@'%';",
            "",
            "-- 9. 锁定默认账号",
            "ALTER USER 'root'@'localhost' ACCOUNT LOCK;",
            "ALTER USER 'mysql.sys'@'localhost' ACCOUNT LOCK;",
            "",
            "-- 10. 删除匿名用户",
            "DELETE FROM mysql.user WHERE User='';",
            "DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');",
            "",
            "-- 11. 强制密码过期策略",
            "ALTER USER 'app_user'@'%' PASSWORD EXPIRE INTERVAL 90 DAY;",
            "ALTER USER 'app_user'@'%' FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LOCK_TIME 1;",
            "",
            "-- 12. 刷新权限",
            "FLUSH PRIVILEGES;",
            "",
            "-- 13. 验证权限",
            "SHOW GRANTS FOR 'app_user'@'%';",
            "",
            "SET SESSION sql_log_bin = 1;",
            ""
        ]
        return '\n'.join(lines)

    def _generate_mask_rules(self) -> str:
        """生成脱敏规则补充配置"""
        lines = [
            "# ============================================================",
            "# 望哨 L3 数据脱敏规则补充配置",
            f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "# 基于漏洞扫描结果自动补充",
            "# ============================================================",
            "",
            "[sensitive_fields_auto]",
            "# 自动识别的敏感字段（基于漏洞扫描结果补充）",
            ""
        ]

        # 根据漏洞类型添加脱敏规则
        has_data_leak = any('data' in f"{v.vuln_id} {v.name}".lower() for v in self.vulns)

        if has_data_leak:
            lines.extend([
                "# 通用敏感字段脱敏",
                "users.password = forbid",
                "users.pwd = forbid",
                "users.passwd = forbid",
                "users.phone = mask:3:4:*",
                "users.mobile = mask:3:4:*",
                "users.id_card = mask:4:4:*",
                "users.idcard = mask:4:4:*",
                "users.bank_card = mask:4:4:*",
                "users.bankcard = mask:4:4:*",
                "users.email = mask_email:2:***",
                "users.address = mask_address",
                "users.real_name = mask_name",
                "users.salary = keep",
                "users.social_security_no = mask:3:4:*",
                "users.health_status = keep",
                "",
                "# 订单表敏感字段",
                "orders.receiver_phone = mask:3:4:*",
                "orders.receiver_address = mask_address",
                "orders.receiver_name = mask_name",
                "",
                "# 日志表敏感字段",
                "operation_logs.username = mask_name",
                "operation_logs.ip = mask_ip",
                "operation_logs.params = mask_sensitive_params",
                ""
            ])
        else:
            lines.append("# 当前无数据泄露相关漏洞，保持现有脱敏规则")

        return '\n'.join(lines)

    def _generate_audit_config(self) -> str:
        """生成审计配置 SQL"""
        return f"""-- ============================================================
-- 望哨 L3 数据库审计配置
-- 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
-- ============================================================

-- 1. 启用通用查询日志（高危操作审计）
SET GLOBAL general_log = 'ON';
SET GLOBAL general_log_file = '/var/log/mysql/general.log';

-- 2. 启用慢查询日志
SET GLOBAL slow_query_log = 'ON';
SET GLOBAL long_query_time = 2;
SET GLOBAL slow_query_log_file = '/var/log/mysql/slow.log';

-- 3. 启用二进制日志（操作追溯）
SET GLOBAL log_bin = 'ON';
SET GLOBAL binlog_format = 'ROW';
SET GLOBAL expire_logs_days = 30;

-- 4. 创建审计表
CREATE TABLE IF NOT EXISTS `business_db`.`security_audit_log` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `event_time` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `user_host` VARCHAR(255) DEFAULT NULL,
  `command_type` VARCHAR(64) DEFAULT NULL,
  `argument` TEXT,
  `connection_id` INT DEFAULT NULL,
  `status` INT DEFAULT NULL,
  `affected_rows` INT DEFAULT NULL,
  `query_time` FLOAT DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_event_time` (`event_time`),
  KEY `idx_user_host` (`user_host`),
  KEY `idx_command_type` (`command_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全审计日志表';

-- 5. 创建高危操作审计触发器
DELIMITER //

CREATE TRIGGER IF NOT EXISTS `audit_user_delete`
BEFORE DELETE ON `business_db`.`users`
FOR EACH ROW
BEGIN
  INSERT INTO `business_db`.`security_audit_log`
    (user_host, command_type, argument, connection_id, status)
  VALUES
    (CURRENT_USER(), 'DELETE_USER', CONCAT('Deleting user id=', OLD.id, ' username=', OLD.username), CONNECTION_ID(), 0);
END//

CREATE TRIGGER IF NOT EXISTS `audit_user_update`
BEFORE UPDATE ON `business_db`.`users`
FOR EACH ROW
BEGIN
  INSERT INTO `business_db`.`security_audit_log`
    (user_host, command_type, argument, connection_id, status)
  VALUES
    (CURRENT_USER(), 'UPDATE_USER', CONCAT('Updating user id=', OLD.id, ' username=', OLD.username), CONNECTION_ID(), 0);
END//

DELIMITER ;

-- 6. 配置 ProxySQL 审计（通过查询规则实现）
-- 以下规则需在 ProxySQL 管理接口执行:
-- INSERT INTO mysql_query_rules (rule_id, active, match_pattern, destination_hostgroup, cache_ttl, apply) VALUES
-- (100, 1, '^SELECT.*FROM.*users.*password', 1, 0, 1),
-- (101, 1, '^DROP\\\\s+TABLE', 1, 0, 1),
-- (102, 1, '^TRUNCATE', 1, 0, 1),
-- (103, 1, '^ALTER\\\\s+TABLE', 1, 0, 1),
-- (104, 1, '^GRANT', 1, 0, 1),
-- (105, 1, '^CREATE\\\\s+USER', 1, 0, 1);
-- LOAD MYSQL QUERY RULES TO RUNTIME;
-- SAVE MYSQL QUERY RULES TO DISK;

SELECT '审计配置完成' AS status;
"""

    def _generate_harden_script(self) -> str:
        """生成 L3 加固脚本"""
        return f"""#!/bin/bash
# ============================================================
# 望哨 L3 数据禁区层综合加固脚本
# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
# ============================================================
set -e

echo "[L3] 开始数据禁区层综合加固..."

# 1. 执行权限收紧
MYSQL_CMD="mysql -u root -p"
echo "[L3] 执行数据库权限收紧..."
$MYSQL_CMD < ./permission-hardening.sql
echo "[L3] 权限收紧完成"

# 2. 部署脱敏规则补充
MASK_RULES_DIR="/etc/blueshield/mask-rules"
mkdir -p "$MASK_RULES_DIR"
cp ./mask-rules-addition.conf "$MASK_RULES_DIR/auto-addition.conf"
echo "[L3] 脱敏规则已部署"

# 3. 执行审计配置
echo "[L3] 配置数据库审计..."
$MYSQL_CMD < ./audit-config.sql
echo "[L3] 审计配置完成"

# 4. MySQL 安全配置加固
MYSQL_CNF="/etc/mysql/conf.d/blueshield-security.cnf"
cat > "$MYSQL_CNF" << 'EOF'
[mysqld]
# 安全加固
local-infile=0
skip-symbolic-links
secure-file-priv=/var/lib/mysql-files
allow-suspicious-udfs=0
# 网络绑定（仅本地）
bind-address=127.0.0.1
# 连接限制
max_connections=200
max_connect_errors=5
connect_timeout=10
wait_timeout=600
interactive_timeout=600
# 禁用 LOCAL INFILE
loose-local-infile=0
# 日志
log-error=/var/log/mysql/error.log
slow_query_log=1
long_query_time=2
general_log=1
general_log_file=/var/log/mysql/general.log
EOF
echo "[L3] MySQL 安全配置已写入"

# 5. 重启 MySQL
systemctl restart mysql 2>/dev/null || service mysql restart 2>/dev/null || true
echo "[L3] MySQL 已重启"

# 6. ProxySQL 安全配置
PROXYSQL_CNF="/etc/proxysql.cnf"
if [ -f "$PROXYSQL_CNF" ]; then
    # 限制管理接口仅本地访问
    sed -i 's/^admin_variables=.*/admin_variables=/' "$PROXYSQL_CNF"
    echo "[L3] ProxySQL 配置已加固"
fi

echo "[L3] 综合加固完成！"
echo "[L3] 请确保数据库 root 密码已修改为强密码"
"""


# ============================================================================
# HTML 报告生成器
# ============================================================================
class HTMLReportGenerator:
    """HTML 扫描报告生成器"""

    def __init__(self, result: ScanResult, output_dir: str):
        self.result = result
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self) -> str:
        """生成 HTML 报告"""
        report_path = self.output_dir / "scan-report.html"

        # 统计数据
        severity_count = defaultdict(int)
        layer_count = defaultdict(int)
        for v in self.result.vulnerabilities:
            severity_count[v.severity] += 1
            layer_count[v.layer] += 1

        # 风险评分
        risk_score = (
            severity_count.get('critical', 0) * 10 +
            severity_count.get('high', 0) * 7 +
            severity_count.get('medium', 0) * 4 +
            severity_count.get('low', 0) * 1
        )
        risk_level = "严重" if risk_score >= 30 else "高危" if risk_score >= 15 else "中危" if risk_score >= 5 else "低危"

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>望哨 安全扫描报告 - {self.result.target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #1a237e 0%, #283593 100%); color: white; padding: 30px; border-radius: 8px; margin-bottom: 20px; }}
        .header h1 {{ font-size: 24px; margin-bottom: 10px; }}
        .header .meta {{ opacity: 0.9; font-size: 14px; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 20px; }}
        .summary-card {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }}
        .summary-card .value {{ font-size: 32px; font-weight: bold; margin-bottom: 5px; }}
        .summary-card .label {{ font-size: 14px; color: #666; }}
        .risk-critical {{ color: #d32f2f; }}
        .risk-high {{ color: #f57c00; }}
        .risk-medium {{ color: #fbc02d; }}
        .risk-low {{ color: #388e3c; }}
        .risk-info {{ color: #1976d2; }}
        .section {{ background: white; padding: 25px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }}
        .section h2 {{ font-size: 18px; margin-bottom: 15px; padding-bottom: 10px; border-bottom: 2px solid #1a237e; color: #1a237e; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #eee; }}
        th {{ background: #f5f5f5; font-weight: 600; color: #555; }}
        tr:hover {{ background: #f9f9f9; }}
        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }}
        .badge-critical {{ background: #ffebee; color: #d32f2f; }}
        .badge-high {{ background: #fff3e0; color: #f57c00; }}
        .badge-medium {{ background: #fffde7; color: #f9a825; }}
        .badge-low {{ background: #e8f5e9; color: #388e3c; }}
        .badge-info {{ background: #e3f2fd; color: #1976d2; }}
        .badge-L1 {{ background: #e3f2fd; color: #1565c0; }}
        .badge-L2 {{ background: #fff3e0; color: #ef6c00; }}
        .badge-L3 {{ background: #fce4ec; color: #c2185b; }}
        .vuln-detail {{ font-size: 13px; color: #666; margin-top: 5px; }}
        .fix-suggestion {{ background: #e8f5e9; padding: 10px; border-radius: 4px; margin-top: 8px; font-size: 13px; }}
        .port-service {{ font-family: monospace; background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }}
        .footer {{ text-align: center; padding: 20px; color: #999; font-size: 12px; }}
        .progress-bar {{ height: 8px; background: #eee; border-radius: 4px; overflow: hidden; margin-top: 10px; }}
        .progress-fill {{ height: 100%; background: linear-gradient(90deg, #4caf50, #ff9800, #f44336); }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>望哨 安全扫描报告</h1>
            <div class="meta">
                <strong>目标:</strong> {self.result.target} |
                <strong>扫描时间:</strong> {self.result.scan_time} |
                <strong>风险等级:</strong> <span style="color: {'#ff5252' if risk_level == '严重' else '#ff9800' if risk_level == '高危' else '#ffeb3b' if risk_level == '中危' else '#4caf50'}">{risk_level}</span>
                (风险评分: {risk_score})
            </div>
        </div>

        <div class="summary-grid">
            <div class="summary-card">
                <div class="value">{len(self.result.ports)}</div>
                <div class="label">开放端口</div>
            </div>
            <div class="summary-card">
                <div class="value risk-critical">{severity_count.get('critical', 0)}</div>
                <div class="label">严重漏洞</div>
            </div>
            <div class="summary-card">
                <div class="value risk-high">{severity_count.get('high', 0)}</div>
                <div class="label">高危漏洞</div>
            </div>
            <div class="summary-card">
                <div class="value risk-medium">{severity_count.get('medium', 0)}</div>
                <div class="label">中危漏洞</div>
            </div>
            <div class="summary-card">
                <div class="value risk-low">{severity_count.get('low', 0)}</div>
                <div class="label">低危漏洞</div>
            </div>
            <div class="summary-card">
                <div class="value">{len(self.result.vulnerabilities)}</div>
                <div class="label">漏洞总数</div>
            </div>
        </div>

        <div class="section">
            <h2>端口与服务扫描结果</h2>
            <table>
                <thead>
                    <tr>
                        <th>端口</th>
                        <th>协议</th>
                        <th>服务</th>
                        <th>产品</th>
                        <th>版本</th>
                        <th>附加信息</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(f'''
                    <tr>
                        <td><span class="port-service">{p.port}</span></td>
                        <td>{p.protocol}</td>
                        <td>{p.service}</td>
                        <td>{p.product or '-'}</td>
                        <td>{p.version or '-'}</td>
                        <td>{p.extra_info or '-'}</td>
                    </tr>
                    ''' for p in self.result.ports)}
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>漏洞详情与加固建议</h2>
            <table>
                <thead>
                    <tr>
                        <th>严重程度</th>
                        <th>层级</th>
                        <th>漏洞ID</th>
                        <th>漏洞名称</th>
                        <th>匹配位置</th>
                        <th>加固建议</th>
                    </tr>
                </thead>
                <tbody>
                    {''.join(f'''
                    <tr>
                        <td><span class="badge badge-{v.severity}">{v.severity.upper()}</span></td>
                        <td><span class="badge badge-{v.layer}">{v.layer}</span></td>
                        <td style="font-family:monospace;font-size:12px;">{v.vuln_id}</td>
                        <td>
                            <strong>{v.name}</strong>
                            <div class="vuln-detail">{v.description[:150]}{'...' if len(v.description) > 150 else ''}</div>
                        </td>
                        <td style="font-size:12px;word-break:break-all;">{v.matched_at}</td>
                        <td><div class="fix-suggestion">{v.fix_suggestion}</div></td>
                    </tr>
                    ''' for v in sorted(self.result.vulnerabilities, key=lambda x: {'critical':0,'high':1,'medium':2,'low':3,'info':4}.get(x.severity, 5)))}
                </tbody>
            </table>
        </div>

        <div class="section">
            <h2>层级分布统计</h2>
            <div class="summary-grid">
                <div class="summary-card">
                    <div class="value" style="color:#1565c0;">{layer_count.get('L1', 0)}</div>
                    <div class="label">L1 外域接入层</div>
                </div>
                <div class="summary-card">
                    <div class="value" style="color:#ef6c00;">{layer_count.get('L2', 0)}</div>
                    <div class="label">L2 核心业务层</div>
                </div>
                <div class="summary-card">
                    <div class="value" style="color:#c2185b;">{layer_count.get('L3', 0)}</div>
                    <div class="label">L3 数据禁区层</div>
                </div>
            </div>
        </div>

        <div class="section">
            <h2>加固规则文件清单</h2>
            <table>
                <thead>
                    <tr>
                        <th>层级</th>
                        <th>文件名</th>
                        <th>说明</th>
                    </tr>
                </thead>
                <tbody>
                    <tr><td><span class="badge badge-L1">L1</span></td><td>waf-rules.conf</td><td>WAF 自定义拦截规则</td></tr>
                    <tr><td><span class="badge badge-L1">L1</span></td><td>virtual-patch.conf</td><td>高危漏洞虚拟补丁</td></tr>
                    <tr><td><span class="badge badge-L1">L1</span></td><td>access-control.conf</td><td>访问控制策略</td></tr>
                    <tr><td><span class="badge badge-L1">L1</span></td><td>ip-blacklist.conf</td><td>IP 黑名单配置</td></tr>
                    <tr><td><span class="badge badge-L2">L2</span></td><td>iptables-rules.sh</td><td>防火墙规则脚本</td></tr>
                    <tr><td><span class="badge badge-L2">L2</span></td><td>seccomp-filter.json</td><td>系统调用白名单</td></tr>
                    <tr><td><span class="badge badge-L2">L2</span></td><td>file-permissions.sh</td><td>文件权限加固</td></tr>
                    <tr><td><span class="badge badge-L3">L3</span></td><td>permission-hardening.sql</td><td>数据库权限收紧</td></tr>
                    <tr><td><span class="badge badge-L3">L3</span></td><td>mask-rules-addition.conf</td><td>脱敏规则补充</td></tr>
                    <tr><td><span class="badge badge-L3">L3</span></td><td>audit-config.sql</td><td>审计配置脚本</td></tr>
                </tbody>
            </table>
        </div>

        <div class="footer">
            <p>本报告由 望哨 前置扫描与自动加固模块自动生成</p>
            <p>扫描工具: Nmap + Nuclei | 报告生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>"""

        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(html)

        logger.info(f"HTML 报告已生成: {report_path}")
        return str(report_path)


# ============================================================================
# 主函数
# ============================================================================
def main():
    """主入口"""
    if len(sys.argv) < 3:
        print("用法: python scan_and_fix.py <目标IP/域名> <输出目录> [--fast] [--skip-nuclei]")
        print("")
        print("参数:")
        print("  目标IP/域名   - 扫描目标")
        print("  输出目录      - 报告和加固规则输出目录")
        print("  --fast        - 快速扫描模式（Top 1000 端口）")
        print("  --skip-nuclei - 跳过 Nuclei 漏洞扫描")
        print("")
        print("示例:")
        print("  python scan_and_fix.py 192.168.1.1 ./scan-output")
        print("  python scan_and_fix.py example.com ./output --fast")
        sys.exit(1)

    target = sys.argv[1]
    output_dir = sys.argv[2]
    fast_mode = "--fast" in sys.argv
    skip_nuclei = "--skip-nuclei" in sys.argv

    # 创建输出目录
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("  望哨 前置扫描与自动加固模块")
    print("=" * 60)
    print(f"  扫描目标: {target}")
    print(f"  输出目录: {output_dir}")
    print(f"  扫描模式: {'快速' if fast_mode else '全端口'}")
    print(f"  Nuclei扫描: {'跳过' if skip_nuclei else '启用'}")
    print("=" * 60)
    print("")

    # 检测工具
    logger.info("检测安全工具...")
    nmap_ok, nmap_ver = ToolChecker.check_nmap()
    nuclei_ok, nuclei_ver = ToolChecker.check_nuclei()

    if not nmap_ok:
        logger.error(f"Nmap 不可用: {nmap_ver}")
        logger.error("请先安装 Nmap: apt install nmap 或 brew install nmap")
        sys.exit(1)

    logger.info(f"  Nmap: {nmap_ver}")
    if nuclei_ok:
        logger.info(f"  Nuclei: {nuclei_ver}")
        ToolChecker.update_nuclei_templates()
    else:
        logger.warning(f"  Nuclei: {nuclei_ver}")
        if not skip_nuclei:
            logger.warning("将跳过 Nuclei 漏洞扫描，仅执行端口扫描")
            skip_nuclei = True

    print("")

    # 初始化扫描结果
    result = ScanResult(
        target=target,
        scan_time=datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    )

    # 1. Nmap 端口扫描
    nmap_scanner = NmapScanner(target, output_dir)
    result.ports = nmap_scanner.scan(fast_mode=fast_mode)

    if not result.ports:
        logger.warning("未发现开放端口，可能目标不可达或防火墙拦截")

    print("")

    # 2. Nuclei 漏洞扫描
    vulns = []
    if not skip_nuclei and result.ports:
        nuclei_scanner = NucleiScanner(target, output_dir, result.ports)
        vulns = nuclei_scanner.scan()
    else:
        logger.info("跳过 Nuclei 漏洞扫描")

    # 3. 风险分类与层级匹配
    logger.info("进行风险分类与层级匹配...")
    classifier = RiskClassifier()

    for vuln in vulns:
        vuln.layer = classifier.classify(vuln)
        vuln.fix_type = classifier.determine_fix_type(vuln)
        vuln.fix_suggestion = classifier.generate_fix_suggestion(vuln)

    result.vulnerabilities = vulns
    logger.info(f"风险分类完成: L1={sum(1 for v in vulns if v.layer=='L1')}, "
                f"L2={sum(1 for v in vulns if v.layer=='L2')}, "
                f"L3={sum(1 for v in vulns if v.layer=='L3')}")

    print("")

    # 4. 生成加固规则
    logger.info("生成各层加固规则...")

    l1_gen = L1RuleGenerator(vulns, result.ports, output_dir)
    l1_files = l1_gen.generate()

    l2_gen = L2RuleGenerator(vulns, result.ports, output_dir)
    l2_files = l2_gen.generate()

    l3_gen = L3RuleGenerator(vulns, result.ports, output_dir)
    l3_files = l3_gen.generate()

    # 写入加固规则文件
    all_files = {**l1_files, **l2_files, **l3_files}
    for filename, content in all_files.items():
        # 确定文件所在层级目录
        if filename in l1_files:
            file_path = output_path / "L1" / filename
        elif filename in l2_files:
            file_path = output_path / "L2" / filename
        else:
            file_path = output_path / "L3" / filename

        file_path.parent.mkdir(parents=True, exist_ok=True)
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)

        # 设置脚本可执行权限
        if filename.endswith('.sh'):
            try:
                os.chmod(file_path, 0o755)
            except Exception:
                pass

    print("")

    # 5. 生成 HTML 报告
    logger.info("生成 HTML 扫描报告...")
    report_gen = HTMLReportGenerator(result, output_dir)
    report_path = report_gen.generate()

    # 6. 生成 JSON 格式扫描结果
    json_result = {
        "target": target,
        "scan_time": result.scan_time,
        "summary": {
            "open_ports": len(result.ports),
            "total_vulns": len(result.vulnerabilities),
            "critical": sum(1 for v in vulns if v.severity == 'critical'),
            "high": sum(1 for v in vulns if v.severity == 'high'),
            "medium": sum(1 for v in vulns if v.severity == 'medium'),
            "low": sum(1 for v in vulns if v.severity == 'low'),
            "l1_vulns": sum(1 for v in vulns if v.layer == 'L1'),
            "l2_vulns": sum(1 for v in vulns if v.layer == 'L2'),
            "l3_vulns": sum(1 for v in vulns if v.layer == 'L3')
        },
        "ports": [
            {
                "port": p.port,
                "protocol": p.protocol,
                "service": p.service,
                "product": p.product,
                "version": p.version
            } for p in result.ports
        ],
        "vulnerabilities": [
            {
                "id": v.vuln_id,
                "name": v.name,
                "severity": v.severity,
                "layer": v.layer,
                "fix_type": v.fix_type,
                "matched_at": v.matched_at,
                "description": v.description,
                "fix_suggestion": v.fix_suggestion,
                "tags": v.tags
            } for v in result.vulnerabilities
        ]
    }

    json_path = output_path / "scan-result.json"
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(json_result, f, indent=2, ensure_ascii=False)

    # 输出汇总
    print("")
    print("=" * 60)
    print("  扫描完成汇总")
    print("=" * 60)
    print(f"  目标: {target}")
    print(f"  开放端口: {len(result.ports)}")
    print(f"  漏洞总数: {len(result.vulnerabilities)}")
    print(f"    严重: {sum(1 for v in vulns if v.severity == 'critical')}")
    print(f"    高危: {sum(1 for v in vulns if v.severity == 'high')}")
    print(f"    中危: {sum(1 for v in vulns if v.severity == 'medium')}")
    print(f"    低危: {sum(1 for v in vulns if v.severity == 'low')}")
    print(f"  层级分布: L1={sum(1 for v in vulns if v.layer=='L1')}, "
          f"L2={sum(1 for v in vulns if v.layer=='L2')}, "
          f"L3={sum(1 for v in vulns if v.layer=='L3')}")
    print("")
    print("  输出文件:")
    print(f"    HTML报告: {report_path}")
    print(f"    JSON结果: {json_path}")
    print(f"    L1加固规则: {output_path / 'L1'}")
    print(f"    L2加固规则: {output_path / 'L2'}")
    print(f"    L3加固规则: {output_path / 'L3'}")
    print("=" * 60)

    sys.exit(0)


if __name__ == "__main__":
    main()
