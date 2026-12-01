#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
望哨 编排生成器
基于代码解析引擎输出的配置目录，生成标准 docker-compose.yml 3.8 编排文件
支持三层网络隔离、资源限制、健康检查、启动顺序、连通性验证
"""

import os
import sys
import json
import time
import socket
import logging
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

# ============================================================================
# 日志配置
# ============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('compose-generator')


# ============================================================================
# 常量定义
# ============================================================================
COMPOSE_VERSION = "3.8"

# 三层网络定义
NETWORKS = {
    "blueshield-front": {
        "driver": "bridge",
        "description": "公网接入网络，仅L1连接"
    },
    "blueshield-middle": {
        "driver": "bridge",
        "internal": True,
        "description": "L1与L2之间的内部网络"
    },
    "blueshield-back": {
        "driver": "bridge",
        "internal": True,
        "description": "L2与L3之间的内部网络，禁止公网"
    }
}

# 默认资源限制
DEFAULT_RESOURCES = {
    "L1": {"cpus": "2.0", "memory": "1G", "mem_reservation": "512M"},
    "L2": {"cpus": "4.0", "memory": "2G", "mem_reservation": "1G"},
    "L3": {"cpus": "4.0", "memory": "4G", "mem_reservation": "2G"}
}

# 默认健康检查配置
DEFAULT_HEALTHCHECK = {
    "L1": {
        "test": ["CMD", "curl", "-f", "http://localhost:80/health"],
        "interval": "30s",
        "timeout": "10s",
        "retries": 3,
        "start_period": "15s"
    },
    "L2": {
        "test": ["CMD-SHELL", "curl -f http://localhost:${BUSINESS_PORTS:-8080}/health || exit 1"],
        "interval": "30s",
        "timeout": "10s",
        "retries": 3,
        "start_period": "30s"
    },
    "L3": {
        "test": ["CMD-SHELL", "mysqladmin ping -h 127.0.0.1 -P 3306 -u root --silent || exit 1"],
        "interval": "30s",
        "timeout": "10s",
        "retries": 5,
        "start_period": "60s"
    }
}

# 日志滚动配置
LOGGING_CONFIG = {
    "driver": "json-file",
    "options": {
        "max-size": "100m",
        "max-file": "5",
        "compress": "true"
    }
}


# ============================================================================
# 配置加载器
# ============================================================================
class ConfigLoader:
    """加载代码解析引擎输出的配置"""

    def __init__(self, config_dir: str):
        self.config_dir = Path(config_dir)
        self.deploy_params = {}
        self.l1_config = {}
        self.l2_config = {}
        self.l3_config = {}
        self.asset_inventory = {}

    def load(self) -> bool:
        """加载所有配置文件"""
        logger.info(f"加载配置目录: {self.config_dir}")

        # 加载部署参数
        deploy_params_path = self.config_dir / "deploy-params.json"
        if deploy_params_path.exists():
            with open(deploy_params_path, 'r', encoding='utf-8') as f:
                self.deploy_params = json.load(f)
            logger.info("  ✓ deploy-params.json 已加载")
        else:
            logger.warning("  ✗ deploy-params.json 不存在，使用默认值")

        # 加载L1配置
        l1_path = self.config_dir / "L1" / "l1-config.json"
        if l1_path.exists():
            with open(l1_path, 'r', encoding='utf-8') as f:
                self.l1_config = json.load(f)
            logger.info("  ✓ L1/l1-config.json 已加载")

        # 加载L2配置
        l2_path = self.config_dir / "L2" / "l2-config.json"
        if l2_path.exists():
            with open(l2_path, 'r', encoding='utf-8') as f:
                self.l2_config = json.load(f)
            logger.info("  ✓ L2/l2-config.json 已加载")

        # 加载L3配置
        l3_path = self.config_dir / "L3" / "l3-config.json"
        if l3_path.exists():
            with open(l3_path, 'r', encoding='utf-8') as f:
                self.l3_config = json.load(f)
            logger.info("  ✓ L3/l3-config.json 已加载")

        # 加载资产清单
        inventory_path = self.config_dir / "asset-inventory.json"
        if inventory_path.exists():
            with open(inventory_path, 'r', encoding='utf-8') as f:
                self.asset_inventory = json.load(f)
            logger.info("  ✓ asset-inventory.json 已加载")

        return True

    def get_ports(self, layer: str) -> List[int]:
        """获取指定层的端口列表"""
        return self.deploy_params.get('ports', {}).get(layer, [])

    def get_environment(self, layer: str) -> Dict[str, str]:
        """获取指定层的环境变量"""
        return self.deploy_params.get('environment_variables', {}).get(layer, {})

    def get_volumes(self, layer: str) -> List[str]:
        """获取指定层的挂载路径"""
        return self.deploy_params.get('mount_paths', {}).get(layer, [])

    def get_service_port(self, layer: str) -> int:
        """获取服务主端口"""
        if layer == "L1":
            return 80
        elif layer == "L2":
            return self.l2_config.get('service_port', 8080)
        elif layer == "L3":
            return 6033
        return 8080


# ============================================================================
# Docker Compose 生成器
# ============================================================================
class ComposeGenerator:
    """生成 docker-compose.yml"""

    def __init__(self, config_loader: ConfigLoader, output_path: str):
        self.loader = config_loader
        self.output_path = Path(output_path)
        self.compose = {}

    def generate(self) -> Dict[str, Any]:
        """生成完整的 compose 配置"""
        logger.info("开始生成 docker-compose.yml ...")

        self.compose = {
            "version": COMPOSE_VERSION,
            "networks": self._generate_networks(),
            "volumes": self._generate_volumes(),
            "services": {}
        }

        # 按启动顺序生成：L3 → L2 → L1
        self.compose["services"]["blueshield-l3"] = self._generate_l3_service()
        self.compose["services"]["blueshield-l2"] = self._generate_l2_service()
        self.compose["services"]["blueshield-l1"] = self._generate_l1_service()

        logger.info("docker-compose.yml 生成完成")
        return self.compose

    def _generate_networks(self) -> Dict[str, Any]:
        """生成三层网络配置"""
        networks = {}
        for name, config in NETWORKS.items():
            net = {"driver": config["driver"]}
            if config.get("internal"):
                net["internal"] = True
            networks[name] = net
        return networks

    def _generate_volumes(self) -> Dict[str, Any]:
        """生成数据卷"""
        return {
            "l3-mysql-data": {
                "driver": "local"
            },
            "l3-proxysql-data": {
                "driver": "local"
            }
        }

    def _generate_l1_service(self) -> Dict[str, Any]:
        """生成 L1 外域接入层服务"""
        service = {
            "image": "blueshield-l1:latest",
            "container_name": "blueshield-l1",
            "restart": "always",
            "hostname": "blueshield-l1",
            "networks": {
                "blueshield-front": {},
                "blueshield-middle": {
                    "aliases": ["l1-gateway", "blueshield-l1"]
                }
            },
            "ports": [
                # 仅绑宿主回环：外部统一经宿主边缘代理(Caddy :80)进入并透传真实访客IP，
                # 避免绕过代理直连容器导致 Docker NAT 下所有访客共用同一 IP 而连坐封禁。
                "127.0.0.1:8088:80",
                "127.0.0.1:8443:443"
            ],
            "expose": ["80", "443"],
            "volumes": self._build_volumes("L1"),
            "environment": self._build_environment("L1"),
            "depends_on": {
                "blueshield-l2": {
                    "condition": "service_healthy"
                }
            },
            "healthcheck": DEFAULT_HEALTHCHECK["L1"],
            "resources": self._build_resources("L1"),
            "logging": LOGGING_CONFIG,
            "security_opt": [
                "no-new-privileges:true"
            ],
            "cap_drop": ["ALL"],
            "cap_add": ["NET_BIND_SERVICE", "CHOWN", "SETGID", "SETUID"],
            "sysctls": {
                "net.core.somaxconn": "65535"
            },
            "ulimits": {
                "nofile": {
                    "soft": 65536,
                    "hard": 65536
                }
            },
            "labels": {
                "com.blueshield.layer": "L1",
                "com.blueshield.role": "waf-gateway",
                "com.blueshield.description": "外域接入层 - WAF反向代理"
            }
        }
        return service

    def _generate_l2_service(self) -> Dict[str, Any]:
        """生成 L2 核心业务层服务"""
        service_port = self.loader.get_service_port("L2")
        service = {
            "image": "blueshield-l2:latest",
            "container_name": "blueshield-l2",
            "restart": "always",
            "hostname": "blueshield-l2",
            "networks": {
                "blueshield-middle": {
                    "aliases": ["l2-backend", "blueshield-l2"]
                },
                "blueshield-back": {
                    "aliases": ["l2-backend", "blueshield-l2"]
                }
            },
            "expose": [str(service_port)],
            "volumes": self._build_volumes("L2"),
            "environment": self._build_environment("L2"),
            "depends_on": {
                "blueshield-l3": {
                    "condition": "service_healthy"
                }
            },
            "healthcheck": self._build_l2_healthcheck(service_port),
            "resources": self._build_resources("L2"),
            "logging": LOGGING_CONFIG,
            "security_opt": [
                "no-new-privileges:true",
                "seccomp=unconfined"
            ],
            "cap_add": ["NET_ADMIN"],
            "cap_drop": ["ALL"],
            "tmpfs": [
                "/tmp:rw,size=64m,mode=1777"
            ],
            "read_only": False,
            "labels": {
                "com.blueshield.layer": "L2",
                "com.blueshield.role": "business-sandbox",
                "com.blueshield.description": "核心业务层 - 沙箱运行环境"
            }
        }
        return service

    def _generate_l3_service(self) -> Dict[str, Any]:
        """生成 L3 数据禁区层服务"""
        service = {
            "image": "blueshield-l3:latest",
            "container_name": "blueshield-l3",
            "restart": "always",
            "hostname": "blueshield-l3",
            "networks": {
                "blueshield-back": {
                    "aliases": ["l3-database", "blueshield-l3"]
                }
            },
            "expose": ["6033", "6032", "3306"],
            "volumes": self._build_l3_volumes(),
            "environment": self._build_environment("L3"),
            "healthcheck": DEFAULT_HEALTHCHECK["L3"],
            "resources": self._build_resources("L3"),
            "logging": LOGGING_CONFIG,
            "security_opt": [
                "no-new-privileges:true"
            ],
            "cap_drop": ["ALL"],
            "cap_add": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "SYS_PTRACE"],
            "tmpfs": [
                "/tmp:rw,size=128m,mode=1777",
                "/run/mysqld:rw,size=64m,mode=0755"
            ],
            "labels": {
                "com.blueshield.layer": "L3",
                "com.blueshield.role": "database-guard",
                "com.blueshield.description": "数据禁区层 - 数据库安全代理",
                "com.blueshield.no-public-access": "true"
            }
        }
        return service

    def _build_volumes(self, layer: str) -> List[str]:
        """构建挂载卷列表"""
        volumes = []
        raw_volumes = self.loader.get_volumes(layer)

        for vol in raw_volumes:
            # 转换路径分隔符为正斜杠
            vol = vol.replace('\\', '/')
            volumes.append(vol)

        return volumes

    def _build_l3_volumes(self) -> List[str]:
        """构建 L3 专用挂载卷"""
        volumes = []
        raw_volumes = self.loader.get_volumes("L3")

        for vol in raw_volumes:
            vol = vol.replace('\\', '/')
            # 替换默认数据卷名为我们定义的卷
            if vol.startswith("l3-data:"):
                vol = vol.replace("l3-data:", "l3-mysql-data:")
            volumes.append(vol)

        # 添加 ProxySQL 数据卷
        volumes.append("l3-proxysql-data:/var/lib/proxysql")

        return volumes

    def _build_environment(self, layer: str) -> Dict[str, str]:
        """构建环境变量字典"""
        env = {}
        raw_env = self.loader.get_environment(layer)

        for key, value in raw_env.items():
            env[key] = str(value)

        # 添加通用环境变量
        env["BLUESHIELD_LAYER"] = layer
        env["TZ"] = "Asia/Shanghai"

        if layer == "L2":
            env.setdefault("L1_GATEWAY_HOST", "blueshield-l1")
            env.setdefault("L3_DB_PROXY_HOST", "blueshield-l3")
            env.setdefault("L3_DB_PROXY_PORT", "6033")

        if layer == "L3":
            env.setdefault("MYSQL_ROOT_HOST", "127.0.0.1")
            env.setdefault("MYSQL_ROOT_PASSWORD", "Blueshield@Root2024")

        return env

    def _build_resources(self, layer: str) -> Dict[str, Any]:
        """构建资源限制"""
        defaults = DEFAULT_RESOURCES.get(layer, DEFAULT_RESOURCES["L2"])
        return {
            "limits": {
                "cpus": defaults["cpus"],
                "memory": defaults["memory"]
            },
            "reservations": {
                "cpus": "0.5",
                "memory": defaults["mem_reservation"]
            }
        }

    def _build_l2_healthcheck(self, port: int) -> Dict[str, Any]:
        """构建 L2 健康检查（动态端口）"""
        return {
            "test": ["CMD-SHELL", f"curl -f http://localhost:{port}/health || wget -qO- http://localhost:{port}/health || exit 1"],
            "interval": "30s",
            "timeout": "10s",
            "retries": 3,
            "start_period": "30s"
        }

    def write_to_file(self) -> str:
        """将 compose 配置写入文件"""
        import yaml

        # 确保输出目录存在
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(self.output_path, 'w', encoding='utf-8') as f:
            f.write("# ============================================================\n")
            f.write("# 望哨 三层安全防护架构 - Docker Compose 编排文件\n")
            f.write("# ============================================================\n")
            f.write(f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Compose 版本: {COMPOSE_VERSION}\n")
            f.write("#\n")
            f.write("# 网络架构:\n")
            f.write("#   blueshield-front  - 公网接入网络（仅L1）\n")
            f.write("#   blueshield-middle - L1↔L2 内部网络\n")
            f.write("#   blueshield-back   - L2↔L3 内部网络（禁止公网）\n")
            f.write("#\n")
            f.write("# 启动顺序: L3 → L2 → L1\n")
            f.write("# 重启策略: always\n")
            f.write("# ============================================================\n\n")
            yaml.dump(self.compose, f, default_flow_style=False, allow_unicode=True, sort_keys=False, indent=2)

        logger.info(f"编排文件已写入: {self.output_path}")
        return str(self.output_path)


# ============================================================================
# YAML 序列化（内置简单实现，避免第三方依赖）
# ============================================================================
class SimpleYamlDumper:
    """简单 YAML 序列化器（仅支持 compose 所需的结构）"""

    @staticmethod
    def dump(data: Any, indent: int = 0) -> str:
        """将数据序列化为 YAML 字符串"""
        lines = []
        prefix = "  " * indent

        if isinstance(data, dict):
            for key, value in data.items():
                if isinstance(value, (dict, list)) and value:
                    lines.append(f"{prefix}{key}:")
                    lines.append(SimpleYamlDumper.dump(value, indent + 1))
                elif isinstance(value, (dict, list)) and not value:
                    if isinstance(value, dict):
                        lines.append(f"{prefix}{key}: {{}}")
                    else:
                        lines.append(f"{prefix}{key}: []")
                else:
                    scalar = SimpleYamlDumper._scalar(value)
                    lines.append(f"{prefix}{key}: {scalar}")

        elif isinstance(data, list):
            for item in data:
                if isinstance(item, (dict, list)) and item:
                    # 列表中的字典/列表
                    if isinstance(item, dict):
                        first = True
                        for k, v in item.items():
                            if first:
                                if isinstance(v, (dict, list)) and v:
                                    lines.append(f"{prefix}- {k}:")
                                    lines.append(SimpleYamlDumper.dump(v, indent + 2))
                                else:
                                    lines.append(f"{prefix}- {k}: {SimpleYamlDumper._scalar(v)}")
                                first = False
                            else:
                                if isinstance(v, (dict, list)) and v:
                                    lines.append(f"{prefix}  {k}:")
                                    lines.append(SimpleYamlDumper.dump(v, indent + 2))
                                else:
                                    lines.append(f"{prefix}  {k}: {SimpleYamlDumper._scalar(v)}")
                    else:
                        lines.append(f"{prefix}-")
                        lines.append(SimpleYamlDumper.dump(item, indent + 1))
                else:
                    lines.append(f"{prefix}- {SimpleYamlDumper._scalar(item)}")

        return "\n".join(lines)

    @staticmethod
    def _scalar(value: Any) -> str:
        """序列化标量值"""
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, str):
            # 需要引号的情况
            if (value == "" or
                value.startswith((' ', '\t')) or
                value.endswith((' ', '\t')) or
                any(c in value for c in [':', '#', '{', '}', '[', ']', ',', '&', '*', '?', '|', '-', '<', '>', '=', '!', '%', '@', '`']) or
                value.lower() in ('true', 'false', 'null', 'yes', 'no', 'on', 'off')):
                escaped = value.replace('"', '\\"')
                return f'"{escaped}"'
            return value
        return str(value)


# ============================================================================
# 连通性验证器
# ============================================================================
class ConnectivityValidator:
    """启动后验证三层连通性"""

    def __init__(self, compose_file: str):
        self.compose_file = Path(compose_file)
        self.results = []

    def validate(self) -> bool:
        """执行连通性验证"""
        logger.info("=" * 60)
        logger.info("开始三层连通性验证")
        logger.info("=" * 60)

        all_passed = True

        # 1. 验证容器运行状态
        all_passed &= self._check_containers_running()

        # 2. 验证 L1 健康检查
        all_passed &= self._check_service_health("blueshield-l1")

        # 3. 验证 L2 健康检查
        all_passed &= self._check_service_health("blueshield-l2")

        # 4. 验证 L3 健康检查
        all_passed &= self._check_service_health("blueshield-l3")

        # 5. 验证 L1 → L2 连通性
        all_passed &= self._check_network_connectivity("blueshield-l1", "blueshield-l2", 5000)

        # 6. 验证 L2 → L3 连通性
        all_passed &= self._check_network_connectivity("blueshield-l2", "blueshield-l3", 6033)

        # 7. 验证 L3 无法连接公网
        all_passed &= self._check_no_public_access("blueshield-l3")

        # 8. 验证 L1 公网端口可访问
        all_passed &= self._check_public_port(80)

        # 输出汇总
        self._print_summary()

        return all_passed

    def _run_docker_cmd(self, cmd: List[str], timeout: int = 30) -> Tuple[int, str, str]:
        """执行 docker 命令"""
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            return result.returncode, result.stdout.strip(), result.stderr.strip()
        except subprocess.TimeoutExpired:
            return -1, "", "命令执行超时"
        except Exception as e:
            return -1, "", str(e)

    def _check_containers_running(self) -> bool:
        """检查所有容器是否在运行"""
        logger.info("[1/8] 检查容器运行状态...")
        containers = ["blueshield-l1", "blueshield-l2", "blueshield-l3"]
        all_running = True

        for container in containers:
            code, stdout, stderr = self._run_docker_cmd(
                ["docker", "inspect", "-f", "{{.State.Running}}", container]
            )
            running = stdout == "true"
            status = "✓ 运行中" if running else "✗ 未运行"
            logger.info(f"  {container}: {status}")
            if not running:
                all_running = False
                self.results.append({"check": f"容器运行-{container}", "passed": False, "detail": stderr or stdout})

        if all_running:
            self.results.append({"check": "容器运行状态", "passed": True, "detail": "所有容器运行正常"})

        return all_running

    def _check_service_health(self, container: str) -> bool:
        """检查服务健康状态"""
        logger.info(f"  检查 {container} 健康状态...")
        code, stdout, stderr = self._run_docker_cmd(
            ["docker", "inspect", "-f",
             "{{if .State.Health}}{{.State.Health.Status}}{{else}}no-healthcheck{{end}}",
             container]
        )

        if stdout == "healthy":
            logger.info(f"  {container}: ✓ 健康")
            self.results.append({"check": f"健康检查-{container}", "passed": True, "detail": "服务健康"})
            return True
        elif stdout == "no-healthcheck":
            logger.info(f"  {container}: ⚠ 未配置健康检查（跳过）")
            self.results.append({"check": f"健康检查-{container}", "passed": True, "detail": "未配置健康检查"})
            return True
        else:
            logger.info(f"  {container}: ✗ 不健康 ({stdout})")
            self.results.append({"check": f"健康检查-{container}", "passed": False, "detail": stdout or stderr})
            return False

    def _check_network_connectivity(self, source: str, target: str, port: int) -> bool:
        """检查容器间网络连通性"""
        check_name = f"{source} → {target}:{port}"
        logger.info(f"  验证网络连通性: {check_name}")

        # 使用 docker exec 执行 nc 或 curl 测试
        code, stdout, stderr = self._run_docker_cmd(
            ["docker", "exec", source, "sh", "-c",
             f"(nc -z -w3 {target} {port} || curl -s -o /dev/null -w '%{{http_code}}' http://{target}:{port}/ || echo 'fail') 2>&1 | head -1"]
        )

        # 简单判断：命令成功或返回HTTP状态码
        passed = code == 0 and "fail" not in stdout.lower() and "connection refused" not in stdout.lower()

        if passed:
            logger.info(f"  {check_name}: ✓ 连通")
            self.results.append({"check": f"连通性-{check_name}", "passed": True, "detail": stdout or "连接成功"})
        else:
            logger.info(f"  {check_name}: ✗ 不通 ({stdout or stderr})")
            self.results.append({"check": f"连通性-{check_name}", "passed": False, "detail": stdout or stderr})

        return passed

    def _check_no_public_access(self, container: str) -> bool:
        """验证 L3 无法连接公网"""
        logger.info(f"  验证 {container} 公网隔离...")

        # 尝试 ping 或 curl 公网地址
        code, stdout, stderr = self._run_docker_cmd(
            ["docker", "exec", container, "sh", "-c",
             "(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 https://www.baidu.com || ping -c1 -W2 8.8.8.8 || echo 'blocked') 2>&1 | tail -1"]
        )

        # 期望：无法连接公网（返回 blocked 或超时）
        blocked = code != 0 or "blocked" in stdout.lower() or "000" in stdout or "unreachable" in stdout.lower()

        if blocked:
            logger.info(f"  {container} 公网隔离: ✓ 已禁止公网访问")
            self.results.append({"check": "L3公网隔离", "passed": True, "detail": "L3无法访问公网"})
            return True
        else:
            logger.info(f"  {container} 公网隔离: ✗ 仍可访问公网 ({stdout})")
            self.results.append({"check": "L3公网隔离", "passed": False, "detail": stdout or stderr})
            return False

    def _check_public_port(self, port: int) -> bool:
        """验证 L1 公网端口可访问"""
        logger.info(f"  验证 L1 公网端口 {port} 可访问...")

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex(('127.0.0.1', port))
            sock.close()

            if result == 0:
                logger.info(f"  L1 端口 {port}: ✓ 可访问")
                self.results.append({"check": f"L1公网端口-{port}", "passed": True, "detail": "端口开放"})
                return True
            else:
                logger.info(f"  L1 端口 {port}: ✗ 不可访问 (error={result})")
                self.results.append({"check": f"L1公网端口-{port}", "passed": False, "detail": f"连接失败 error={result}"})
                return False
        except Exception as e:
            logger.info(f"  L1 端口 {port}: ✗ 检查失败 ({e})")
            self.results.append({"check": f"L1公网端口-{port}", "passed": False, "detail": str(e)})
            return False

    def _print_summary(self):
        """输出验证汇总"""
        logger.info("")
        logger.info("=" * 60)
        logger.info("连通性验证汇总")
        logger.info("=" * 60)

        passed = sum(1 for r in self.results if r["passed"])
        total = len(self.results)

        for r in self.results:
            status = "✓ PASS" if r["passed"] else "✗ FAIL"
            logger.info(f"  {status} | {r['check']}")
            if not r["passed"] and r.get("detail"):
                logger.info(f"         详情: {r['detail'][:100]}")

        logger.info("-" * 60)
        logger.info(f"  通过: {passed}/{total}")
        if passed == total:
            logger.info("  ✓ 所有验证项通过，三层防护架构运行正常")
        else:
            logger.info(f"  ✗ 有 {total - passed} 项验证未通过，请检查")
        logger.info("=" * 60)


# ============================================================================
# 主函数
# ============================================================================
def main():
    """主入口"""
    if len(sys.argv) < 3:
        print("用法: python compose_generator.py <配置文件目录> <输出路径> [--validate]")
        print("")
        print("参数:")
        print("  配置文件目录  - 代码解析引擎输出的配置目录（包含 deploy-params.json 等）")
        print("  输出路径      - 生成的 docker-compose.yml 文件路径")
        print("  --validate    - 生成后自动启动并验证连通性（可选）")
        print("")
        print("示例:")
        print("  python compose_generator.py ./output ./docker-compose.yml")
        print("  python compose_generator.py ./output ./docker-compose.yml --validate")
        sys.exit(1)

    config_dir = sys.argv[1]
    output_path = sys.argv[2]
    do_validate = "--validate" in sys.argv

    # 检查配置目录
    if not os.path.isdir(config_dir):
        logger.error(f"配置目录不存在: {config_dir}")
        sys.exit(1)

    print("=" * 60)
    print("  望哨 编排生成器")
    print("=" * 60)
    print(f"  配置目录: {config_dir}")
    print(f"  输出路径: {output_path}")
    print(f"  自动验证: {'是' if do_validate else '否'}")
    print("=" * 60)
    print("")

    # 加载配置
    loader = ConfigLoader(config_dir)
    loader.load()

    # 生成 compose
    generator = ComposeGenerator(loader, output_path)
    generator.generate()

    # 写入文件（使用内置 YAML 序列化器，避免第三方依赖）
    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("# ============================================================\n")
        f.write("# 望哨 三层安全防护架构 - Docker Compose 编排文件\n")
        f.write("# ============================================================\n")
        f.write(f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# Compose 版本: {COMPOSE_VERSION}\n")
        f.write("#\n")
        f.write("# 网络架构:\n")
        f.write("#   blueshield-front  - 公网接入网络（仅L1连接，映射80/443）\n")
        f.write("#   blueshield-middle - L1↔L2 内部网络（隔离公网）\n")
        f.write("#   blueshield-back   - L2↔L3 内部网络（严格隔离，禁止公网）\n")
        f.write("#\n")
        f.write("# 启动顺序: L3(数据禁区) → L2(业务沙箱) → L1(WAF网关)\n")
        f.write("# 重启策略: always（异常自动重启）\n")
        f.write("# 日志策略: json-file, 单文件100MB, 保留5个, 压缩\n")
        f.write("# ============================================================\n\n")
        f.write(SimpleYamlDumper.dump(generator.compose))
        f.write("\n")

    logger.info(f"编排文件已生成: {output_path}")

    # 验证 YAML 语法
    try:
        import yaml
        with open(output_path, 'r', encoding='utf-8') as f:
            yaml.safe_load(f)
        logger.info("YAML 语法验证: ✓ 通过")
    except ImportError:
        logger.info("YAML 语法验证: ⚠ 未安装 PyYAML，跳过语法验证")
    except Exception as e:
        logger.error(f"YAML 语法验证: ✗ 失败 - {e}")
        sys.exit(1)

    print("")
    print("=" * 60)
    print("  编排生成完成")
    print("=" * 60)
    print(f"  输出文件: {output_path}")
    print("")
    print("  启动命令:")
    print(f"    docker-compose -f {output_path} up -d")
    print("")
    print("  查看状态:")
    print("    docker-compose -f {output_path} ps")
    print("")
    print("  查看日志:")
    print("    docker-compose -f {output_path} logs -f")
    print("")
    print("  停止服务:")
    print("    docker-compose -f {output_path} down")
    print("=" * 60)

    # 自动验证
    if do_validate:
        print("")
        logger.info("启动服务并执行连通性验证...")

        # 启动服务
        code, stdout, stderr = subprocess.run(
            ["docker-compose", "-f", str(output_path), "up", "-d"],
            capture_output=True, text=True
        )

        if code != 0:
            logger.error(f"服务启动失败: {stderr}")
            sys.exit(1)

        logger.info("服务已启动，等待健康检查就绪（最长180秒）...")

        # 等待健康检查
        max_wait = 180
        waited = 0
        all_healthy = False

        while waited < max_wait:
            time.sleep(10)
            waited += 10

            # 检查所有容器健康状态
            healthy_count = 0
            for container in ["blueshield-l1", "blueshield-l2", "blueshield-l3"]:
                code, stdout, _ = subprocess.run(
                    ["docker", "inspect", "-f",
                     "{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}",
                     container],
                    capture_output=True, text=True
                )
                if stdout.strip() == "healthy":
                    healthy_count += 1

            logger.info(f"  已等待 {waited}s, 健康容器: {healthy_count}/3")

            if healthy_count == 3:
                all_healthy = True
                break

        if not all_healthy:
            logger.warning("部分容器健康检查未通过，继续验证...")

        # 执行连通性验证
        validator = ConnectivityValidator(output_path)
        passed = validator.validate()

        if passed:
            logger.info("✓ 所有连通性验证通过")
        else:
            logger.warning("✗ 部分连通性验证未通过，请检查上述详情")

    sys.exit(0)


if __name__ == "__main__":
    main()
