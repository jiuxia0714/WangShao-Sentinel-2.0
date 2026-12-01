# 望哨 Sentinel 2.0

> 面向中小企业的低成本 Web 安全一体化方案
> 三层纵深防护 + 多技术栈自动加固，全部基于成熟开源组件集成封装。

[![version](https://img.shields.io/badge/version-2.0.0-2ea043)](CHANGELOG.md)
[![python](https://img.shields.io/badge/python-3.9%2B-3776ab)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

---

## 这是什么

望哨 Sentinel 2.0 把一个 Web 应用的安全工作拆成两半，各自用成熟工具解决：

- **上线前**：上传源码，自动识别技术栈，生成对应的安全中间件并注入项目，
  同时产出 WAF 配置、安全响应头、CSP 策略与加固报告。
- **上线后**：三层纵深防护（WAF 网关 → 应用沙箱 → 数据禁区）承接运行时攻击。

1.0 是一个只支持 Python Flask 的教学靶场 + 小工具；2.0 把加固面扩展到
Java / Node.js / PHP / Go / 现代前端，并把防护层做成可编排、可监控、可上云的生产形态。

**本项目不含自研核心防护引擎**：WAF 用 OWASP Coraza + CRS，静态扫描用 Semgrep，
验证用 Nuclei，运行时用 OpenRASP，监控用 Prometheus + Grafana，数据库代理用 ProxySQL。
望哨做的是把它们装到一起、调通、给出开箱即用的默认值。

---

## 能力清单（诚实版）

### 已实现并通过本地验证

| 能力 | 说明 | 验证方式 |
|---|---|---|
| Flask 加固 | 生成 `wangsao_security.py` 并注册到入口 | 端到端跑通 |
| Spring Boot 加固 | 生成 `SentinelSecurityFilter` + 自动配置 + `AutoConfiguration.imports` | 端到端跑通 |
| Node.js 加固 | 生成 `wangsao-sentinel.cjs`，兼容 Express / Koa，支持 CJS 与 ESM | 端到端跑通 |
| PHP 加固 | Laravel 中间件（`bootstrap/app.php` 或 `Kernel.php`）、ThinkPHP 中间件 | 端到端跑通 |
| Go 加固 | Gin / Echo 中间件，自动写入包名与 `Use()` | 端到端跑通 |
| 前端框架识别 | 读取 `package.json` 识别 Vue / React / Angular 与 Vite / Webpack | 端到端跑通 |
| CSP 自动注入 | 幂等写入 `index.html`，并生成 Vite / Webpack 插件 | 端到端跑通 |
| 前端风险检测 | 内联事件、`javascript:`、`eval`、`v-html`、`dangerouslySetInnerHTML`、SRI 缺失等 | 端到端跑通 |
| 静态扫描 | 内置多语言规则；检测到 Semgrep 时自动切换为其扫描结果 | 端到端跑通（本机未装 Semgrep，走内置规则分支） |
| 加固后验证 | 集成 Nuclei，传入 `--verify-url` 时执行 POC 扫描 | 未安装 Nuclei 时明确标注「未执行」 |
| WAF 资产 | 生成 ModSecurity 规则、Coraza 配置、Caddy / Nginx 接入示例 | 产物已生成 |
| HTML 报告 | 深色自包含报告 + `report.json` | 产物已生成 |
| CLI | `cli.py` 全参数可用 | 已跑通 |
| Web / 桌面版 | `server.py`，浏览器访问或 pywebview 窗口 | 已跑通接口 |
| 三层防护源码 | `protection/` 下 L1 / L2 / L3 / admin / scanner | 已随包提供 |
| 部署编排 | `deploy/` 单机、HA、Helm、监控、CI 模板 | 配置已提供，Helm 未在真实集群验证 |
| 建站系统模板 | WordPress / Discuz / FastAdmin 虚拟补丁 | 规则已提供 |

### 规划中 / 需自行接入（仓库只给配置与接入点）

| 能力 | 现状 |
|---|---|
| OpenRASP 运行时拦截 | 提供 `rasp.properties` 与接入文档；需自行下载官方 agent（Java / PHP） |
| ELK 攻击溯源与大屏 | 未内置；日志已标准化，可按文档接入 ELK / Loki |
| 多租户与规则灰度 | 管控中心为单租户版本，多租户在路线图中 |
| 漏洞生命周期管理 | 报告已记录问题与状态，完整工单流未实现 |
| K8s 全层高可用 | Helm Chart 提供 WAF + 应用双层；L3 主从切换需外部 Operator |
| macOS / Linux 桌面版 | 源码跨平台可运行；仅提供 Windows 打包脚本 |
| Windows / macOS 沙箱替代 | 文档给出方案，未做运行时验证 |

> 我们不把「写了配置」说成「已经上线」。上表第二块的能力，请按文档自行接入后再对外宣称。

---

## 快速开始

### 1. 直接用（Windows 免安装）

下载 Release 中的 `WangShaoSentinel.exe`，双击打开，
把前端代码、后端代码分别拖进两个上传区，选择技术栈（或留 Auto），点「开始加固」。

### 2. 命令行

```bash
pip install -r hardener/requirements.txt

python hardener/cli.py \
  --frontend ./frontend \
  --backend ./backend \
  --out ./wangsao-output \
  --stack auto
```

产物：

```
wangsao-output/
├── frontend/            # 已注入 CSP 的前端
├── backend/             # 已注入安全中间件的后端
├── wangsao_waf.conf     # ModSecurity 规则
├── wangsao_coraza.conf  # Coraza 规则
├── Caddyfile.coraza     # Caddy 接入示例
├── nginx.加固示例.conf
├── 望哨防护部署说明.md
├── 加固报告.html
├── report.json
└── wangsao-hardened.zip
```

### 3. Web 版

```bash
python hardener/server.py --web --host 0.0.0.0 --port 18765
```

浏览器打开 `http://<服务器IP>:18765`。

### 4. 查看支持的技术栈

```bash
python hardener/cli.py --list-stacks
```

---

## 三层防护怎么起

```bash
cd deploy
cp .env.example .env      # 必改：所有 CHANGE_ME
docker compose up -d
```

| 层 | 组件 | 默认端口 |
|---|---|---|
| L1 WAF | Coraza + Caddy | 80 / 443 |
| L2 沙箱 | 应用容器 + Seccomp/AppArmor | 8000（内部） |
| L3 数据 | ProxySQL + MySQL | 6033 / 6032（内部） |
| 管控中心 | Flask 控制台 | 127.0.0.1:5000 |
| 监控 | Prometheus + Grafana | 127.0.0.1:9090 / 3000 |

高可用：`docker compose -f docker-compose.ha.yml up -d`（Nginx LB + 2 WAF + 2 应用）。
K8s：`helm install wangsao ./helm/wangsao-sentinel`。

---

## 目录结构

```
wangsao-sentinel-2.0/
├── hardener/                 # 加固引擎（Python）
│   ├── sentinel/             # 核心包
│   │   ├── stacks/           # 5 个技术栈适配器
│   │   ├── frontend.py       # 前端加固与检测
│   │   ├── waf_assets.py     # WAF / 反代配置生成
│   │   ├── semgrep_scan.py   # Semgrep 集成
│   │   ├── nuclei_verify.py  # Nuclei 集成
│   │   ├── report.py         # 报告生成
│   │   └── engine.py         # 主流程
│   ├── rules/semgrep/        # 内置规则
│   ├── web/index.html        # 界面
│   ├── cli.py
│   ├── server.py
│   └── build.ps1
├── protection/               # 三层防护源码
│   ├── L1/                   # WAF（含 coraza/）
│   ├── L2/                   # 沙箱（含 openrasp/）
│   ├── L3/                   # 数据禁区
│   ├── admin/                # 管控中心
│   ├── edge-proxy/
│   └── scanner/
├── deploy/                   # 生产部署
│   ├── docker-compose.yml
│   ├── docker-compose.ha.yml
│   ├── helm/wangsao-sentinel/
│   ├── monitoring/
│   └── ci/
├── templates/                # WordPress / Discuz / FastAdmin
└── docs/
```

---

## 文档

- [快速开始](docs/快速开始.md)
- [架构说明](docs/架构.md)
- [从 1.0 升级](docs/升级说明-1.0到2.0.md)
- [功能矩阵与边界](docs/功能矩阵.md)
- [等保合规映射](docs/合规映射.md)

---

## 设计原则

1. **不重复造轮子**：核心防护能力全部来自成熟开源项目，望哨只做集成与默认值。
2. **零侵入业务代码**：加固以「叠加」方式注入，不改业务逻辑；所有注入点带标记，可幂等重跑。
3. **不宣称未验证的能力**：文档明确区分「已实现」与「需自行接入」。
4. **默认安全**：仓库不含任何默认口令；`.env.example` 全部为 `CHANGE_ME`，缺失即启动失败。

---

## 许可证

MIT，见 [LICENSE](LICENSE)。第三方组件遵循其各自许可证，见 [NOTICE](NOTICE)。
