# Changelog

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [2.0.0] - 2026-12-01

### 定位变化

从「Web 安全教学靶场 + Flask 加固小工具」升级为
「面向中小企业的低成本 Web 安全一体化方案」。
核心防护能力全部复用成熟开源组件，望哨只做集成封装与工程化。

### 新增

**多技术栈加固**
- 支持 Spring Boot（Filter + 自动配置 + `AutoConfiguration.imports`）
- 支持 Node.js Express / Koa（CJS 与 ESM）
- 支持 PHP Laravel（`bootstrap/app.php` 与 `Kernel.php` 双路径）与 ThinkPHP
- 支持 Go Gin / Echo
- 技术栈自动识别，5 栈夹具端到端验证通过

**前端加固**
- 识别 Vue / React / Angular 与 Vite / Webpack
- 生成对应构建插件，构建期注入 CSP
- 新增 `v-html`、`dangerouslySetInnerHTML`、`bypassSecurityTrust*` 检测
- 新增 SRI 缺失检测

**防护深度**
- 集成 Semgrep（可切换 OWASP 规则集），未安装时回退内置规则
- 集成 Nuclei 做加固后验证，输出对比结果
- WAF 升级为 OWASP Coraza，新增框架专用规则（Actuator、ThinkPHP RCE）
- 新增 `protection/L1/coraza/` 配置与接入文档
- 新增 `protection/L2/openrasp/` 配置与接入文档

**工程化**
- 移除全部默认演示口令，改用 `${VAR:?}` 强制校验
- 新增 `deploy/docker-compose.yml`（单机）与 `docker-compose.ha.yml`（双 WAF + 双应用）
- 新增 Helm Chart（WAF + 应用双层）
- 新增 Prometheus + Grafana 配置与看板
- 新增 GitHub Action / GitLab CI / Jenkins 模板
- 新增 WordPress / Discuz / FastAdmin 三套预置虚拟补丁

**产品形态**
- CLI 新增 `--stack` / `--verify-url` / `--semgrep-registry` / `--no-semgrep` / `--list-stacks`
- Web 版新增技术栈选择、验证地址、Semgrep 开关
- 报告新增技术栈、前端识别、Semgrep、Nuclei 四块信息

**文档**
- 新增 `docs/架构.md`、`docs/快速开始.md`、`docs/升级说明-1.0到2.0.md`
- 新增 `docs/功能矩阵.md`，明确区分「已验证 / 需接入 / 路线图」
- 新增 `docs/合规映射.md`

### 变更

- Python 包名由 `hardener` 改为 `sentinel`
- `report.json` 增加 `stack` / `frontend` / `semgrep` / `nuclei` 字段
- L1 默认引擎由 OpenResty + ModSecurity 改为 Coraza（原实现保留在 `protection/L1/`）

### 修复

发布前全量检验（134 项自动化检查）发现并修复：

- **致命**：`run_semgrep()` 缺少 `enabled` 参数，任何后端加固都会 `TypeError` 崩溃
- **高危**：Semgrep 统计字段与引擎/报告口径不一致，报告恒显示“未启用”
- **高危**：Spring `AutoConfiguration.imports` 写错到 `src/main/java/META-INF`，自动配置不生效
- **高危**：Flask 入口在子目录时中间件导入失败，防护静默失效
- **高危（安全）**：ZIP 解压前缀校验可被 `../` 绕过（Zip Slip）
- 上传临时文件并发覆盖、PHP 超全局变量正则失效、WAF 误拦 `.php` 与 `PUT/DELETE`
- `--stack generic` 不生效、畸形 `package.json` 导致崩溃、前端死循环与冗余表达式
- 修复上传目录时 `PermissionError: [Errno 13]`（目录未走 `copy_tree`）
- 修复 Caddyfile 花括号与 `str.format` 冲突（统一改用占位符替换）

完整记录见 `docs/质量检验报告.md`。

### 已知限制

- Semgrep / Nuclei 未随包分发，需自行安装
- OpenRASP 仅提供配置，agent 需自行下载
- ELK 攻击溯源、多租户、态势大屏未实现
- Helm Chart 未在真实集群验证
- macOS / Linux 无打包脚本

## [1.0.0] - 2026-11

### 新增
- Flask 项目自动加固（安全头、限流、请求体限制、安全 Cookie）
- 三层纵深防护：OpenResty WAF、应用沙箱、ProxySQL 数据层
- Windows 桌面工具（pywebview + PyInstaller）
- HTML 加固报告
- Docker Compose 单机部署
