# FastAdmin / ThinkPHP 预置加固模板

## 规则覆盖
| 编号 | 防护点 |
|---|---|
| 212001 | application / runtime / vendor / extend 目录 |
| 212002 | uploads 目录脚本执行 |
| 212003 | ThinkPHP 反射调用 RCE |
| 212004 | 危险函数参数 |
| 212005 | 模板 / 缓存写入 |
| 212006 | .env、composer、.git |
| 212007 | 后台入口 IP 白名单（默认注释） |

## 部署
把 `waf.conf` 放入 Coraza 规则目录并 Include；或 Nginx + ModSecurity 引用。

## 应用侧配套
- `APP_DEBUG = false`、`APP_TRACE = false`，上线前删除 `runtime/` 缓存；
- 后台入口文件重命名为随机字符串（FastAdmin 安装时已要求）；
- `application/config.php` 中关闭 `url_common_param` 等不必要动态参数；
- 数据库账号仅授予业务库权限，禁用 `FILE` 权限；
- PHP 配置 `disable_functions = system,exec,shell_exec,passthru,popen,proc_open`。

## 注意
212003 的正则同时匹配 URL 与参数，可能对含 `\think\` 字样的正常内容误报，
上线前请先用观察模式（`SecRuleEngine DetectionOnly`）跑一天再切拦截。
