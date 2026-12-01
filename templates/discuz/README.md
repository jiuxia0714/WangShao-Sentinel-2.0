# Discuz! 预置加固模板

## 规则覆盖
| 编号 | 防护点 |
|---|---|
| 211001 | config / data / source 等程序目录 |
| 211002 | 附件、头像目录脚本执行 |
| 211003 | install / tools.php / utility |
| 211004 | uc_server 接口利用 |
| 211005 | SQL 注入与文件写入 |
| 211006 | 后台 IP 白名单（默认注释，按需启用） |

## 部署
把 `waf.conf` 放入 Coraza 规则目录并 Include，或在 Nginx + ModSecurity 中引用。

## 应用侧配套
- 删除 `install/` 目录，重命名 `admin.php`；
- `config/config_global.php` 中数据库账号使用最小权限；
- 关闭 `dz_newthread` 等不必要插件，插件目录单独限制执行；
- `data/` 目录禁止 PHP 解析（Nginx `location ^~ /data/ { deny all; }`）。

## 注意
规则 211002 依赖附件目录位于 `data/attachment`；若站点自定义了附件路径，请同步修改正则。
