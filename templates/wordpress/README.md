# WordPress 预置加固模板

## 适用版本
WordPress 5.x / 6.x，Apache 或 Nginx 前置均可（规则作用于 WAF 层，与 Web 服务器无关）。

## 规则覆盖
| 编号 | 防护点 | 说明 |
|---|---|---|
| 210001 | xmlrpc.php | 暴力破解、pingback 放大 |
| 210002 | 敏感文件 | wp-config、.env、备份文件 |
| 210003 | 上传目录执行 | 一句话木马落点 |
| 210004 | 主题/插件编辑器 | 后台提权跳板 |
| 210005 | 用户枚举 | ?author=、REST users |
| 210006 | 重复安装 | install.php |
| 210007 | 插件漏洞利用 | admin-ajax 高危 action |

## 部署

### 方式一：Coraza / Caddy
把 `waf.conf` 放到 `/etc/coraza/rules/wordpress.conf`，在 `wangsao_coraza.conf` 末尾加：

```
Include /etc/coraza/rules/wordpress.conf
```

### 方式二：ModSecurity + Nginx
```nginx
modsecurity_rules_file /etc/nginx/modsec/wangsao_coraza.conf;
```
并在该文件中 Include 本规则。

## 配套的应用侧加固（可选）
- `wp-config.php` 设置 `DISALLOW_FILE_EDIT = true`；
- 关闭 `WP_DEBUG`，删除 `readme.html`、`license.txt`；
- 后台登录启用双因素，限制 `/wp-admin` 来源 IP；
- 数据库账号仅授予业务库的 SELECT/INSERT/UPDATE/DELETE，禁止 DROP/ALTER。

## 注意
规则 210005 会拦截 `?author=1` 这类请求，若站点使用作者归档页，请按实际 URL 形态调整。
