# CRS 规则目录

当前只放了 `00-wangsao-baseline.conf`，是官方 OWASP CRS 的**极简替代品**，
用于保证 `docker compose up` 开箱可启动，不代表完整防护能力。

## 换成官方 CRS

```bash
cd deploy/crs
rm -f rules/00-wangsao-baseline.conf
git clone --depth 1 https://github.com/coreruleset/coreruleset /tmp/crs
cp /tmp/crs/crs-setup.conf .
cp -r /tmp/crs/rules/* rules/
```

然后重启 WAF：

```bash
docker compose restart waf
```

## 版本建议

- CRS 4.x 需要 Coraza 1.0+；
- 升级 CRS 后先看 `docker compose logs waf`，确认没有规则加载错误；
- 误报较多时，把 `SecRuleEngine` 临时改为 `DetectionOnly` 观察一天。
