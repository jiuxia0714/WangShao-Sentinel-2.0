# L1 · OWASP Coraza WAF（生产推荐）

Coraza 是 Go 实现的 ModSecurity 兼容引擎，性能与并发能力优于 v3 的 nginx 连接器，
适合作为 2.0 的默认 WAF 数据面。

## 单节点

```bash
docker run -d --name wangsao-waf \
  -p 80:80 \
  -e WANGSAO_UPSTREAM=app:8000 \
  -v $(pwd)/Caddyfile:/etc/caddy/Caddyfile:ro \
  -v ../conf/wangsao_coraza.conf:/etc/coraza/wangsao_coraza.conf:ro \
  -v ./crs:/etc/coraza/crs:ro \
  ghcr.io/corazawaf/coraza-caddy:latest
```

## 集群

多个 WAF 节点共享同一份规则文件（ConfigMap / 挂载卷 / GitOps 同步），
前置四层负载均衡；节点无状态，可水平扩容。示例见 `deploy/docker-compose.ha.yml`。

## 规则来源

- `wangsao_coraza.conf`：望哨虚拟补丁（随加固结果生成，也可使用本目录的模板）；
- OWASP CRS：把官方 `crs-setup.conf` 与 `rules/` 放入 `/etc/coraza/crs/` 即可。
