# 业务代码放这里

`deploy/docker-compose.yml` 默认把本目录挂到 L2 容器的 `/app`（只读）。

两种用法：

1. **直接把项目复制进来**（最简单）
   ```bash
   cp -r /path/to/your-app/* deploy/app/
   ```

2. **改挂载路径**（推荐，源码目录不动）
   在 `deploy/.env` 中设置：
   ```
   APP_PATH=/absolute/path/to/your-app
   ```

同时确认 `APP_START_CMD` 与项目实际启动命令一致，例如：

```
APP_START_CMD=gunicorn -b 0.0.0.0:8000 app:app
```

> 本目录不要提交业务代码到望哨仓库。
