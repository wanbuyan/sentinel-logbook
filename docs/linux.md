# Linux 日志接入

先确认终端中的 `python3` 指向 Python 3.10+，并检查 SQLite 版本是否达到 3.35。

```sh
python3 -c "import sqlite3; print(sqlite3.sqlite_version)"
cp -n local.env.example local.env
sh check.sh
sh start.sh
```

打开 [控制台](http://127.0.0.1:8080/) 与 [大屏](http://127.0.0.1:8080/screen)。停止服务请运行 `sh stop.sh`。如果调整端口，请先使用旧配置停止服务。脚本会读取 `local.env` 中的 shell 赋值，只加载自己确认过的配置文件。

| 变量 | 默认值或用途 |
| --- | --- |
| BIND / PORT | 127.0.0.1 / 8080，管理端没有用户认证 |
| WEB_LOG | /var/log/nginx/access.log，格式为 combined |
| AUTH_LOG | 优先 /var/log/auth.log，文件不存在时尝试 journal |
| SENTINEL_HOME | 存储目录，默认是项目下的 runtime |
| MODE | 仅支持 live，预览使用独立的 preview.py |

默认没有内置资料站。使用 [Nginx 示例](../deploy/nginx.conf) 时，将 WEB_LOG 调整为 `/var/log/nginx/sentinel-access.log`。按实际环境授予必要的日志读取权限。服务启动成功不代表日志全部可读，逐项查看「数据源管理」或 `/api/health` 的 sources。

默认使用标准库 HTTP 服务和 SQLite。项目另附 [可选依赖](../deploy/requirements.txt)，支持尝试 ENGINE=fastapi 或为 Linux 配置 SENTINEL_DSN 连接独立 PostgreSQL 库。可选组合未纳入默认回归测试。不要提交实际数据库地址或账号。
