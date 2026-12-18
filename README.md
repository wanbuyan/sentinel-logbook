<div align="center">

# 哨兵 · Sentinel Logbook

**本地日志监测与告警回放**

从一条告警，查到触发它的每一条记录。

[![Tests](https://github.com/wanbuyan/sentinel-logbook/actions/workflows/tests.yml/badge.svg)](https://github.com/wanbuyan/sentinel-logbook/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![SQLite](https://img.shields.io/badge/SQLite-3.35%2B-076678)

[下载 Windows 免安装版](https://github.com/wanbuyan/sentinel-logbook/releases/latest/download/sentinel-logbook-windows-x64.zip) · [源码预览](#从源码预览) · [规则与架构](docs/design.md) · [隐私说明](SECURITY.md)

![哨兵大屏展示过去 24 小时的日志趋势、来源分布、最近活动与处置进度，画面使用合成记录](docs/images/wall.png)

</div>

哨兵是我为本机日志分析和隔离实验环境编写的个人项目。它把 Windows 事件、TCP 连接快照和网站访问记录放进同一个时间视图。也可以在 Linux 上直接读取 Nginx 和系统认证日志。默认使用 Python 标准库和 SQLite，前端无需构建。

*Local log monitoring and alert replay for Windows and Linux. Explore synthetic events first, then connect your own logs. The default setup uses only Python and SQLite.*

## 第一次打开

**Windows 10 / 11 x64**　下载[免安装包及校验文件](https://github.com/wanbuyan/sentinel-logbook/releases/latest)，完整解压后双击 **预览哨兵.cmd**。浏览器会打开临时控制台。想接入本机数据时，再运行 **启动哨兵.cmd**。后台采集需要用 **停止哨兵.cmd** 结束。[Windows 使用说明](docs/windows.md)

### 从源码预览

需要 Python 3.10+，自带的 SQLite 版本需为 3.35+。Linux 可将命令中的 `python` 换成 `python3`。

```sh
git clone https://github.com/wanbuyan/sentinel-logbook.git
cd sentinel-logbook
python -B preview.py
```

打开 [控制台](http://127.0.0.1:8765/) 或 [可视化大屏](http://127.0.0.1:8765/screen)。端口冲突时可加 `--port 8766`。预览只生成示例记录，不读取本机日志。按 Ctrl+C 退出后清理临时库。

## 一次告警的来龙去脉

在控制台把「最新活动」切换为「告警动态」，打开第一条「短时多次返回 404」。同一个来源在八秒内请求了三次旧讲义，触发了默认的 60 秒窗口规则。详情页保留了这三条记录，方便核对时间、路径和来源。

| 控制台 | 告警详情 |
| --- | --- |
| [![按时间范围查看告警趋势和动态](docs/images/console.png)](docs/images/console.png) | [![查看单条告警的规则依据和处置记录](docs/images/evidence.png)](docs/images/evidence.png) |
| 调整时间范围，检索事件，导出告警 CSV | 查看命中条件、关联日志，补充备注并更新状态 |

在大屏选择「历史回放」，拖动时间轴查看当天的活动如何累积。回放使用事件时间，处理状态显示当前结果。下图及上方截图都来自合成示例。

![历史回放中的时间轴和统计视图](docs/images/history.png)

## 接入自己的日志

| 运行方式 | 采集范围 | 入口 |
| --- | --- | --- |
| Windows 本机 | TCP 连接快照、系统与应用事件、可读取的成功登录事件、内置资料站请求 | `python windows/launch.py open` |
| Windows 外部访问日志 | 保留主机采集，用 Nginx combined 文件替换内置资料站 | [配置 WEB_LOG](windows/采集配置.example.txt) |
| Linux | Nginx combined 与认证日志，支持读取 journal | [Linux 部署](docs/linux.md) |

Windows 实采默认提供一个独立的[课程资料站](docs/images/portal.png)，可以浏览、搜索、收藏和下载讲义。控制台可追踪业务请求，并对该站的来源 IPv4 做临时访问限制。限制只作用于内置资料站。要停止通过 Windows 启动器开启的本机服务，运行 `python windows/launch.py stop`。

> [!IMPORTANT]
> 管理界面没有登录保护，默认只在本机开放。请勿将管理端口直接暴露到公网。资料站采用 HTTP，请使用练习账号。连接快照可能漏掉短连接，告警也需要结合原始记录判断。[数据留存与限制](SECURITY.md)

## 项目结构与验证

| 路径 | 职责 |
| --- | --- |
| [collector/](collector/) | Windows 快照、增量日志读取与请求特征分类 |
| [backend/](backend/) | 事务存储、时间窗口规则、关联证据、处置记录 |
| [frontend/](frontend/) | 控制台、大屏和回放交互 |
| [site/](site/) | 独立课程资料站 |
| [windows/](windows/) · [deploy/](deploy/) | 启动器、配置示例与免安装包构建 |
| [tests/](tests/) | 临时数据库、回环 HTTP 和日志样本测试 |

```sh
python -B -m unittest discover -s tests -v
```

测试覆盖窗口边界、规则变更、日志轮换、告警证据、处置到期与预览隔离。[查看构建步骤](docs/build.md) · [报告运行问题](https://github.com/wanbuyan/sentinel-logbook/issues/new/choose)

## 使用许可

项目源码公开展示，暂未授予开源许可。第三方组件沿用各自的许可条款。
