"""Windows 一键打开入口。默认本机实采，也可连接已启动的 Kali 服务。"""

import ipaddress
import json
import os
import socket
import sys
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
HOME = SRC / "runtime" / "windows"
ACTIVE = HOME / "port.txt"


def kali():
    cfg = HERE / "Kali地址.txt"
    if not cfg.exists():
        return None
    lines = [
        s.strip()
        for s in cfg.read_text(encoding="utf-8-sig").splitlines()
        if s.strip() and not s.strip().startswith("#")
    ]
    if not lines:
        return None
    if len(lines) != 1:
        raise ValueError("Kali地址.txt 中只保留一行地址。")
    url = urlsplit(lines[0] if "://" in lines[0] else "http://" + lines[0])
    host = ipaddress.IPv4Address(url.hostname or "")
    private = any(
        host in ipaddress.ip_network(net)
        for net in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")
    )
    if (
        not private
        or url.scheme != "http"
        or url.username is not None
        or url.path not in ("", "/", "/screen")
        or url.query
        or url.fragment
    ):
        raise ValueError("请填写仅主机网络内的 Kali 地址，例如 http://<虚拟机私有地址>:8080")
    port = url.port if url.port is not None else 8080
    if not 1024 <= port <= 65535:
        raise ValueError("请检查 Kali 服务端口。")
    conn = HTTPConnection(str(host), port, timeout=4)
    try:
        conn.request("GET", "/api/health")
        resp = conn.getresponse()
        result = json.loads(resp.read(65536))
        if (
            resp.status != 200
            or result.get("app") != "sentinel"
            or result.get("mode") != "live"
            or not result.get("ok")
        ):
            raise ValueError("对方没有返回哨兵的健康检查结果。")
    except (OSError, ValueError, AttributeError) as err:
        raise RuntimeError(
            "无法连接配置的 Kali 服务。请检查仅主机网络、地址及服务状态。"
            "如需 Windows 本机实采，请注释或移除地址行。"
        ) from err
    finally:
        conn.close()
    return f"http://{host}:{port}/screen"


def available_port():
    # 保留同一项目正在使用的端口。其他应用占用 8080 时由系统另选空闲端口。
    if ACTIVE.exists():
        port = int(ACTIVE.read_text(encoding="ascii"))
        if (HOME / f"service-{port}.pid").exists():
            return port
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", 8080))
        except OSError:
            sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def local(stop=False):
    if stop and not ACTIVE.exists():
        print("本项目没有启动 Windows 本机服务。")
        return
    HOME.mkdir(parents=True, exist_ok=True)
    port = int(ACTIVE.read_text(encoding="ascii")) if stop else available_port()
    if not 1024 <= port <= 65535:
        raise ValueError("本机端口记录错误。")
    os.environ.update(
        SENTINEL_HOME=str(HOME),
        BIND="127.0.0.1",
        PORT=str(port),
        MODE="live",
        SENTINEL_WINDOWS="1",
        ENGINE="stdlib",
        NO_PROXY="127.0.0.1",
    )
    os.environ.pop("SENTINEL_DSN", None)
    for key in ("WEB_LOG", "SITE_BIND", "SITE_PORT"):
        os.environ.pop(key, None)
    cfg = HERE / "采集配置.txt"
    if not stop and cfg.exists():
        for line in cfg.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep or key.strip() not in ("WEB_LOG", "SITE_BIND", "SITE_PORT"):
                raise ValueError("请检查采集配置.txt")
            if value.strip():
                os.environ[key.strip()] = value.strip()
    sys.path.insert(0, str(SRC))
    import server

    if stop:
        server.main("stop")
        ACTIVE.unlink(missing_ok=True)
        return
    server.main("start")
    ACTIVE.write_text(str(port), encoding="ascii")
    site = server.check().get("channels", {}).get("http", {})
    if site.get("url"):
        print("Windows 资料站", site.get("local_url") or site["url"])
        if site.get("nat_url"):
            print("Kali 资料站", site["nat_url"])
    return server.URL + "/screen"


def main(action):
    if action == "preview":
        sys.path.insert(0, str(SRC))
        import preview

        preview.main(["--open", "--port", "0"])
        return
    if action == "stop":
        local(True)
        return
    if action not in ("open", "check"):
        raise ValueError("未知操作。")
    url = kali() or local()
    print("大屏", url, flush=True)
    if action == "open":
        try:
            os.startfile(url)
        except OSError as exc:
            raise RuntimeError(f"浏览器无法打开，请将 {url} 复制到浏览器地址栏。") from exc


if __name__ == "__main__":
    try:
        main(sys.argv[1] if len(sys.argv) > 1 else "open")
    except Exception as exc:
        sys.exit(f"启动器提示：{exc}")
