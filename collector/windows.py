"""Windows 上被动读取本机事件和已有 TCP 连接，不生成流量。"""

import datetime as dt
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer
from pathlib import Path

from collector.reader import checkpoint, clean, read_batch

BIN = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
LABELS = {
    "tcp": "TCP 连接",
    "http": "网站请求",
    "System": "系统日志",
    "Application": "应用日志",
    "Security": "Windows 登录成功记录",
}


def run(tool, *args):
    result = subprocess.run(
        [str(BIN / tool), *args],
        capture_output=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        timeout=8,
    )
    if result.returncode:
        if result.returncode == 5 or "denied" in result.stderr.decode("utf-16", "ignore").lower():
            raise PermissionError()
        raise OSError("command failed")
    return result.stdout


def vmnet8_interface(output):
    # Windows ipconfig 的字段名随系统语言变化，VMnet8 与 IPv4 标记不变。
    inside = False
    ipv4 = None
    for line in output.decode("ascii", "replace").splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            inside = re.search(r"\bVMnet8\s*:\s*$", line, re.I) is not None
            ipv4 = None
            continue
        if not inside or ":" not in line:
            continue
        key, value = line.split(":", 1)
        m = re.match(r"\s*(\d{1,3}(?:\.\d{1,3}){3})(?![.\d])", value)
        if not m:
            continue
        if "IPV4" in key.upper():
            ipv4 = m[1]
        elif ipv4:
            try:
                iface = ipaddress.IPv4Interface(ipv4 + "/" + m[1])
                if iface.network.prefixlen >= 8 and any(
                    iface.network.subnet_of(ipaddress.ip_network(net))
                    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
                ):
                    return iface
            except ValueError:
                pass
            ipv4 = None
    return None


def address(value):
    ip = ipaddress.ip_address(value.split("%")[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def tcp_rows(raw):
    """只记录已建立连接。对端不是入站来源，不用端口猜测方向。"""
    for line in raw.decode("ascii", "ignore").splitlines():
        cells = line.split()
        if len(cells) != 5 or cells[0] != "TCP" or cells[3] != "ESTABLISHED":
            continue
        try:
            local, port = cells[1].rsplit(":", 1)
            remote, dest = cells[2].rsplit(":", 1)
            ip = address(remote.strip("[]"))
            if ip.is_loopback or ip.is_unspecified:
                continue
            yield str(ip), int(port), int(dest), int(cells[4])
        except ValueError:
            continue


def windows_events(channel, cursor):
    cond = "TimeCreated[timediff(@SystemTime) <= 86400000]"
    if channel == "Security":
        cond += " and EventID=4624"
    if cursor:
        cond += " and EventRecordID > " + str(cursor)
    result = run(
        "wevtutil.exe",
        "qe",
        channel,
        "/q:*[System[" + cond + "]]",
        "/rd:" + ("false" if cursor else "true"),
        "/c:300",
        "/f:xml",
        "/e:Events",
        "/uni:true",
    )
    if not result:
        return []
    xml = ET.fromstring(result.decode("utf-16"))
    xml_items = []
    for item in xml:
        system = item.find("{*}System")
        if system is None:
            continue
        rid = int(system.findtext("{*}EventRecordID"))
        when = system.find("{*}TimeCreated").get("SystemTime")
        ts = int(dt.datetime.fromisoformat(when[:19] + "+00:00").timestamp())
        code = int(system.findtext("{*}EventID"))
        if channel == "Security" and code != 4624:
            continue
        level = int(system.findtext("{*}Level", "4"))
        provider = clean(system.find("{*}Provider").get("Name", ""))[:110]
        # 不存储完整 Windows 消息、账号、命令行或其他事件载荷。
        severity = {1: "严重", 2: "错误", 3: "警告", 4: "信息"}.get(level, "记录")
        origin, kind = "本机", 3 if level in (1, 2) else -1
        title = f"{severity} · {provider} · {code}"
        extra = ""
        if channel == "Security":
            fields = {
                x.get("Name"): x.text
                for x in item.findall("./{*}EventData/{*}Data")
                if x.get("Name") in ("IpAddress", "LogonType")
            }
            try:
                ip = address(fields.get("IpAddress") or "")
                if not ip.is_unspecified:
                    origin = str(ip)
            except ValueError:
                pass
            kind = -1
            title = "Windows 登录成功"
            extra = f" 登录类型={fields.get('LogonType', '-')} 地址={origin}"
        summary = f"{channel} 记录号={rid} 事件ID={code} 提供程序={provider} 时间={when} {severity}{extra}"
        xml_items.append((rid, (ts, 1, origin, kind, title, summary)))
    return sorted(xml_items)


class Collector:
    def __init__(self, store):
        self.store = store
        self.seen = None
        self.due = {}
        self.file = os.getenv("WEB_LOG", "").strip()
        self.listeners = []
        for k, label in LABELS.items():
            store.channels[k] = dict(label=label, state="等待首次读取", checked=None)
        if self.file:
            store.channels["http"]["label"] = "Nginx 访问文件"
        else:
            self.start_site()

    def state(self, channel, msg="可读取", **extra):
        with self.store.lock:
            self.store.channels[channel].update(state=msg, checked=int(time.time()), **extra)

    def start_site(self):
        store = self.store
        from backend.portal import create_handler

        selected = os.getenv("SITE_BIND", "127.0.0.1")
        automatic = selected.lower() == "vmnet8"
        iface = None
        if automatic:
            try:
                iface = vmnet8_interface(run("ipconfig.exe"))
            except (OSError, subprocess.SubprocessError):
                pass
            bind = str(iface.ip) if iface else "127.0.0.1"
        else:
            bind = str(ipaddress.IPv4Address(selected))
        port = int(os.getenv("SITE_PORT", "8081"))
        access = "VMnet8" if iface else "本机" if bind == "127.0.0.1" else "指定网卡"
        if bind != "127.0.0.1" and not any(
            ipaddress.ip_address(bind) in ipaddress.ip_network(n)
            for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("只支持本机或隔离内网地址")
        if port and not 1024 <= port <= 65535:
            raise ValueError("站点端口错误")

        class SiteServer(ThreadingHTTPServer):
            # Windows 的 SO_REUSEADDR 可能使两个实例共享同一地址，导致日志进入错误的库。
            allow_reuse_address = False
            allow_reuse_port = False

            def server_bind(self):
                if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

            def verify_request(self, request, client_address):
                if self.server_address[0] == "127.0.0.1":
                    return address(client_address[0]).is_loopback
                return iface is None or address(client_address[0]) in iface.network

        Site = create_handler(store)

        # 分别绑定两个明确的地址，共享页面和日志库，不监听其他网卡。
        def listen(host, preferred, fallback):
            if host == "127.0.0.1" and preferred == int(os.getenv("PORT", "8080")):
                preferred = 0
            for target in [preferred, 0] if fallback and preferred else [preferred]:
                try:
                    listener = SiteServer((host, target), Site)
                except OSError:
                    continue
                self.listeners.append(listener)
                threading.Thread(target=listener.serve_forever, daemon=True).start()
                return f"http://{host}:{listener.server_port}/"
            return None

        primary = listen(bind, port, True)
        local = primary if bind == "127.0.0.1" else listen("127.0.0.1", port, True)
        if not primary and not local:
            self.state("http", "站点监听失败，请检查本机地址和端口")
            return
        self.state(
            "http",
            url=primary or local,
            local_url=local,
            nat_url=primary if iface else None,
            access=access if primary else "本机",
        )

    def connections(self):
        current = set()
        for proto in ("TCP", "TCPv6"):
            current.update(tcp_rows(run("netstat.exe", "-ano", "-p", proto)))
        now = int(time.time())
        with self.store.tx() as db:
            if self.seen is None:
                self.seen = {
                    tuple(row)
                    for row in db.execute("SELECT ip,localport,remoteport,pid FROM current_tcp")
                }
            if current != self.seen:
                db.execute("DELETE FROM current_tcp")
                db.executemany("INSERT INTO current_tcp VALUES(?,?,?,?)", sorted(current))
                for ip, local, remote, pid in sorted(current - self.seen):
                    row = (
                        now,
                        0,
                        ip,
                        -1,
                        f"TCP 对端 · 端口 {remote}",
                        f"TCP ESTABLISHED 对端={ip} 对端端口={remote} 本地端口={local}",
                    )
                    self.store.record(db, row, "tcp")
        self.seen = current
        self.state("tcp", active=len(current))

    def read_events(self, channel):
        key = "windows:" + channel
        with self.store.tx() as db:
            row = db.execute("SELECT offsets FROM positions WHERE name=?", (key,)).fetchone()
        cursor = int(row[0]) if row else 0
        items = windows_events(channel, cursor)
        if items:
            with self.store.tx() as db:
                for rid, record in items:
                    self.store.record(db, record, channel)
                checkpoint(db, key, channel, items[-1][0])
        self.state(channel)

    def poll(self):
        for channel in LABELS:
            if self.due.get(channel, 0) > time.monotonic():
                continue
            delay = 3 if channel == "tcp" else 1 if channel == "http" else 12
            try:
                if channel == "tcp":
                    self.connections()
                elif channel == "http":
                    if self.file:
                        with self.store.tx() as db:
                            read_batch(db, 0, self.file, lambda *r: self.store.add(db, *r))
                        self.state(channel)
                else:
                    self.read_events(channel)
            except PermissionError:
                delay = 60
                self.state(channel, "权限不足")
            except FileNotFoundError:
                self.state(channel, "文件或命令不存在")
            except Exception as exc:
                self.state(channel, "读取失败 · " + type(exc).__name__)
            self.due[channel] = time.monotonic() + delay
        with self.store.lock:
            for i, keys in enumerate((("http", "tcp"), ("System", "Application", "Security"))):
                ok = sum(self.store.channels[k]["state"] == "可读取" for k in keys)
                self.store.sources[i]["state"] = (
                    "可读取" if ok == len(keys) else ("部分可读" if ok else "暂无可读来源")
                )
