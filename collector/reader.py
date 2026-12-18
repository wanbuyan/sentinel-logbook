"""读取网站及系统认证日志，事件时间统一到 Unix 秒。"""

import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path

WEB = re.compile(r'^(\S+)\s+.*?\[([^\]]+)\]\s+"(\S+)\s+([^ "]+)[^"]*"\s+(\d{3})\b')
ADDRESS = re.compile(r"(?:\bfrom\s+|rhost=)([0-9a-fA-F.:]+)")
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def clean(s):
    s = re.sub(
        r"(\b(?:password|token|cookie|authorization)\s*[:=]\s*)\S+", r"\1[隐藏]", s, flags=re.I
    )
    return re.sub(r'(\S+)\?[^ "\s]+', r"\1?[隐藏]", s.strip())[:1600]


def parse(src, raw, ts=None):
    raw = raw.strip()
    if src == 0:
        m = WEB.match(raw)
        if not m:
            raise ValueError("未识别的访问日志")
        ip, date, verb, path, code = m.groups()
        day, month, rest = date.split("/")
        date = f"{day}/{MONTHS.index(month) + 1:02}/{rest}"
        ts = int(dt.datetime.strptime(date, "%d/%m/%Y:%H:%M:%S %z").timestamp())
        kind = 1 if code == "404" else 2 if code.startswith("5") else -1
        title = f"{code} {verb} {path.split('?')[0][:180]}"
    else:
        if not raw:
            raise ValueError("空行")
        if ts is None:
            if raw[:3] in MONTHS:
                now = dt.datetime.now()
                date = dt.datetime.strptime(
                    f"{MONTHS.index(raw[:3]) + 1} {raw[4:15].strip()} {now.year}",
                    "%m %d %H:%M:%S %Y",
                )
                if date > now + dt.timedelta(days=1):
                    date = date.replace(year=now.year - 1)
            else:
                date = dt.datetime.fromisoformat(raw.split()[0].replace("Z", "+00:00"))
            ts = int(date.timestamp())
        m = ADDRESS.search(raw)
        ip = m.group(1) if m else "本机"
        low = raw.lower()
        if "failed password" in low or "authentication failure" in low:
            kind, title = 0, "认证失败"
        elif "not in sudoers" in low or "command not allowed" in low:
            kind, title = 3, "权限请求被拒绝"
        else:
            kind, title = -1, "其他认证记录"
    if ip != "本机":
        ip = str(ipaddress.ip_address(ip))
    return int(ts), src, ip, kind, clean(title), clean(raw)


def read_batch(conn, src, path, accept):
    """文件与偏移在同一事务提交。半行等下次，轮换后从头读新文件。"""
    name = str(Path(path).resolve())
    last = conn.execute("SELECT token,offsets FROM positions WHERE name=?", (name,)).fetchone()
    with open(name, "rb") as fp:
        stat = os.fstat(fp.fileno())
        token = f"{stat.st_dev}-{stat.st_ino}"
        if last and last[0] == token and last[1] <= stat.st_size:
            fp.seek(last[1])
        for _ in range(1000):
            start = fp.tell()
            line = fp.readline(65537)
            if not line.endswith(b"\n"):
                if len(line) > 65536:
                    while line and not line.endswith(b"\n"):
                        line = fp.readline(65537)
                    accept(src, "")
                    continue
                fp.seek(start)
                break
            accept(src, line.decode("utf-8", "replace"))
        checkpoint(conn, name, token, fp.tell())


def checkpoint(conn, name, token, offset):
    conn.execute(
        "INSERT INTO positions VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET token=excluded.token, offsets=excluded.offsets",
        (name, token, offset),
    )


def read_journal(conn, accept):
    row = conn.execute("SELECT token FROM positions WHERE name='journal'").fetchone()
    cmd = [
        "journalctl",
        "--no-pager",
        "-q",
        "-o",
        "json",
        "-t",
        "sshd",
        "-t",
        "sshd-session",
        "-t",
        "sudo",
        "-t",
        "login",
    ]
    cmd += ["--after-cursor", row[0]] if row else ["--since", "1 hour ago"]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True)
    last = None
    for line in result.stdout.splitlines()[:1500]:
        item = json.loads(line)
        accept(1, str(item.get("MESSAGE", "")), int(item["__REALTIME_TIMESTAMP"]) // 1000000)
        last = item["__CURSOR"]
    if last:
        checkpoint(conn, "journal", last, 0)
    if not last and not row:
        return "暂无可读认证记录，请检查权限"
    return "可读取"
