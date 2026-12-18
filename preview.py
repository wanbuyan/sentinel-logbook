"""独立的本机预览。只在临时目录写入合成事件，不启动任何系统采集器。"""

import argparse
import random
import time
from http.server import ThreadingHTTPServer
from tempfile import TemporaryDirectory

import server
from backend.portal import init
from backend.store import Store


class PreviewStore(Store):
    def get(self, route, q):
        result = super().get(route, q)
        if route in ("/api/summary", "/api/health"):
            result["mode"] = "preview"
            if route == "/api/health":
                result["app"] = "sentinel-preview"
        return result


def sample_store(folder, now):
    """示例地址均来自文档保留网段，规则和证据沿用正式实现。"""
    store = PreviewStore(folder, windows=True)
    init(store)
    rng = random.Random(87)
    rows = []
    for source in store.sources:
        source["state"] = "示例数据"
    for slot in range(48):
        start = now - (48 - slot) * 1800
        peak = 3 if slot in (11, 12, 25, 34, 35, 42) else 1
        for _ in range(rng.randint(9, 44) * peak):
            ts = start + rng.randrange(1800)
            n = rng.randrange(10)
            if n < 5:
                ip = f"192.0.2.{rng.choice([8, 8, 8, 12, 12, 24, 36, 48, 60])}"
                rows.append((ts, 0, ip, -1, "200 GET /library", "http"))
            elif n < 7:
                ip = f"198.51.100.{rng.choice([2, 2, 2, 10, 10, 20, 33, 45, 76])}"
                rows.append((ts, 0, ip, -1, "TCP 对端 · 端口 443", "tcp"))
            else:
                rows.append((ts, 1, "本机", -1, "应用服务启动", "Application"))

    # 每组事件在一个规则窗口内，最后一组便于第一次打开时查看证据。
    groups = [
        (1, 3, "404 GET /old-handbook"),
        (2, 3, "503 GET /library"),
        (3, 1, "本机应用错误"),
        (6, 5, "资料站登录失败"),
        (4, 1, "资料站输入特征 · 教学样例"),
    ]
    for i, minutes in enumerate(
        [
            1370,
            1289,
            1210,
            1103,
            1000,
            967,
            932,
            866,
            800,
            779,
            695,
            618,
            555,
            512,
            477,
            424,
            375,
            318,
            297,
            274,
            185,
            146,
            102,
            88,
            59,
            32,
            16,
            4,
            1,
        ]
    ):
        kind, count, title = groups[(i * 7) % len(groups)] if minutes != 1 else groups[0]
        host = kind == 3
        ip = "本机" if host else f"203.0.113.{10 + i % 7}"
        for j in range(count):
            rows.append(
                (
                    now - minutes * 60 + j * 4,
                    int(host),
                    ip,
                    kind,
                    title,
                    "Application" if host else "http",
                )
            )

    with store.tx() as db:
        for ts, src, ip, kind, title, channel in sorted(rows):
            store.record(db, (ts, src, ip, kind, title, f"{ip} · {title} · 示例记录"), channel)
        alerts = db.execute("SELECT id FROM alerts ORDER BY id").fetchall()
        for i, row in enumerate(alerts[:-4]):
            if i % 3:
                db.execute(
                    "UPDATE alerts SET status=? WHERE id=?", (1 if i % 5 == 0 else 2, row[0])
                )
    return store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="在默认浏览器打开控制台")
    args = parser.parse_args(argv)
    with TemporaryDirectory(prefix="sentinel-preview-") as folder:
        server.store = sample_store(folder, int(time.time()))
        with ThreadingHTTPServer(("127.0.0.1", args.port), server.Handler) as http:
            print(f"仅合成记录 · http://127.0.0.1:{http.server_port}/ · Ctrl+C 退出", flush=True)
            if args.open:
                import webbrowser

                webbrowser.open(f"http://127.0.0.1:{http.server_port}/")
            try:
                http.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
