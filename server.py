"""本机服务与启动管理。"""

import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from urllib.request import urlopen

if sys.platform == "win32" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from backend.response import expire
from backend.store import Store

ROOT = Path(__file__).resolve().parent
DIR = Path(os.getenv("SENTINEL_HOME", ROOT / "runtime")).resolve()
PORT = int(os.getenv("PORT", "8080"))
MODE = os.getenv("MODE", "live")
WINDOWS = sys.platform == "win32" and os.getenv("SENTINEL_WINDOWS", "1") == "1"
BIND = os.getenv("BIND", "127.0.0.1")
HOST = "127.0.0.1" if BIND == "0.0.0.0" else BIND
URL = f"http://{HOST}:{PORT}"
PID = DIR / f"service-{PORT}.pid"
PAGES = {"/": "index.html", "/screen": "screen.html", "/client.js": "client.js"}


def route(method, path, headers, raw):
    u = urlsplit(path)
    try:
        if method == "GET" and u.path in PAGES:
            fn = PAGES[u.path]
            mime = "text/javascript" if fn.endswith(".js") else "text/html"
            return 200, mime, (ROOT / "frontend" / fn).read_bytes()
        if method == "POST":
            if headers.get("X-Sentinel") != "1" or len(raw) > 4096:
                raise ValueError("无效的操作请求")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("参数应为对象")
            val = store.post(u.path, body)
        elif u.path.startswith("/api/"):
            val = store.get(u.path, dict(parse_qsl(u.query)))
            if u.path == "/api/health":
                val.update(pid=os.getpid())
                val.setdefault("app", "sentinel")
        else:
            return 404, "text/plain", b"Not found"
        return 200, "application/json", json.dumps(val, ensure_ascii=False).encode()
    except (ValueError, TypeError, KeyError, OverflowError) as e:
        return 400, "application/json", json.dumps({"error": str(e)}).encode()
    except Exception:
        traceback.print_exc()
        return 500, "application/json", b'{"error":"server error"}'


class Handler(BaseHTTPRequestHandler):
    def handle_request(self):
        self.connection.settimeout(8)
        length = self.headers.get("Content-Length", "0")
        if not length.isdecimal() or len(length) > 5 or int(length) > 4096:
            return self.send_error(413)
        if WINDOWS and self.headers.get("Host", "").split(":")[0] not in ("localhost", "127.0.0.1"):
            return self.send_error(400)
        status, mime, data = route(
            self.command, self.path, self.headers, self.rfile.read(int(length))
        )
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_request

    def log_message(self, *args):
        pass


def serve():
    global store
    if not 1024 <= PORT <= 65535 or MODE != "live" or (WINDOWS and BIND != "127.0.0.1"):
        sys.exit("请检查端口和模式")
    paths = None
    if MODE == "live":
        default = "/var/log/auth.log"
        paths = [
            os.getenv("WEB_LOG", "/var/log/nginx/access.log"),
            os.getenv("AUTH_LOG", default if Path(default).exists() else "journal"),
        ]
    store = Store(
        DIR / ("windows-live" if WINDOWS else MODE),
        MODE,
        paths,
        os.getenv("SENTINEL_DSN"),
        windows=WINDOWS,
    )
    if WINDOWS:
        from collector.windows import Collector

        sensor = Collector(store)
        poll = sensor.poll
    else:
        poll = store.poll
        poll()

    def watch():
        while True:
            try:
                poll()
                if WINDOWS:
                    with store.tx() as db:
                        expire(db, int(time.time()))
            except Exception:
                traceback.print_exc()
            time.sleep(1)

    threading.Thread(target=watch, daemon=True).start()
    if os.getenv("ENGINE") == "fastapi":
        import uvicorn
        from fastapi import FastAPI, Request, Response

        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

        @app.api_route("/{url:path}", methods=["GET", "POST"])
        async def request_api(request: Request, url: str):
            code, mime, data = route(
                request.method, str(request.url), request.headers, await request.body()
            )
            return Response(
                content=data,
                media_type=mime,
                status_code=code,
                headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"},
            )

        uvicorn.run(app, host=BIND, port=PORT, access_log=False)
    else:
        with ThreadingHTTPServer((BIND, PORT), Handler) as httpd:
            httpd.serve_forever()


def check():
    try:
        with urlopen(URL + "/api/health", timeout=1) as r:
            v = json.load(r)
            if v.get("app") == "sentinel":
                return v
    except Exception:
        pass
    return {}


def main(cmd):
    DIR.mkdir(exist_ok=True, parents=True)
    if cmd == "serve":
        serve()
        return
    saved = int(PID.read_text()) if PID.is_file() else None
    health = check()
    if cmd == "stop":
        if not saved or health.get("pid") != saved:
            sys.exit("未找到本项目启动的进程，无操作")
        os.kill(saved, signal.SIGTERM)
        for _ in range(50):
            if not check():
                PID.unlink(missing_ok=True)
                print("已停止")
                return
            time.sleep(0.1)
        sys.exit("停止超时")
    if cmd == "status":
        print(json.dumps(health, ensure_ascii=False))
        sys.exit(0 if health else 1)
    if cmd != "start":
        sys.exit("start | status | serve | stop")
    if health:
        if saved != health["pid"] or health.get("mode") != MODE:
            sys.exit("端口已有服务，请先停止原模式或另选端口")
        print("已启动", URL)
        return
    logfile = DIR / f"server-{PORT}.log"
    with logfile.open("ab") as stream:
        proc = subprocess.Popen(
            [sys.executable, "-B", "-u", str(ROOT / "server.py"), "serve"],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=stream,
            start_new_session=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    for _ in range(180):
        time.sleep(0.1)
        if proc.poll() is not None:
            break
        info = check()
        if info.get("pid") == proc.pid:
            PID.write_text(str(proc.pid))
            print("哨兵", MODE, URL, URL + "/screen")
            print("采集状态", info["sources"])
            return
    if proc.poll() is None:
        proc.terminate()
    sys.exit(f"启动失败，请检查 {logfile}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "serve")
