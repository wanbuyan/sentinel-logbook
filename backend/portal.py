"""课程资料站。站点与管理端分开监听，访问记录只使用预先定义的字段。"""

import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from hashlib import pbkdf2_hmac, sha256
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from backend.library import BOOKS
from backend.rules import login_wait
from collector.inspection import detect

SITE = Path(__file__).resolve().parents[1] / "site"
API = "/api/portal/"
ASSETS = {"/portal.css": "text/css", "/portal.js": "text/javascript"}
ROUTES = {
    "library": "资料列表",
    "search": "搜索资料",
    "register": "注册",
    "login": "登录",
    "logout": "退出登录",
    "save": "收藏变更",
    "read": "阅读资料",
}
LABELS = {
    "q": "搜索词",
    "category": "分类",
    "name": "账号名",
    "id": "资料编号",
    "saved": "收藏选项",
}
MISSING = (
    '<!doctype html><html lang="zh-CN"><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">'
    '<title>资料未找到</title><link rel="stylesheet" href="/portal.css">'
    "<main><h1>404 · 找不到这份资料</h1><p>链接可能已失效，请回到资料库搜索标题。</p>"
    '<a href="/">返回课程资料站</a></main></html>'
).encode()
COLUMNS = "id,category,format,title,summary"


def payload_evidence(field, value, feature):
    # 只保留已知公开字段，未知参数、字段名和路径可能含有凭据。
    if field not in LABELS.values():
        return field, feature, None, 0
    if re.search(
        r'(?i)(?:password|passwd|pwd|token|secret|cookie|authorization|api[_-]?key|密码|令牌)\s*["\x27]?\s*[:=]|bearer\s+',
        value,
    ):
        return field, feature, None, 0
    preview = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "�", value[:512]
    )
    return field, feature, preview, int(len(value) > 512)


def init(store):
    with store.tx() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS portal_requests(event_id INTEGER PRIMARY KEY REFERENCES events(id),"
            "ip TEXT,ts INTEGER,missing TEXT)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS portal_window ON portal_requests(ip,ts)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS students(name TEXT PRIMARY KEY,salt BLOB,digest BLOB)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS books(id INTEGER PRIMARY KEY,category TEXT,format TEXT,"
            "title TEXT,summary TEXT,content TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS saved(name TEXT REFERENCES students(name),"
            "book INTEGER REFERENCES books(id),PRIMARY KEY(name,book))"
        )
        db.executemany(
            "INSERT INTO books VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "category=excluded.category,format=excluded.format,title=excluded.title,"
            "summary=excluded.summary,content=excluded.content",
            BOOKS,
        )


def derive(secret, salt):
    return pbkdf2_hmac("sha256", secret.encode(), salt, 600000)


def create_handler(store):
    init(store)
    sessions, registrations = {}, {}
    lock = threading.Lock()
    workers = threading.BoundedSemaphore(3)

    class Site(BaseHTTPRequestHandler):
        server_version = "Course"
        sys_version = ""

        def setup(self):
            super().setup()
            self.connection.settimeout(6)

        def log_message(self, *args):
            pass

        def reply(self, code, data, mime="application/json", kind=-1, log=True, retry=0):
            if mime == "application/json":
                data = json.dumps(data, ensure_ascii=False).encode()
            if log:
                kind = 1 if code == 404 else 2 if code >= 500 else kind
                title = f"{code} {self.command} {self.route} {self.operation}"
                raw = f"{self.peer} {self.command} {self.route} HTTP {code} bytes={len(data)} {self.operation}"
                missing = None
                if code == 404:
                    # 不写入自定义路径原文，忽略查询串，按路径摘要去重。
                    path = unquote(urlsplit(self.path).path)
                    missing = sha256(path.encode()).hexdigest()
                    raw += " 路径摘要=" + missing[:12]
                with store.tx() as db:
                    store.portal_request(
                        db,
                        (int(time.time()), 0, self.peer, kind, title, raw),
                        missing,
                        self.payload if code == 403 and kind in (4, 5) else None,
                    )
            self.send_response(code)
            if retry:
                self.send_header("Retry-After", str(retry))
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            if self.cookie is not None:
                duration = 7200 if self.cookie else 0
                self.send_header(
                    "Set-Cookie",
                    f"course_sid_{self.server.server_port}={self.cookie}; Path={API}; "
                    f"Max-Age={duration}; HttpOnly; SameSite=Strict",
                )
            if self.filename:
                self.send_header(
                    "Content-Disposition", "attachment; filename*=UTF-8''" + quote(self.filename)
                )
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def error(self, code, message, kind=-1):
            self.reply(code, {"error": message}, kind=kind)

        def session(self):
            m = re.search(
                r"(?:^|;\s*)course_sid_" + str(self.server.server_port) + r"=([0-9a-f]{64})(?:;|$)",
                self.headers.get("Cookie", ""),
            )
            self.sid = sha256(m[1].encode()).digest() if m else None
            with lock:
                name, expiry = sessions.get(self.sid, (None, 0))
                if expiry <= time.monotonic():
                    sessions.pop(self.sid, None)
                    return None
                return name

        def login_paused(self, seconds):
            self.operation = "登录暂时受限"
            self.reply(
                429,
                {"error": f"登录失败次数过多，请在 {seconds} 秒后重试。", "retryAfter": seconds},
                retry=seconds,
            )

        def check_login(self, valid):
            # 再次检查并在同一事务中记录失败，防止并发请求重复计入。
            with store.tx() as db:
                now = int(time.time())
                wait = login_wait(db, self.peer, now)
                if not wait and not valid:
                    self.operation = "资料站登录失败"
                    title = f"401 POST {self.route} {self.operation}"
                    raw = f"{self.peer} POST {self.route} HTTP 401 {self.operation}"
                    store.portal_request(db, (now, 0, self.peer, 6, title, raw))
                    retry = login_wait(db, self.peer, now)
            if wait:
                self.login_paused(wait)
                return False
            if valid:
                return True
            result = {"error": "账号或密码不正确。"}
            if retry:
                result.update(error=f"登录失败次数过多，请在 {retry} 秒后重试。", retryAfter=retry)
            self.reply(401, result, log=False, retry=retry)
            return False

        def account(self, action, data):
            name = data.get("name", "").strip()
            password = data.get("password", "")
            if (
                not re.fullmatch(r"[\w\-]{2,24}", name)
                or not (10 if action == "register" else 1) <= len(password) <= 128
            ):
                return self.error(
                    400, "账号用 2 至 24 位文字、数字、下划线或短横线，密码用 10 至 128 个字符。"
                )
            limited = False
            if action == "login":
                with store.tx() as db:
                    wait = login_wait(db, self.peer, int(time.time()))
                if wait:
                    return self.login_paused(wait)
            else:
                now = time.monotonic()
                with lock:
                    for addr in list(registrations):
                        if registrations[addr][-1] <= now - 60:
                            del registrations[addr]
                    recent = registrations.setdefault(self.peer, deque())
                    while recent and recent[0] <= now - 60:
                        recent.popleft()
                    limited = len(recent) >= 12
                    if not limited:
                        recent.append(now)
            if limited or not workers.acquire(False):
                return self.error(429, "操作过于频繁，请稍后再试。")
            try:
                with store.tx() as db:
                    row = db.execute(
                        "SELECT salt,digest FROM students WHERE name=?", (name,)
                    ).fetchone()
                salt = row[0] if row else secrets.token_bytes(16)
                digest = derive(password, salt)
                if action == "register":
                    with store.tx() as db:
                        created = db.execute(
                            "INSERT OR IGNORE INTO students VALUES(?,?,?)", (name, salt, digest)
                        ).rowcount
                    if not created:
                        return self.error(409, "这个账号名已被使用，请换一个。")
                elif not self.check_login(bool(row) and hmac.compare_digest(row[1], digest)):
                    return
            finally:
                workers.release()
            now = time.monotonic()
            self.cookie = secrets.token_hex(32)
            with lock:
                sessions.pop(self.sid, None)
                for key in list(sessions):
                    if sessions[key][1] <= now:
                        del sessions[key]
                sessions[sha256(self.cookie.encode()).digest()] = (name, now + 7200)
            self.operation += "成功"
            self.reply(200, {"name": name})

        def library(self, user, params, search):
            word = params.get("q", "").strip()
            if len(word) > 120:
                return self.error(400, "搜索词限 120 个字符。")
            with store.tx() as db:
                books = [
                    dict(r)
                    for r in db.execute(
                        "SELECT " + COLUMNS + " FROM books WHERE "
                        "instr(lower(title||' '||summary||' '||content||' '||category||' '||format),lower(?))>0 ORDER BY id",
                        (word,),
                    )
                ]
                saved = [r[0] for r in db.execute("SELECT book FROM saved WHERE name=?", (user,))]
                wait = login_wait(db, self.peer, int(time.time()))
            self.reply(200, dict(name=user, saved=saved, books=books, loginWait=wait), log=search)

        def dispatch(self):
            target = urlsplit(self.path)
            path = target.path
            host = self.headers.get("Host", "")
            ip, port = self.server.server_address
            if host != f"{ip}:{port}" and not (ip == "127.0.0.1" and host == f"localhost:{port}"):
                return self.error(400, "请使用资料站提供的地址。")
            if len(self.path) > 4096:
                return self.error(414, "地址过长。")
            action = path[len(API) :] if path.startswith(API) else ""
            download = re.fullmatch(r"/download/([1-9]\d{0,5})", path)
            known = (
                path in ("/", "/index.html", "/archive/old.html", "/favicon.ico") or path in ASSETS
            )
            if known or action in ROUTES or download:
                self.route = path
            self.operation = ROUTES.get(action, "")
            pairs = parse_qsl(
                target.query, keep_blank_values=True, max_num_fields=24, errors="strict"
            )
            data = {}
            if self.command == "POST":
                if (
                    self.headers.get("Origin") != "http://" + host
                    or self.headers.get("X-Course") != "1"
                    or self.headers.get_content_type() != "application/json"
                ):
                    return self.error(403, "请从资料站页面提交。")
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 8192 or self.headers.get("Transfer-Encoding"):
                    return self.error(413, "提交内容长度不符合要求。")
                data = json.loads(self.rfile.read(size).decode())
                if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
                    raise ValueError
                for value in data.values():
                    value.encode("utf8")
            fields = [("路径", path)]
            for key, value in pairs + list(data.items()):
                if key.lower() not in ("password", "token", "cookie"):
                    fields.extend([("字段名", key), (LABELS.get(key, "其他参数"), value)])
            for field, value in fields:
                kind, feature = detect(value)
                if kind in (4, 5):
                    self.payload = payload_evidence(field, value, feature)
                    self.operation += (
                        " 已拒绝 · 疑似 " + ("XSS" if kind == 4 else "SQL 注入") + " · " + field
                    )
                    return self.error(403, "输入包含受限内容，请修改后再提交。", kind)
            params = dict(pairs)
            if self.command == "POST":
                user = self.session()
                if action in ("login", "register"):
                    return self.account(action, data)
                if action == "logout":
                    with lock:
                        sessions.pop(self.sid, None)
                    self.cookie = ""
                    return self.reply(200, {"ok": True})
                if action == "save":
                    if not user:
                        return self.error(401, "请先登录。")
                    book = int(data.get("id", ""))
                    if book not in {b[0] for b in BOOKS} or data.get("saved") not in ("0", "1"):
                        raise ValueError
                    add = data["saved"] == "1"
                    with store.tx() as db:
                        db.execute(
                            "INSERT OR IGNORE INTO saved VALUES(?,?)"
                            if add
                            else "DELETE FROM saved WHERE name=? AND book=?",
                            (user, book),
                        )
                    self.operation = ("收藏" if add else "取消收藏") + f"资料 #{book}"
                    return self.reply(200, {"ok": True})
                return self.error(405, "不支持此操作。")
            if path == "/favicon.ico":
                return self.reply(204, b"", "image/x-icon", log=False)
            if path in ASSETS:
                return self.reply(200, (SITE / path[1:]).read_bytes(), ASSETS[path], log=False)
            if path in ("/", "/index.html"):
                self.operation = "课程资料站首页"
                return self.reply(200, (SITE / "index.html").read_bytes(), "text/html")
            if action in ("library", "search"):
                return self.library(self.session(), params, action == "search" or bool(pairs))
            if action == "read" or download:
                book = int(download[1] if download else params.get("id", ""))
                if not 1 <= book <= 999999:
                    raise ValueError
                with store.tx() as db:
                    row = db.execute("SELECT * FROM books WHERE id=?", (book,)).fetchone()
                if row:
                    self.operation = ("下载" if download else "阅读") + f"资料 #{book}"
                    if download:
                        self.filename = row["title"] + ".txt"
                        body = row["title"] + "\n\n" + row["content"] + "\n"
                        return self.reply(
                            200, body.replace("\n", "\r\n").encode("utf-8-sig"), "text/plain"
                        )
                    return self.reply(200, dict(row))
            self.operation = "资源未找到"
            self.reply(404, MISSING, "text/html")

        def handle_site(self):
            self.payload = None
            self.peer = self.client_address[0]
            self.cookie = self.filename = None
            self.route = "/[其他路径]"
            self.operation = ""
            try:
                if store.blocked(self.peer):
                    self.operation = "黑名单拦截"
                    self.close_connection = True
                    message = "当前 IP 已被限制访问课程资料站，请联系管理员。"
                    if self.path.startswith(API):
                        return self.error(403, message)
                    return self.reply(403, message.encode(), "text/plain")
                self.dispatch()
            except (ValueError, OverflowError, RecursionError):
                self.error(400, "请求格式不正确。")
            except (FileNotFoundError, sqlite3.Error):
                self.error(503, "资料暂时不可用。")

        do_GET = do_HEAD = do_POST = handle_site

    return Site
