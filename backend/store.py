"""事务存储、采集调度和查询接口。"""

import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from backend import response, rules
from collector import reader


class PG:
    """可选 PostgreSQL 适配。使用独立、空白的项目库。"""

    def __init__(self, dsn):
        import psycopg

        class Row(dict):
            def __getitem__(self, key):
                if type(key) is int:
                    return list(self.values())[key]
                return super().__getitem__(key)

        def make_row(cursor):
            names = [c.name for c in cursor.description] if cursor.description else []
            return lambda values: Row(zip(names, values))

        self.db = psycopg.connect(dsn, row_factory=make_row)

    def execute(self, q, args=()):
        return self.db.execute(
            q.replace("?", "%s").replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"),
            args,
        )

    def executemany(self, q, rows):
        self.db.cursor().executemany(q.replace("?", "%s"), rows)


SCHEMA = """
CREATE TABLE IF NOT EXISTS positions(name TEXT PRIMARY KEY,token TEXT,offsets BIGINT);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY,name TEXT,threshold INTEGER,seconds INTEGER,level INTEGER,enabled INTEGER,version INTEGER,after_id INTEGER);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,ts BIGINT,src INTEGER,ip TEXT,kind INTEGER,title TEXT,raw TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,ts BIGINT,kind INTEGER,ip TEXT,level INTEGER,threshold INTEGER,seconds INTEGER,version INTEGER,status INTEGER);
CREATE TABLE IF NOT EXISTS evidence(alert_id INTEGER REFERENCES alerts(id),event_id INTEGER REFERENCES events(id),PRIMARY KEY(alert_id,event_id));
CREATE TABLE IF NOT EXISTS login_limits(ip TEXT PRIMARY KEY,until_ts BIGINT NOT NULL,after_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS portal_payloads(
 event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 field_name TEXT NOT NULL, feature TEXT NOT NULL, preview TEXT, truncated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS win_idx ON events(kind,ip,ts);
CREATE INDEX IF NOT EXISTS time_idx ON events(ts);
CREATE INDEX IF NOT EXISTS dup_idx ON alerts(kind,ip,version,ts);
CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY, value TEXT)
"""


class Store:
    def __init__(self, folder, mode="live", paths=None, dsn=None, windows=False):
        if mode != "live":
            raise ValueError("invalid mode")
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.mode, self.dsn = mode, dsn
        self.windows = windows
        self.channels = {}
        if windows and (mode != "live" or dsn):
            raise ValueError("Windows 实采使用独立 SQLite 数据库")
        self.lock = threading.RLock()
        self.paths = paths or [str(self.folder / "access.log"), str(self.folder / "auth.log")]
        self.sources = [dict(state="未检查", errors=0) for _ in range(2)]
        with self.tx() as db:
            for sql in (response.SCHEMA + SCHEMA).split(";"):
                db.execute(sql)
            if "channel" not in [
                c[0] for c in db.execute("SELECT * FROM events LIMIT 0").description
            ]:
                db.execute("ALTER TABLE events ADD COLUMN channel TEXT DEFAULT 'file'")
            db.execute("CREATE INDEX IF NOT EXISTS channel_idx ON events(channel,ts)")
            if windows:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS current_tcp(ip TEXT,localport INTEGER,remoteport INTEGER,pid INTEGER)"
                )
            old = db.execute("SELECT value FROM metadata WHERE name='mode'").fetchone()
            if old and old[0] != mode:
                raise ValueError("请为演示与实采指定不同数据库")
            if not old:
                db.execute("INSERT INTO metadata VALUES ('mode',?)", (mode,))
                defaults = list(rules.DEFAULTS)
                if windows:
                    defaults[3] = ("本机系统或应用错误", 1, 60, 1)
                db.executemany(
                    "INSERT INTO rules VALUES(?,?,?,?,?,1,1,0)",
                    [(i, *r) for i, r in enumerate(defaults) if not windows or i != 0],
                )

            if windows:
                # 旧版系统登录规则仅从 Windows 配置移除，保留原始记录及其他规则编号。
                db.execute("DELETE FROM rules WHERE id=0")
                db.executemany(
                    "INSERT INTO rules VALUES(?,?,?,?,?,1,1,0) ON CONFLICT(id) DO NOTHING",
                    [(i, *r) for i, r in enumerate(rules.PORTAL_RULES, len(rules.DEFAULTS))],
                )

    @contextmanager
    def tx(self):
        with self.lock:
            db = (
                PG(self.dsn)
                if self.dsn
                else sqlite3.connect(self.folder / "sentinel.sqlite3", timeout=10)
            )
            if not self.dsn:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
            con = db.db if self.dsn else db
            try:
                yield db
                con.commit()
            except Exception:
                con.rollback()
                raise
            finally:
                con.close()

    def add(self, db, src, line, ts=None):
        try:
            row = reader.parse(src, line, ts)
        except (ValueError, IndexError, OverflowError):
            self.sources[src]["errors"] += 1
            return
        self.record(db, row, "http" if src == 0 else "auth")

    def record(self, db, row, channel):
        eid = db.execute(
            "INSERT INTO events(ts,src,ip,kind,title,raw,channel) VALUES(?,?,?,?,?,?,?) RETURNING id",
            (*row, channel),
        ).fetchone()[0]
        rules.evaluate(db, eid, row[0], row[2], row[3])
        return eid

    def portal_request(self, db, row, missing=None, payload=None):
        # 每次操作只计一条 HTTP 记录，多种告警可指向同一条原始证据。
        eid = self.record(db, row, "http")
        if payload is not None:
            db.execute(
                "INSERT INTO portal_payloads(event_id,field_name,feature,preview,truncated) "
                "VALUES(?,?,?,?,?)",
                (eid, *payload),
            )
        ts, ip = row[0], row[2]
        db.execute("INSERT INTO portal_requests VALUES(?,?,?,?)", (eid, ip, ts, missing))
        if missing is not None:
            rules.evaluate(db, eid, ts, ip, 7)
        rules.evaluate(db, eid, ts, ip, 8)

    def poll(self):
        for src, name in enumerate(self.paths):
            state = "可读取"
            try:
                with self.tx() as db:
                    accept = lambda *r: self.add(db, *r)
                    if name == "journal":
                        state = reader.read_journal(db, accept)
                    else:
                        reader.read_batch(db, src, name, accept)
            except PermissionError:
                state = "权限不足"
            except FileNotFoundError:
                state = "未找到文件或命令"
            except (OSError, ValueError, subprocess.SubprocessError):
                state = "读取异常"
            self.sources[src]["state"] = state

    def blocked(self, ip):
        with self.tx() as db:
            response.expire(db, int(time.time()))
            return db.execute("SELECT 1 FROM blocks WHERE ip=?", (ip,)).fetchone() is not None

    def get(self, route, q):
        with self.tx() as db:

            def rows(sql, *args):
                return [dict(r) for r in db.execute(sql, args)]

            now = int(time.time())
            if route == "/api/response":
                return response.overview(db, q, now)
            if route == "/api/health":
                return dict(
                    ok=True,
                    mode=self.mode,
                    sources=self.sources,
                    windows=self.windows,
                    channels=self.channels,
                )
            if route == "/api/events":
                eid = int(q.get("alert", 0))
                if eid:
                    # 仅本机告警详情查询返回输入片段，普通日志和统计不包含载荷。
                    return rows(
                        "SELECT e.*,p.field_name,p.feature,p.preview,p.truncated FROM events e "
                        "JOIN evidence v ON v.event_id=e.id "
                        "LEFT JOIN portal_payloads p ON p.event_id=e.id "
                        "WHERE v.alert_id=? ORDER BY e.ts,e.id",
                        eid,
                    )
                keyword = q.get("q", "")[:128]
                src = int(q.get("src", -1))
                before = int(q.get("before", 2147483647))
                filters = [
                    "id<?",
                    "(src=? OR ?=-1)",
                    "(lower(raw) LIKE ? OR ip LIKE ? OR lower(title) LIKE ?)",
                ]
                args = [
                    before,
                    src,
                    src,
                    "%" + keyword.lower() + "%",
                    "%" + keyword + "%",
                    "%" + keyword.lower() + "%",
                ]
                for key in ("channel", "ip", "id"):
                    if key == "channel" and q.get(key) == "clients":
                        filters.append("channel IN ('http','auth','Security')")
                    elif q.get(key):
                        filters.append(key + "=?")
                        args.append(int(q[key]) if key == "id" else q[key])
                if q.get("from"):
                    filters.append("ts>?")
                    args.append(int(q["from"]))
                if q.get("until"):
                    filters.append("ts<=?")
                    args.append(int(q["until"]))
                return rows(
                    "SELECT * FROM events WHERE "
                    + " AND ".join(filters)
                    + " ORDER BY id DESC LIMIT 100",
                    *args,
                )
            if route == "/api/series":
                end = min(now, int(q.get("end", now)))
                return rows(
                    "SELECT ts,src,count(*) AS n FROM events WHERE ts>? AND ts<=? AND id<=? GROUP BY ts,src ORDER BY ts",
                    end - 86400,
                    end,
                    int(q["watermark"]),
                )
            if route == "/api/activity":
                span = max(1, min(24, int(q.get("hours", 24))))
                until = min(int(q.get("until", now)), now)
                since = until - span * 3600
                latest = rows(
                    "SELECT id,ts,src,ip,channel,kind,title FROM events WHERE ts>? AND ts<=? ORDER BY ts DESC,id DESC LIMIT 6",
                    since,
                    until,
                )
                top = {}
                for tag, cond in [
                    ("tcp", "channel='tcp'"),
                    ("clients", "channel IN ('http','auth','Security')"),
                ]:
                    top[tag] = rows(
                        "SELECT ip,count(*) AS n FROM events WHERE ts>? AND ts<=? AND ip<>'本机' AND "
                        + cond
                        + " GROUP BY ip ORDER BY n DESC,ip LIMIT 5",
                        since,
                        until,
                    )
                return dict(latest=latest, top=top, fromTime=since, until=until)
            if route != "/api/summary":
                raise ValueError("未知接口")
            buckets = [[0] * 97 for _ in range(2)]
            for r in rows(
                "SELECT src,CAST((?-ts-1)/1800 AS INTEGER) AS bucket,count(*) AS qty FROM events WHERE ts>? AND ts<=? GROUP BY 1,2",
                now,
                now - 172800,
                now,
            ):
                buckets[r["src"]][96 - r["bucket"]] = r["qty"]
            latest = rows("SELECT src,MAX(ts) AS t FROM events GROUP BY src")
            hidden = db.execute("SELECT value FROM metadata WHERE name='hidden_through'").fetchone()
            cutoff = int(hidden[0]) if hidden else 0
            return dict(
                hiddenThrough=cutoff,
                lastAlert=db.execute("SELECT COALESCE(MAX(id),0) FROM alerts").fetchone()[0],
                now=now,
                watermark=db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0],
                mode=self.mode,
                windows=self.windows,
                channels=self.channels,
                logs=buckets,
                rules=rows("SELECT * FROM rules ORDER BY id"),
                alerts=rows(
                    "SELECT * FROM alerts WHERE id>? AND ts>? AND ts<=? AND kind IN (SELECT id FROM rules) ORDER BY ts DESC,id DESC",
                    cutoff,
                    now - 172800,
                    now,
                ),
                sources=[
                    dict(s, last=next((r["t"] for r in latest if r["src"] == i), None))
                    for i, s in enumerate(self.sources)
                ],
            )

    def post(self, route, b):
        if route == "/api/alerts/view":
            with self.tx() as db:
                action = b.get("action")
                if action == "clear":
                    last = db.execute("SELECT COALESCE(MAX(id),0) FROM alerts").fetchone()[0]
                    if type(b.get("lastAlert")) is not int or last != b["lastAlert"]:
                        raise ValueError("有新告警到达，请刷新后再确认")
                    # 保留证据和处置记录。新一轮从下一条事件开始，恢复显示不回退计数。
                    db.execute("UPDATE rules SET after_id=(SELECT COALESCE(MAX(id),0) FROM events)")
                    for key in ("hidden_through", "reset_through"):
                        db.execute(
                            "INSERT INTO metadata(name,value) VALUES(?,?) "
                            "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                            (key, str(last)),
                        )
                    response.log(
                        db,
                        int(time.time()),
                        None,
                        "全部来源",
                        "清理告警",
                        "重新计数，保留历史至 #" + str(last),
                    )
                elif action == "restore":
                    if db.execute("DELETE FROM metadata WHERE name='hidden_through'").rowcount:
                        response.log(db, int(time.time()), None, "全部来源", "恢复历史告警显示")
                else:
                    raise ValueError("无效操作")
        elif route == "/api/rules":
            with self.tx() as db:
                rules.configure(db, b)
        elif route in ("/api/status", "/api/response"):
            with self.tx() as db:
                if route == "/api/status":
                    body = dict(
                        id=b["id"], status=b["status"], action="status", note=b.get("note", "")
                    )
                else:
                    body = b
                response.apply(db, body, int(time.time()), self.windows)
        else:
            raise ValueError("未知接口")
        return dict(ok=True)
