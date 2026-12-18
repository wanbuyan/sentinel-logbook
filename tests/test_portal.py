"""用临时库和本机 HTTP 检查资料站。所有样本均为普通教学文本或静态标记。"""

import json
import time
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase
from urllib.parse import urlencode

from backend.portal import create_handler
from backend.store import Store
from collector.inspection import classify


class PortalTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.store = Store(self.path, windows=True)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(self.store))
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.025}, daemon=True).start()

    def request_site(self, path, data=None, cookie=None):
        host, port = self.http.server_address
        client = HTTPConnection(host, port, timeout=8)
        headers = {
            "Origin": f"http://{host}:{port}",
            "X-Course": "1",
            "Content-Type": "application/json",
        }
        if cookie:
            headers["Cookie"] = cookie
        try:
            client.request(
                "POST" if data is not None else "GET",
                path,
                json.dumps(data) if data is not None else None,
                headers,
            )
            r = client.getresponse()
            return r.status, r.read().decode(), r.getheader("Set-Cookie", "").split(";")[0]
        finally:
            client.close()

    def test_benign_terms(self):
        for word in (
            "XSS",
            "SQL 注入",
            "网络安全",
            "HTTP",
            "404",
            "O’Reilly",
            "O'Brien",
            "课程 A & B",
        ):
            self.assertEqual(classify(word), -1)
            self.assertEqual(
                self.request_site("/api/portal/search?" + urlencode({"q": word}))[0], 200
            )
        self.assertEqual(self.store.get("/api/summary", {})["alerts"], [])

    def test_input_alerts_and_redaction(self):
        # 静态空图形和只读教材中的查询语句，无脚本，不访问数据库表。
        for kind, sample in ((4, "<svg></svg>"), (5, "SELECT chapter FROM textbook")):
            for _ in range(2):
                status, body, _ = self.request_site(
                    "/api/portal/search?" + urlencode({"q": sample})
                )
                self.assertEqual(status, 403)
                self.assertNotIn(sample, body)
            alerts = [a for a in self.store.get("/api/summary", {})["alerts"] if a["kind"] == kind]
            self.assertEqual(len(alerts), 1)
            events = self.store.get("/api/events", {"alert": alerts[0]["id"]})
            self.assertEqual(len(events), 1)
            self.assertIn("搜索词", events[0]["raw"])
            self.assertEqual(events[0]["field_name"], "搜索词")
            self.assertEqual(events[0]["preview"], sample)
            self.assertEqual(
                events[0]["feature"], {4: "风险 HTML 标签", 5: "SELECT … FROM 查询结构"}[kind]
            )
            self.assertNotIn(sample, str(self.store.get("/api/summary", {})))
            self.assertNotIn(sample, str(self.store.get("/api/events", {})))

    def test_account_name_field(self):
        data = {"name": "<svg></svg>", "password": "temporary-course-only"}
        self.assertEqual(self.request_site("/api/portal/register", data)[0], 403)
        row = self.store.get("/api/events", {})[0]
        self.assertEqual(row["kind"], 4)
        self.assertIn("账号名", row["raw"])
        self.assertNotIn(data["password"], str(row))
        aid = self.store.get("/api/summary", {})["alerts"][0]["id"]
        proof = self.store.get("/api/events", {"alert": aid})
        self.assertNotIn(data["password"], str(proof))
        self.assertEqual(proof[0]["preview"], data["name"])

    def test_payload_limit(self):
        value = "<svg></svg>" + ("文a" * 300)
        self.assertEqual(self.request_site("/api/portal/search?" + urlencode({"q": value}))[0], 403)
        proof = self.store.get("/api/events", {"alert": 1})[0]
        self.assertEqual(proof["preview"], value[:512])
        self.assertEqual(proof["truncated"], 1)

    def test_payload_privacy(self):
        for field, query in [
            ("其他参数", {"other": "<svg></svg>"}),
            ("搜索词", {"q": "SELECT chapter FROM textbook token=private"}),
        ]:
            self.assertEqual(self.request_site("/api/portal/search?" + urlencode(query))[0], 403)
            aid = self.store.get("/api/summary", {})["alerts"][0]["id"]
            proof = self.store.get("/api/events", {"alert": aid})[0]
            self.assertEqual(proof["field_name"], field)
            self.assertIsNone(proof["preview"])
            self.assertNotIn("private", str(proof))

    def test_account_and_saved(self):
        data = {"name": "练习用户", "password": "temporary-course-only"}
        status, _, cookie = self.request_site("/api/portal/register", data)
        self.assertEqual(status, 200)
        save = {"id": "1", "saved": "1"}
        self.assertEqual(self.request_site("/api/portal/save", save, cookie)[0], 200)
        self.assertEqual(self.request_site("/api/portal/logout", {}, cookie)[0], 200)
        self.assertEqual(self.request_site("/api/portal/save", save, cookie)[0], 401)
        status, _, current = self.request_site("/api/portal/login", data)
        self.assertEqual(status, 200)
        self.assertNotEqual(current, cookie)
        body = self.request_site("/api/portal/library", cookie=current)[1]
        self.assertEqual(json.loads(body)["saved"], [1])
        for secret in (*data.values(), cookie, current):
            self.assertNotIn(secret, str(self.store.get("/api/events", {})))
        with self.store.tx() as db:
            row = db.execute("SELECT salt,digest FROM students").fetchone()
            self.assertEqual((len(row[0]), len(row[1])), (16, 32))

    def test_windows_existing_rules(self):
        with self.store.tx() as db:
            db.execute("UPDATE rules SET threshold=9 WHERE id=1")
            db.execute("DELETE FROM rules WHERE id>=4")
        reopened = Store(self.path, windows=True)
        rules = reopened.get("/api/summary", {})["rules"]
        self.assertEqual([r["id"] for r in rules], list(range(1, 9)))
        self.assertEqual(rules[0]["threshold"], 9)
        reopened.post("/api/rules", dict(id=5, enabled=0, threshold=1, seconds=30, level=1))
        self.assertEqual(
            self.request_site(
                "/api/portal/search?" + urlencode({"q": "SELECT chapter FROM textbook"})
            )[0],
            403,
        )
        self.assertEqual(reopened.get("/api/summary", {})["alerts"], [])

    def test_retired_rule_history(self):
        now = int(time.time())
        with self.store.tx() as db:
            db.execute("INSERT INTO rules VALUES(0,'旧版规则',1,60,0,1,1,0)")
            self.store.record(db, (now, 1, "本机", 0, "历史", "历史"), "Security")
            self.store.record(db, (now, 1, "本机", 3, "应用事件", "应用事件"), "Application")
        reopened = Store(self.path, windows=True)
        summary = reopened.get("/api/summary", {})
        self.assertNotIn(0, [r["id"] for r in summary["rules"]])
        self.assertEqual([a["kind"] for a in summary["alerts"]], [3])
        with reopened.tx() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM alerts").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT count(*) FROM evidence").fetchone()[0], 2)
        with self.assertRaises(ValueError):
            reopened.post("/api/rules", dict(id=0, enabled=1, threshold=1, seconds=30, level=1))

    def test_login_failure_window(self):
        now = int(time.time())
        with self.store.tx() as db:
            for i in range(5):
                self.store.record(
                    db, (now - 5 + i, 0, "127.0.0.1", 6, "资料站登录失败", "HTTP 401"), "http"
                )
        alerts = self.store.get("/api/summary", {})["alerts"]
        self.assertEqual([a["kind"] for a in alerts], [6])
        self.assertEqual(len(self.store.get("/api/events", {"alert": alerts[0]["id"]})), 5)

    def test_login_pause_and_recovery(self):
        from unittest.mock import patch

        from backend.rules import login_wait

        now = int(time.time())
        data = {"name": "课堂测试用户", "password": "temporary-course-only"}
        self.assertEqual(self.request_site("/api/portal/register", data)[0], 200)
        with self.store.tx() as db:
            for t in range(now - 4, now):
                self.store.record(db, (t, 0, "127.0.0.1", 6, "资料站登录失败", "HTTP 401"), "http")
            self.assertEqual(login_wait(db, "127.0.0.1", now), 0)
        with patch("time.time", return_value=now):
            status, body, _ = self.request_site("/api/portal/login", dict(data, password="invalid"))
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body)["retryAfter"], 60)
            alerts = self.store.get("/api/summary", {})["alerts"]
            self.assertEqual(len(alerts), 1)
            self.assertEqual(len(self.store.get("/api/events", {"alert": alerts[0]["id"]})), 5)
        with Store(self.path, windows=True).tx() as db:
            self.assertEqual(login_wait(db, "127.0.0.2", now), 0)
            self.assertEqual(login_wait(db, "127.0.0.1", now), 60)
        with patch("time.time", return_value=now + 20):
            status, body, _ = self.request_site("/api/portal/login", data)
            self.assertEqual(status, 429)
            self.assertEqual(json.loads(body)["retryAfter"], 40)
            self.assertEqual(
                json.loads(self.request_site("/api/portal/library")[1])["loginWait"], 40
            )
        with patch("time.time", return_value=now + 60):
            self.assertEqual(self.request_site("/api/portal/login", data)[0], 200)
            with self.store.tx() as db:
                self.store.record(db, (now + 60, 0, "127.0.0.1", 6, "登录失败", "HTTP 401"), "http")
                self.assertEqual(login_wait(db, "127.0.0.1", now + 60), 0)

    def test_login_rule_and_reset(self):
        from backend.rules import login_wait

        now = int(time.time())
        ip = "127.0.0.1"

        def failure(t):
            with self.store.tx() as db:
                self.store.record(db, (t, 0, ip, 6, "登录失败", "HTTP 401"), "http")
                return login_wait(db, ip, t)

        self.store.post("/api/rules", dict(id=6, threshold=2, seconds=120, level=1, enabled=1))
        self.assertEqual(failure(now - 120), 0)
        self.assertEqual(failure(now), 0)
        self.assertEqual(failure(now), 60)
        self.assertEqual(failure(now + 60), 0)
        self.assertEqual(failure(now + 61), 60)
        with self.store.tx() as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM alerts WHERE kind=6").fetchone()[0], 1
            )
        self.store.post("/api/alerts/view", dict(action="clear", lastAlert=1))
        with self.store.tx() as db:
            self.assertEqual(login_wait(db, ip, now + 62), 59)
        self.store.post("/api/rules", dict(id=6, threshold=1, seconds=90, level=1, enabled=0))
        self.assertEqual(failure(now + 121), 60)
        with self.store.tx() as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM alerts WHERE kind=6").fetchone()[0], 1
            )

    def test_missing_paths(self):
        now = int(time.time())
        row = (now, 0, "127.0.0.1", 1, "404", "HTTP 404")
        with self.store.tx() as db:
            for _ in range(9):
                self.store.portal_request(db, row, "same")
        self.assertEqual([r["kind"] for r in self.store.get("/api/summary", {})["alerts"]], [1])
        with self.store.tx() as db:
            for i in range(7):
                self.store.portal_request(db, row, str(i))
        alerts = self.store.get("/api/summary", {})["alerts"]
        self.assertEqual(sorted(r["kind"] for r in alerts), [1, 7])
        aid = next(r["id"] for r in alerts if r["kind"] == 7)
        self.assertEqual(len(self.store.get("/api/events", {"alert": aid})), 8)
        self.assertEqual(len(self.store.get("/api/events", {})), 16)

    def test_volume_window(self):
        now = int(time.time())
        with self.store.tx() as db:
            for i in range(59):
                self.store.portal_request(db, (now, 0, "127.0.0.1", -1, "阅读", "HTTP 200"))
            self.store.portal_request(db, (now, 0, "127.0.0.2", -1, "阅读", "HTTP 200"))
        self.assertFalse(self.store.get("/api/summary", {})["alerts"])
        with self.store.tx() as db:
            self.store.portal_request(db, (now, 0, "127.0.0.1", -1, "阅读", "HTTP 200"))
        self.assertEqual([r["kind"] for r in self.store.get("/api/summary", {})["alerts"]], [8])

    def test_single_failure_not_alert(self):
        data = {"name": "课堂测试用户", "password": "temporary-course-only"}
        self.assertEqual(self.request_site("/api/portal/login", data)[0], 401)
        self.assertEqual(self.store.get("/api/events", {})[0]["kind"], 6)
        self.assertEqual(self.store.get("/api/summary", {})["alerts"], [])

    def test_response_and_expiry(self):
        from unittest.mock import patch

        for _ in range(3):
            self.assertEqual(self.request_site("/archive/old.html")[0], 404)
        aid = self.store.get("/api/summary", {})["alerts"][0]["id"]
        api = "/api/response"
        before = self.store.get("/api/events", {"alert": aid})
        self.store.post(api, dict(action="note", id=aid, note="核查来源"))
        self.store.post(api, dict(action="status", id=aid, status=3, note="失效书签"))
        self.assertEqual(self.store.get("/api/summary", {})["alerts"][0]["status"], 3)
        self.assertEqual(self.store.get("/api/events", {"alert": aid}), before)
        self.store.post(api, dict(action="block", id=aid, minutes=1))
        record = self.store.get(api, {"alert": aid})["blocks"][0]
        self.assertEqual(record["ip"], "127.0.0.1")
        self.assertFalse(self.store.blocked("192.0.2.1"))
        self.assertEqual(self.request_site("/")[0], 403)
        self.assertEqual(self.request_site("/api/portal/search?q=HTTP")[0], 403)
        with patch("time.time", return_value=record["until_ts"]):
            self.assertEqual(self.request_site("/")[0], 200)
            self.assertFalse(self.store.get(api, {})["blocks"])
        history = self.store.get(api, {"alert": aid})["history"]
        self.assertEqual(
            [r["action"] for r in history],
            ["到期自动解封", "临时封禁", "待处理 → 误报", "添加备注"],
        )
        self.assertEqual(history[2]["note"], "失效书签")

    def test_clear_and_restore_alerts(self):
        route = "/api/alerts/view"

        def summary():
            return self.store.get("/api/summary", {})

        def add(n):
            for _ in range(n):
                self.assertEqual(self.request_site("/archive/old.html")[0], 404)

        add(3)
        old = summary()["alerts"][0]["id"]
        evidence = self.store.get("/api/events", {"alert": old})
        self.store.post("/api/response", dict(action="block", ip="192.0.2.10", minutes=0))
        with self.assertRaises(ValueError):
            self.store.post(route, dict(action="clear", lastAlert=0))
        self.assertEqual(len(summary()["alerts"]), 1)
        self.store.post(route, dict(action="clear", lastAlert=old))
        self.assertEqual(Store(self.path, windows=True).get("/api/summary", {})["alerts"], [])
        self.assertTrue(self.store.blocked("192.0.2.10"))
        self.assertEqual(evidence, self.store.get("/api/events", {"alert": old}))
        add(2)
        self.assertFalse(summary()["alerts"])
        self.store.post(route, dict(action="restore"))
        self.assertEqual([r["id"] for r in summary()["alerts"]], [old])
        add(1)
        new, previous = summary()["alerts"]
        self.assertEqual(previous["id"], old)
        self.assertEqual(len(self.store.get("/api/events", {"alert": new["id"]})), 3)
        self.assertEqual(len(self.store.get("/api/events", {})), 6)
        add(1)
        self.assertEqual(len(summary()["alerts"]), 2)

    def test_blacklist(self):
        api = "/api/response"
        block = dict(action="block", ip="127.0.0.1", minutes=0)
        for bad in [dict(ip="invalid"), dict(ip="0.0.0.0"), dict(minutes=-1), dict(note="x" * 401)]:
            with self.assertRaises(ValueError):
                self.store.post(api, {**block, **bad})
        self.store.post(api, block)
        reopened = Store(self.path, windows=True)
        self.assertTrue(reopened.blocked(block["ip"]))
        with self.assertRaises(ValueError):
            reopened.post(api, block)
        rec = reopened.get(api, {})["blocks"][0]
        self.assertIsNone(rec["until_ts"])
        self.assertEqual(self.request_site("/")[0], 403)
        release = dict(action="release", ip=block["ip"], blockId=rec["id"])
        reopened.post(api, release)
        self.assertEqual(self.request_site("/")[0], 200)
        reopened.post(api, block)
        with self.assertRaises(ValueError):
            reopened.post(api, release)
