"""本地回归用例。所有写入都在临时目录，不访问系统日志。"""

import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fixtures as samples

from backend.store import Store
from collector import reader, windows


class Sentinel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.web, self.auth = [self.root / n for n in ("web", "auth")]
        self.db = self.open_live()
        self.now = int(time.time()) - 120

    def open_live(self):
        return Store(self.root, "live", [self.web, self.auth])

    def add(self, kind, at=0, ip="192.0.2.1", normal=False):
        with self.db.tx() as db:
            self.db.add(db, *samples.sample(kind, ip, self.now + at, normal))

    def alarms(self):
        return self.db.get("/api/summary", {})["alerts"]

    def config(self, count=4, enabled=1):
        self.db.post(
            "/api/rules", dict(id=1, seconds=60, threshold=count, level=1, enabled=enabled)
        )

    def test_live_separation(self):
        self.assertFalse(self.alarms())
        with self.assertRaises(ValueError):
            self.db.post("/api/sample", dict(id=1, amount=1))
        with self.assertRaises(ValueError):
            Store(self.root, "demo")

    def test_vmnet8_address(self):
        output = b"Ethernet adapter VMware Network Adapter VMnet8:\r\n   IPv4 Address . . : 192.168.100.1\r\n   Subnet Mask : 255.255.255.0\r\n"
        iface = windows.vmnet8_interface(output)
        self.assertEqual(str(iface), "192.168.100.1/24")
        self.assertIn(windows.address("192.168.100.20"), iface.network)
        self.assertNotIn(windows.address("192.168.99.20"), iface.network)
        self.assertIsNone(windows.vmnet8_interface(output.replace(b"VMnet8", b"VMnet80")))
        self.assertIsNone(
            windows.vmnet8_interface(output.replace(b"192.168.100.1", b"169.254.1.1"))
        )

    def test_vmnet8_and_local_site(self):
        class Bound:
            def __init__(self, addr, handler):
                self.server_address = addr
                self.server_port = addr[1] or 18082

            def serve_forever(self):
                pass

        output = b"Ethernet adapter VMware Network Adapter VMnet8:\n IPv4 Address : 192.168.100.1\n Subnet Mask : 255.255.255.0\n"
        with (
            patch.dict(
                windows.os.environ, WEB_LOG="", SITE_BIND="VMnet8", SITE_PORT="8081", PORT="8080"
            ),
            patch("collector.windows.run", return_value=output),
            patch("collector.windows.ThreadingHTTPServer", Bound),
        ):
            collector = windows.Collector(self.db)
            nat, local = collector.listeners
            info = self.db.channels["http"]
            self.assertEqual(info["nat_url"], "http://192.168.100.1:8081/")
            self.assertEqual(info["local_url"], "http://127.0.0.1:8081/")
            self.assertTrue(nat.verify_request(None, ("192.168.100.5", 1000)))
            self.assertFalse(nat.verify_request(None, ("192.168.101.5", 1000)))
            self.assertTrue(local.verify_request(None, ("127.0.0.1", 1000)))
            self.assertFalse(local.verify_request(None, ("192.168.100.5", 1000)))
            with patch("collector.windows.run", return_value=b""):
                only = windows.Collector(self.db)
                self.assertEqual(len(only.listeners), 1)
                self.assertIsNone(self.db.channels["http"]["nat_url"])
                self.assertEqual(self.db.channels["http"]["local_url"], info["local_url"])

    def test_local_site_port_isolation(self):
        from http.client import HTTPConnection

        with patch.dict(windows.os.environ, WEB_LOG="", SITE_BIND="127.0.0.1", SITE_PORT="0"):
            stores = [Store(self.root / str(n), windows=True) for n in range(2)]
            ports = []
            for store in stores:
                collector = windows.Collector(store)
                listener = collector.listeners[0]
                self.addCleanup(listener.server_close)
                self.addCleanup(listener.shutdown)
                port = listener.server_port
                ports.append(port)
                windows.os.environ["SITE_PORT"] = str(port)
            self.assertNotEqual(*ports)
            for i, port in enumerate(ports):
                c = HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    c.request("GET", "/")
                    self.assertEqual(c.getresponse().status, 200)
                finally:
                    c.close()
                self.assertEqual(
                    [len(s.get("/api/events", {"channel": "http"})) for s in stores], [1, i]
                )

    def test_no_synthetic_data(self):
        s = Store(self.root / "fresh")
        self.assertEqual(sum(map(sum, s.get("/api/summary", {})["logs"])), 0)
        self.assertFalse(s.get("/api/activity", {})["latest"])

    def test_connection_direction_and_replay(self):
        with self.db.tx() as db:
            self.db.record(db, (self.now, 0, "127.0.0.1", -1, "GET /", "GET /"), "http")
            self.db.record(db, (self.now, 0, "192.0.2.1", -1, "TCP", "TCP"), "tcp")
        a = self.db.get("/api/activity", {})
        self.assertEqual(a["top"]["clients"], [dict(ip="127.0.0.1", n=1)])
        self.assertEqual(a["top"]["tcp"], [dict(ip="192.0.2.1", n=1)])
        self.assertEqual(
            self.db.get("/api/series", {"watermark": 1}), [dict(ts=self.now, src=0, n=1)]
        )

    def test_tcp_changes_only(self):
        c = object.__new__(windows.Collector)
        c.store = Store(self.root / "win", windows=True)
        c.store.channels = {"tcp": {}}
        c.seen = None
        line = b"TCP 10.0.0.2:55002 192.0.2.1:443 ESTABLISHED 70"
        local = b"TCP 127.0.0.1:1234 127.0.0.1:5555 ESTABLISHED 77"
        with patch("collector.windows.run", return_value=line + bytes([10]) + local):
            c.connections()
            c.connections()
            c.seen = None
            c.connections()
        self.assertEqual(len(c.store.get("/api/events", {})), 1)

    def test_windows_xml_fields(self):
        xml = """<Events><Event xmlns="urn:example"><System><EventRecordID>7</EventRecordID>
        <Provider Name="Test"/><Level>0</Level><EventID>4624</EventID>
        <TimeCreated SystemTime="2026-12-16T10:00:00.0000000Z"/></System>
        <EventData><Data Name="IpAddress">::ffff:192.0.2.2</Data>
        <Data Name="TargetUserName">private</Data></EventData></Event></Events>"""
        with patch("collector.windows.run", return_value=xml.encode("utf-16")):
            rid, row = windows.windows_events("Security", 0)[0]
        self.assertEqual((rid, row[2], row[3]), (7, "192.0.2.2", -1))
        self.assertNotIn("private", str(row))
        with patch(
            "collector.windows.run", return_value=xml.replace("4624", "4625").encode("utf-16")
        ) as run:
            self.assertEqual(windows.windows_events("Security", 0), [])
            self.assertNotIn("4625", str(run.call_args))

    def test_normal(self):
        for k in range(4):
            for _ in range(6):
                self.add(k, normal=True)
        self.assertEqual(len(self.db.get("/api/events", {})), 24)
        self.assertFalse(self.alarms())

    def test_thresholds(self):
        for kind, count in enumerate((5, 3, 3, 1)):
            for _ in range(count - 1):
                self.add(kind)
            self.assertEqual(len(self.alarms()), kind)
            self.add(kind)
            self.add(kind)
            self.assertEqual(len(self.alarms()), kind + 1)
            alert = self.alarms()[0]
            self.assertEqual(len(self.db.get("/api/events", {"alert": alert["id"]})), count)

    def test_window_boundary_and_source(self):
        self.add(1)
        self.add(1, 30)
        self.add(1, 45, "192.0.2.12")
        self.add(1, 60)
        self.assertFalse(self.alarms())
        self.add(1, 61)
        self.assertEqual(len(self.alarms()), 1)

    def test_version_and_history(self):
        for _ in range(3):
            self.add(1)
        self.config()
        for _ in range(3):
            self.add(1)
        self.assertEqual(len(self.alarms()), 1)
        self.add(1)
        self.add(1)
        self.assertEqual([(x["threshold"], x["version"]) for x in self.alarms()], [(4, 2), (3, 1)])
        self.db.post("/api/status", dict(id=1, status=2))
        self.db = self.open_live()
        self.assertEqual(self.alarms()[-1]["status"], 2)
        self.assertEqual(len(self.db.get("/api/events", {"alert": 1})), 3)

    def test_disable_and_validate(self):
        self.config(1, 0)
        self.add(1)
        self.assertFalse(self.alarms())
        for n in (0, 101, True, "4"):
            with self.assertRaises(ValueError):
                self.config(n)
        self.assertEqual(self.db.get("/api/summary", {})["rules"][1]["version"], 2)

    def test_two_files_partial_and_restart(self):
        a = samples.sample(1, "192.0.2.1", self.now)[1].encode()
        b = samples.sample(0, "2001:db8::5", self.now)[1].encode()
        self.web.write_bytes(a + b"\n" + a[:26])
        self.auth.write_bytes(b + b"\n")
        self.db.poll()
        self.assertEqual(len(self.db.get("/api/events", {})), 2)
        with self.web.open("ab") as f:
            f.write(a[26:] + b"\n")
        self.db = self.open_live()
        self.db.poll()
        self.db.poll()
        self.assertEqual(list(map(sum, self.db.get("/api/summary", {})["logs"])), [2, 1])
        self.assertEqual(len(self.db.get("/api/events", {"src": 1, "q": "db8"})), 1)
        self.assertEqual(len(self.db.get("/api/events", {"before": 3})), 2)

    def test_rotation_truncate_errors(self):
        self.db.poll()
        self.assertIn("未找到", self.db.sources[0]["state"])
        line = samples.sample(1, "192.0.2.3", self.now)[1] + "\n"
        self.web.write_text(line * 2, encoding="utf8")
        self.db.poll()
        self.web.write_text(line, encoding="utf8")
        self.db.poll()
        self.web.rename(self.root / "web.old")
        self.web.write_text("bad\n" + line, encoding="utf8")
        self.db.poll()
        self.assertEqual(self.db.sources[0]["errors"], 1)
        self.assertEqual(len(self.db.get("/api/events", {})), 4)
        with patch("collector.reader.read_batch", side_effect=PermissionError):
            self.db.poll()
            self.assertEqual(self.db.sources[1]["state"], "权限不足")

    def test_atomic_checkpoint(self):
        self.web.write_text(samples.sample(1, "192.0.2.3", self.now)[1] + "\n", encoding="utf8")
        with patch("collector.reader.checkpoint", side_effect=OSError):
            self.db.poll()
        self.assertEqual(self.db.get("/api/events", {}), [])
        self.db.poll()
        self.assertEqual(len(self.db.get("/api/events", {})), 1)

    def test_journal_cursor_mock(self):
        self.db.paths[1] = "journal"
        item = dict(
            MESSAGE="user NOT in sudoers",
            __REALTIME_TIMESTAMP=self.now * 1000000,
            __CURSOR="cursor1",
        )
        with patch(
            "collector.reader.subprocess.run",
            side_effect=[SimpleNamespace(stdout=json.dumps(item)), SimpleNamespace(stdout="")],
        ) as call:
            self.db.poll()
            self.db.poll()
            self.assertEqual(call.call_args.args[0][-2:], ["--after-cursor", "cursor1"])
        self.assertEqual(self.alarms()[0]["ip"], "本机")

    def test_redaction_and_time(self):
        line = '127.0.0.1 - - [16/Dec/2026:09:00:00 +0800] "GET /ok?a=123 HTTP/1.1" 200 9'
        row = reader.parse(0, line)
        self.assertNotIn("a=123", str(row))
        self.assertEqual(row[0], reader.parse(1, "2026-12-16T01:00:00Z login ok")[0])
        self.assertNotIn("secret", reader.clean("token=secret"))
        self.assertEqual(reader.parse(1, "Dec  1 09:00:00 lab sudo: command not allowed")[3], 3)


if __name__ == "__main__":
    unittest.main()
