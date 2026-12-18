"""预览与采集数据隔离，示例必须经过正常的规则计算。"""

import time
import unittest
from tempfile import TemporaryDirectory

from backend.store import Store
from preview import sample_store


class PreviewTest(unittest.TestCase):
    def test_preview_evidence(self):
        with TemporaryDirectory() as folder, TemporaryDirectory() as other:
            preview = sample_store(folder, int(time.time()))
            self.assertEqual(preview.get("/api/health", {})["mode"], "preview")
            summary = preview.get("/api/summary", {})
            latest = summary["alerts"][0]
            self.assertEqual(latest["kind"], 1)
            rows = preview.get("/api/events", {"alert": latest["id"]})
            self.assertEqual(len(rows), 3)
            self.assertTrue(all("404" in r["title"] and r["ip"] == latest["ip"] for r in rows))
            live = Store(other, windows=True).get("/api/summary", {})
            self.assertEqual(live["mode"], "live")
            self.assertEqual(live["alerts"], [])
