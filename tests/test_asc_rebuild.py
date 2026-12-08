"""End-to-end verification suite for Advanced SystemCare Studio (ASC_Rebuild).

Runs real, safe, non-destructive integration checks across all 6 tabs, the
authenticated HTTP API, native Win32 telemetry/RAM cleaner, duplicate/large file
finders, DoD 5220.22-M shredder, and Rescue Center backup/restore.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import winreg
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from asc_app.server import ASCBackend, create_server


class TestASCRebuildEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="asc_rebuild_test_")
        cls.backend = ASCBackend(data_dir=Path(cls._tmpdir.name) / "data")
        cls.httpd = create_server(cls.backend, host="127.0.0.1", port=0)
        cls.port = cls.httpd.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.token = cls.backend.token
        cls._srv_thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls._srv_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls._tmpdir.cleanup()

    def _req(self, path: str, method: str = "GET", body: dict | None = None, auth: bool = True) -> tuple[int, dict]:
        headers = {}
        if auth:
            headers["X-ASC-Token"] = self.token
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8")
            code = e.code
            e.close()
            return code, json.loads(raw)

    def test_01_auth_and_static_assets(self) -> None:
        code, _ = self._req("/api/bootstrap", auth=False)
        self.assertEqual(code, 401)

        code, boot = self._req("/api/bootstrap", auth=True)
        self.assertEqual(code, 200)
        self.assertEqual(len(boot["care_modules"]), 12)

        for asset in ("/", "/styles.css", "/app.js", "/favicon.svg"):
            with urllib.request.urlopen(self.base + asset, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                self.assertGreater(len(resp.read()), 100)

    def test_02_settings_and_ignore_persistence(self) -> None:
        code, res = self._req("/api/settings/update", "POST", {"theme": "light", "font_size": "large", "temp_keep_days": 3})
        self.assertEqual(code, 200)
        self.assertEqual(res["config"]["theme"], "light")
        self.assertEqual(res["config"]["font_size"], "large")

        code, ign = self._req("/api/ignore/add", "POST", {"module": "junk", "target": r"C:\Temp\sample.tmp", "label": "Sample"})
        self.assertEqual(code, 200)
        ign_id = ign["entry"]["id"]

        code, s = self._req("/api/settings")
        self.assertTrue(any(i["id"] == ign_id for i in s["ignores"]))

        code, rm = self._req("/api/ignore/remove", "POST", {"id": ign_id})
        self.assertEqual(code, 200)
        self.assertTrue(rm["ok"])

        code, rst = self._req("/api/settings/reset", "POST", {})
        self.assertEqual(rst["config"]["theme"], "dark")

    def test_03_care_multi_module_scan(self) -> None:
        code, res = self._req("/api/care/scan", "POST", {"mode": "ai"})
        self.assertEqual(code, 200)
        self.assertTrue(res["ok"])

        deadline = time.time() + 45
        st = None
        while time.time() < deadline:
            _, st = self._req("/api/care/state")
            if st["status"] == "wsScanFinished":
                break
            time.sleep(0.3)

        self.assertIsNotNone(st)
        self.assertEqual(st["status"], "wsScanFinished")
        self.assertEqual(st["progress"], 100)
        self.assertEqual(len(st["modules"]), 12)
        for m in st["modules"].values():
            self.assertEqual(m["status"], "done")
        self.assertIn(st["summary"]["health_label"], ("GOOD", "FAIR", "AT RISK"))

        _, rst = self._req("/api/care/reset", "POST", {})
        self.assertEqual(rst["state"]["status"], "wsIdle")

    def test_04_custom_clean_duplicates_and_large_files(self) -> None:
        sandbox = Path(self._tmpdir.name) / "cc_sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)
        # Create two identical 20 KB duplicate files and one 1.5 MB large file
        dup_bytes = b"ASC_DUPLICATE_PAYLOAD_" * 1024
        f1 = sandbox / "copy_a.bin"
        f2 = sandbox / "copy_b.bin"
        f_big = sandbox / "large_file.bin"
        f1.write_bytes(dup_bytes)
        f2.write_bytes(dup_bytes)
        f_big.write_bytes(b"\x55" * (1600 * 1024))

        code, dup_res = self._req("/api/custom-clean/duplicates", "POST", {"root": str(sandbox), "min_size_kb": 10})
        self.assertEqual(code, 200)
        self.assertTrue(dup_res["ok"])
        self.assertEqual(dup_res["group_count"], 1)
        self.assertEqual(len(dup_res["groups"][0]["files"]), 2)

        code, big_res = self._req("/api/custom-clean/large", "POST", {"root": str(sandbox), "min_size_mb": 1})
        self.assertEqual(code, 200)
        self.assertEqual(big_res["count"], 1)
        self.assertEqual(big_res["items"][0]["name"], "large_file.bin")

        # Test safe Recycle Bin delete on copy_b.bin
        code, del_res = self._req("/api/custom-clean/delete", "POST", {"paths": [str(f2)]})
        self.assertEqual(code, 200)
        self.assertEqual(del_res["deleted"], 1)
        self.assertFalse(f2.exists())

    def test_05_speedup_and_ram_clean(self) -> None:
        code, ov = self._req("/api/speedup/overview")
        self.assertEqual(code, 200)
        self.assertGreater(ov["memory"]["total_bytes"], 0)

        code, st = self._req("/api/speedup/startup")
        self.assertEqual(code, 200)
        self.assertIsInstance(st["items"], list)

        code, dp = self._req("/api/speedup/deep")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(dp["items"]), 5)

        code, ram = self._req("/api/speedup/ram-clean", "POST", {})
        self.assertEqual(code, 200)
        self.assertTrue(ram["ok"])
        self.assertGreater(ram["processes_trimmed"], 0)

    def test_06_protect_and_dod_shredder(self) -> None:
        code, prot = self._req("/api/protect/status")
        self.assertEqual(code, 200)
        self.assertIn("antivirus", prot)
        self.assertIn("firewall", prot)
        self.assertGreaterEqual(len(prot["reinforce"]), 5)

        # Shred a disposable file
        target = Path(self._tmpdir.name) / "secret_to_shred.txt"
        target.write_text("TOP SECRET TEST CONTENT" * 200, encoding="utf-8")
        code, sh = self._req("/api/protect/shred", "POST", {"path": str(target)})
        self.assertEqual(code, 200)
        self.assertTrue(sh["ok"])
        self.assertEqual(sh["passes"], 3)
        self.assertFalse(target.exists())

        # Verify protected Windows directory refusal
        code, blocked = self._req("/api/protect/shred", "POST", {"path": r"C:\Windows\notepad.exe"})
        self.assertEqual(code, 200)
        self.assertFalse(blocked["ok"])

    def test_07_rescue_center_registry_backup_and_restore(self) -> None:
        test_subkey = r"Software\ASC_Rebuild_Test_Key"
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "TestVal", 0, winreg.REG_SZ, "original_value")

            snap = self.backend.store.create_rescue_snapshot(
                title="Unit Test Registry Backup",
                category="Test",
                actions=[{
                    "kind": "registry_value",
                    "label": "TestVal",
                    "hive": "HKCU",
                    "subkey": test_subkey,
                    "name": "TestVal",
                    "existed": True,
                    "old_value": "original_value",
                    "reg_type": winreg.REG_SZ,
                }],
            )
            # Mutate the value
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "TestVal", 0, winreg.REG_SZ, "modified_value")

            # Restore via HTTP API
            code, res = self._req("/api/rescue/restore", "POST", {"id": snap["id"]})
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            self.assertEqual(res["restored"], 1)

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_READ) as k:
                val, _ = winreg.QueryValueEx(k, "TestVal")
            self.assertEqual(val, "original_value")
        finally:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_subkey)
            except OSError:
                pass

    def test_08_software_updater_and_monitor(self) -> None:
        code, inst = self._req("/api/updater/installed")
        self.assertEqual(code, 200)
        self.assertGreater(inst["count"], 0)

        code, mon = self._req("/api/monitor/snapshot?thermals=1")
        self.assertEqual(code, 200)
        self.assertGreater(mon["memory"]["total_bytes"], 0)
        self.assertGreater(len(mon["drives"]), 0)
        self.assertGreater(len(mon["top_processes"]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
