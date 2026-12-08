"""End-to-end verification and regression test suite for Advanced SystemCare Studio (ASC_Rebuild).

Runs real, safe, non-destructive integration checks across all 6 tabs, Win32
ctypes bindings, Rescue Center (REG_SZ & REG_BINARY), path/symlink guards,
HTTP security headers, Care state machine, and Custom Clean.
"""

from __future__ import annotations

import ctypes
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

from asc_app import win_native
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

    def _req(
        self,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        auth: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict, dict[str, str]]:
        headers: dict[str, str] = {}
        if auth:
            headers["X-ASC-Token"] = self.token
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw), dict(resp.headers.items())
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8")
            code = e.code
            hdrs = dict(e.headers.items())
            e.close()
            return code, json.loads(raw), hdrs

    def test_01_auth_security_headers_and_static_assets(self) -> None:
        # Missing token -> 401
        code, _, _ = self._req("/api/bootstrap", auth=False)
        self.assertEqual(code, 401)

        # Query-string token must NOT be accepted on /api/*
        code, _, _ = self._req(f"/api/bootstrap?token={self.token}", auth=False)
        self.assertEqual(code, 401)

        # DNS rebinding Host check -> 403
        code, _, _ = self._req("/api/bootstrap", extra_headers={"Host": "evil.example:80"})
        self.assertEqual(code, 403)

        code, boot, hdrs = self._req("/api/bootstrap", auth=True)
        self.assertEqual(code, 200)
        self.assertEqual(len(boot["care_modules"]), 12)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")

        for asset in ("/", "/styles.css", "/app.js", "/favicon.svg"):
            with urllib.request.urlopen(self.base + asset, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                if asset == "/":
                    self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))
                self.assertGreater(len(resp.read()), 100)

    def test_02_settings_validation_and_ignore_persistence(self) -> None:
        # Valid update
        code, res, _ = self._req(
            "/api/settings/update",
            "POST",
            {"theme": "light", "font_size": "large", "temp_keep_days": 3},
        )
        self.assertEqual(code, 200)
        self.assertEqual(res["config"]["theme"], "light")
        self.assertEqual(res["config"]["font_size"], "large")

        # Invalid types/enums must be ignored/clamped rather than corrupting config
        code, res2, _ = self._req(
            "/api/settings/update",
            "POST",
            {"theme": "invalid_theme", "temp_keep_days": "not_a_number", "recycle_keep_days": 9999},
        )
        self.assertEqual(code, 200)
        self.assertEqual(res2["config"]["theme"], "light")
        self.assertEqual(res2["config"]["temp_keep_days"], 3)
        self.assertEqual(res2["config"]["recycle_keep_days"], 365)

        code, ign, _ = self._req(
            "/api/ignore/add",
            "POST",
            {"module": "junk", "target": r"C:\Temp\sample.tmp", "label": "Sample"},
        )
        self.assertEqual(code, 200)
        ign_id = ign["entry"]["id"]

        code, s, _ = self._req("/api/settings")
        self.assertTrue(any(i["id"] == ign_id for i in s["ignores"]))

        code, rm, _ = self._req("/api/ignore/remove", "POST", {"id": ign_id})
        self.assertEqual(code, 200)
        self.assertTrue(rm["ok"])

        _, rst, _ = self._req("/api/settings/reset", "POST", {})
        self.assertEqual(rst["config"]["theme"], "dark")

    def test_03_multi_drive_enumeration(self) -> None:
        """Regression test for GetLogicalDriveStringsW NUL-truncation bug."""
        buf = ctypes.create_unicode_buffer(256)
        n = win_native.kernel32.GetLogicalDriveStringsW(255, buf)
        expected = [
            d.rstrip("\\")
            for d in buf[:n].split("\x00")
            if d and win_native.kernel32.GetDriveTypeW(d) in (2, 3)
        ]
        got = [d["drive"] for d in win_native.get_logical_drives()]
        self.assertEqual(got, expected)

    def test_04_care_scan_manual_empty_and_safe_fix_lifecycle(self) -> None:
        # Manual mode with empty [] must reject instead of falling back to saved modules
        code, empty_res, _ = self._req("/api/care/scan", "POST", {"mode": "manual", "selected_modules": []})
        self.assertEqual(code, 200)
        self.assertFalse(empty_res["ok"])

        # Full AI scan
        code, res, _ = self._req("/api/care/scan", "POST", {"mode": "ai"})
        self.assertEqual(code, 200)
        self.assertTrue(res["ok"])

        deadline = time.time() + 45
        st = None
        while time.time() < deadline:
            _, st, _ = self._req("/api/care/state")
            if st["status"] == "wsScanFinished":
                break
            time.sleep(0.3)

        self.assertIsNotNone(st)
        self.assertEqual(st["status"], "wsScanFinished")
        self.assertEqual(st["progress"], 100)
        self.assertEqual(len(st["modules"]), 12)

        # Safe fix with 0 selected items transitions cleanly with populated fix_result & no snapshot
        code, fix_start, _ = self._req("/api/care/fix", "POST", {"item_ids": []})
        self.assertEqual(code, 200)
        self.assertTrue(fix_start["ok"])
        deadline = time.time() + 15
        while time.time() < deadline:
            _, st, _ = self._req("/api/care/state")
            if st["status"] == "wsFixed":
                break
            time.sleep(0.15)
        self.assertEqual(st["status"], "wsFixed")
        self.assertIsNotNone(st["fix_result"])
        self.assertEqual(st["fix_result"]["total_fixed"], 0)
        self.assertIsNone(st["fix_result"]["rescue_snapshot_id"])

        _, rst, _ = self._req("/api/care/reset", "POST", {})
        self.assertEqual(rst["state"]["status"], "wsIdle")

    def test_05_custom_clean_duplicates_large_and_path_guards(self) -> None:
        sandbox = Path(self._tmpdir.name) / "cc_sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)
        dup_bytes = b"ASC_DUPLICATE_PAYLOAD_" * 1024
        f1 = sandbox / "copy_a.bin"
        f2 = sandbox / "copy_b.bin"
        f_big = sandbox / "large_file.bin"
        f1.write_bytes(dup_bytes)
        f2.write_bytes(dup_bytes)
        f_big.write_bytes(b"\x55" * (1600 * 1024))

        code, dup_res, _ = self._req("/api/custom-clean/duplicates", "POST", {"root": str(sandbox), "min_size_kb": 10})
        self.assertEqual(code, 200)
        self.assertTrue(dup_res["ok"])
        self.assertEqual(dup_res["group_count"], 1)
        self.assertEqual(len(dup_res["groups"][0]["files"]), 2)

        code, big_res, _ = self._req("/api/custom-clean/large", "POST", {"root": str(sandbox), "min_size_mb": 1})
        self.assertEqual(code, 200)
        self.assertEqual(big_res["count"], 1)
        self.assertEqual(big_res["items"][0]["name"], "large_file.bin")

        # Protected directory/system file must be refused by delete_files_safe
        code, blocked_del, _ = self._req(
            "/api/custom-clean/delete",
            "POST",
            {"paths": [str(sandbox), r"C:\Windows\notepad.exe", r"\\server\share\file.txt"]},
        )
        self.assertEqual(code, 200)
        self.assertFalse(blocked_del["ok"])
        self.assertEqual(blocked_del["deleted"], 0)
        self.assertTrue(sandbox.exists())

        # Safe Recycle Bin delete on regular duplicate file
        code, del_res, _ = self._req("/api/custom-clean/delete", "POST", {"paths": [str(f2)]})
        self.assertEqual(code, 200)
        self.assertEqual(del_res["deleted"], 1)
        self.assertFalse(f2.exists())

    def test_06_speedup_and_ram_clean(self) -> None:
        code, ov, _ = self._req("/api/speedup/overview")
        self.assertEqual(code, 200)
        self.assertGreater(ov["memory"]["total_bytes"], 0)

        code, st, _ = self._req("/api/speedup/startup")
        self.assertEqual(code, 200)
        self.assertIsInstance(st["items"], list)

        # Reject empty startup name
        code, bad_st, _ = self._req("/api/speedup/startup/toggle", "POST", {"hive": "HKCU", "name": "", "enabled": False})
        self.assertEqual(code, 200)
        self.assertFalse(bad_st["ok"])

        code, dp, _ = self._req("/api/speedup/deep")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(dp["items"]), 5)

        code, ram, _ = self._req("/api/speedup/ram-clean", "POST", {})
        self.assertEqual(code, 200)
        self.assertTrue(ram["ok"])
        self.assertGreater(ram["processes_trimmed"], 0)

    def test_07_protect_shredder_and_windows_temp_exception(self) -> None:
        code, prot, _ = self._req("/api/protect/status")
        self.assertEqual(code, 200)
        self.assertIn("antivirus", prot)
        self.assertIn("firewall", prot)
        self.assertGreaterEqual(len(prot["reinforce"]), 5)

        # Protected path checks
        blocked_sys, _ = win_native.is_protected_system_path(r"C:\Windows\notepad.exe", allow_windows_temp=True)
        self.assertTrue(blocked_sys)
        blocked_unc, _ = win_native.is_protected_system_path(r"\\127.0.0.1\c$\test.txt")
        self.assertTrue(blocked_unc)
        blocked_root, _ = win_native.is_protected_system_path(r"C:\\")
        self.assertTrue(blocked_root)
        # Windows\Temp explicitly allowed only when allow_windows_temp=True
        win_temp_sample = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp", "asc_test_dummy.tmp")
        self.assertTrue(win_native.is_protected_system_path(win_temp_sample, allow_windows_temp=False)[0])
        self.assertFalse(win_native.is_protected_system_path(win_temp_sample, allow_windows_temp=True)[0])

        # Shred a disposable file
        target = Path(self._tmpdir.name) / "secret_to_shred.txt"
        target.write_text("TOP SECRET TEST CONTENT" * 200, encoding="utf-8")
        code, sh, _ = self._req("/api/protect/shred", "POST", {"path": str(target)})
        self.assertEqual(code, 200)
        self.assertTrue(sh["ok"])
        self.assertEqual(sh["passes"], 3)
        self.assertFalse(target.exists())

        code, blocked, _ = self._req("/api/protect/shred", "POST", {"path": r"C:\Windows\notepad.exe"})
        self.assertEqual(code, 200)
        self.assertFalse(blocked["ok"])

    def test_08_rescue_center_reg_sz_and_reg_binary_roundtrip(self) -> None:
        """Regression test for REG_BINARY bytes serialization & restore in Rescue Center."""
        test_subkey = r"Software\ASC_Rebuild_Test_Key"
        orig_bin = bytes([0x02, 0x00, 0xAB, 0xFF, 0x10, 0x00, 0x42, 0x99])
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "TestStr", 0, winreg.REG_SZ, "original_value")
                winreg.SetValueEx(k, "TestBin", 0, winreg.REG_BINARY, orig_bin)

            snap = self.backend.store.create_rescue_snapshot(
                title="Unit Test REG_SZ + REG_BINARY Backup",
                category="Test",
                actions=[
                    {
                        "kind": "registry_value",
                        "label": "TestStr",
                        "hive": "HKCU",
                        "subkey": test_subkey,
                        "name": "TestStr",
                        "existed": True,
                        "old_value": "original_value",
                        "reg_type": winreg.REG_SZ,
                    },
                    {
                        "kind": "registry_value",
                        "label": "TestBin",
                        "hive": "HKCU",
                        "subkey": test_subkey,
                        "name": "TestBin",
                        "existed": True,
                        "old_value": orig_bin,
                        "reg_type": winreg.REG_BINARY,
                    },
                ],
            )
            # Mutate & delete
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "TestStr", 0, winreg.REG_SZ, "modified_value")
                winreg.DeleteValue(k, "TestBin")

            # Restore via HTTP API
            code, res, _ = self._req("/api/rescue/restore", "POST", {"id": snap["id"]})
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            self.assertEqual(res["restored"], 2)

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_subkey, 0, winreg.KEY_READ) as k:
                val_s, _ = winreg.QueryValueEx(k, "TestStr")
                val_b, rtype_b = winreg.QueryValueEx(k, "TestBin")
            self.assertEqual(val_s, "original_value")
            self.assertEqual(val_b, orig_bin)
            self.assertEqual(rtype_b, winreg.REG_BINARY)
        finally:
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_subkey)
            except OSError:
                pass

    def test_09_updater_allowlist_and_monitor(self) -> None:
        code, inst, _ = self._req("/api/updater/installed")
        self.assertEqual(code, 200)
        self.assertGreater(inst["count"], 0)

        # Reject winget flag injection
        code, bad_upg, _ = self._req("/api/updater/upgrade", "POST", {"package_id": "--all"})
        self.assertEqual(code, 200)
        self.assertFalse(bad_upg["ok"])

        code, mon, _ = self._req("/api/monitor/snapshot?thermals=1")
        self.assertEqual(code, 200)
        self.assertGreater(mon["memory"]["total_bytes"], 0)
        self.assertGreater(len(mon["drives"]), 0)
        self.assertGreater(len(mon["top_processes"]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
