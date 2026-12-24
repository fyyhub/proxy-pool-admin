import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from pool import admin, admin_scripts, collector, db, runner
from tools.push_script import endpoint


class SourceManagementTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.config = root / "sources.yaml"
        self.config.write_bytes(
            b"# keep this comment\r\n"
            b"- name: alpha\r\n  run: [python, sources/alpha.py]\r\n"
            b"- name: beta\r\n  run: [python, sources/beta.py]\r\n"
        )
        self.scripts = root / "data/scripts"
        self.scripts.mkdir(parents=True)
        for obj, key, value in (
            (db, "ROOT", root),
            (db, "DB_PATH", root / "data/pool.db"),
            (db, "_local", threading.local()),
            (collector, "SOURCES_FILE", self.config),
        ):
            change = patch.object(obj, key, value)
            change.start()
            self.addCleanup(change.stop)
        db.init()
        with db.session() as conn:
            self.addCleanup(conn.close)
        collector.reload_sources()

    def sources(self):
        return {s["name"]: s["enabled"] for s in admin.list_sources()["sources"] if s["in_config"]}

    def test_toggle_keeps_row_position_and_survives_reload(self):
        self.assertFalse(admin.disable_source("alpha")["enabled"])
        collector.reload_sources()
        self.assertEqual(list(self.sources().items()), [("alpha", False), ("beta", True)])
        self.assertTrue(admin.enable_source("alpha")["enabled"])
        self.assertTrue(self.sources()["alpha"])

    def test_web_edits_keep_repository_defaults_unchanged(self):
        original = self.config.read_bytes()
        local = self.scripts.parent / "sources.yaml"
        with patch.object(collector, "SOURCES_FILE", local), patch.dict(os.environ):
            for key in ("POOL_SOURCES", "POOL_SOURCES_DEFAULT", "POOL_SOURCES_FALLBACK"):
                os.environ.pop(key, None)
            self.assertEqual(collector.config_path(), self.config)
            result = admin_scripts.create_script(admin_scripts.ScriptCreate(name="extra.py", text="pass"))
            self.assertEqual(collector.config_path(), local)
            self.assertEqual(admin.read_sources_file()["path"], str(local))
            self.assertIn(b"data/scripts/extra.py", local.read_bytes())
            self.assertEqual(self.config.read_bytes(), original)
            collector.reload_sources()
            self.assertIn("extra", self.sources())
            admin_scripts.delete_script("extra.py", result["revision"], "extra")
            self.assertEqual(local.read_bytes(), original)
            self.assertEqual(self.config.read_bytes(), original)

    def test_upload_and_remove_with_name_collision(self):
        original = self.config.read_bytes()
        result = admin_scripts.create_script(admin_scripts.ScriptCreate(name="alpha.py", text="pass"))
        self.assertEqual(result["sources"], ["alpha-2"])
        self.assertFalse(self.sources()["alpha-2"])
        self.assertIn("data/scripts/alpha.py", admin.read_sources_file()["text"])
        admin_scripts.delete_script("alpha.py", result["revision"], "alpha-2")
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(self.sources(), {"alpha": True, "beta": True})

    def test_save_repairs_missing_source_only_once(self):
        (self.scripts / "legacy.py").write_bytes(b"pass")
        revision = admin_scripts.read_script("custom", "legacy.py")["revision"]
        result = admin_scripts.update_script("legacy.py", admin_scripts.ScriptUpdate(text="# new", revision=revision))
        self.assertEqual(result["added"], "legacy")
        self.assertFalse(self.sources()["legacy"])
        admin.enable_source("legacy")
        config = self.config.read_bytes()
        result = admin_scripts.update_script("legacy.py", admin_scripts.ScriptUpdate(text="pass", revision=result["revision"]))
        self.assertIsNone(result["added"])
        self.assertTrue(self.sources()["legacy"])
        self.assertEqual(config, self.config.read_bytes())

    def test_failed_registration_rolls_back_edited_script_and_yaml(self):
        path = self.scripts / "legacy.py"
        path.write_bytes(b"pass")
        original = self.config.read_bytes()
        revision = admin_scripts.read_script("custom", path.name)["revision"]
        with patch.object(collector, "sync_sources", side_effect=sqlite3.OperationalError("test failure")):
            with self.assertRaises(HTTPException) as error:
                admin_scripts.update_script(path.name, admin_scripts.ScriptUpdate(text="# edit", revision=revision))
        self.assertEqual(error.exception.status_code, 500)
        self.assertEqual(path.read_bytes(), b"pass")
        self.assertEqual(self.config.read_bytes(), original)
        self.assertNotIn("legacy", self.sources())

    def push(self, text="pass", **kwargs):
        return admin_scripts.push_script(admin_scripts.ScriptPush(name="remote.py", text=text, **kwargs))

    def test_push_is_enabled_and_repeat_preserves_schedule(self):
        result = self.push()
        self.assertEqual(result["added"], "remote")
        self.assertTrue(result["enabled"])
        self.assertTrue(self.sources()["remote"])
        self.assertEqual((self.scripts / "remote.py").read_text(), "pass")
        original = self.config.read_bytes()
        with db.session() as conn:
            conn.execute("UPDATE sources SET next_run_at=12345 WHERE name='remote'")
            self.assertIsNone(self.push()["added"])
            self.assertEqual(conn.execute("SELECT next_run_at FROM sources WHERE name='remote'").fetchone()[0], 12345)
            admin.disable_source("remote")
            self.push()
            self.assertEqual(conn.execute("SELECT next_run_at FROM sources WHERE name='remote'").fetchone()[0], 0)
        self.assertTrue(self.sources()["remote"])
        self.assertEqual(original, self.config.read_bytes())

    def test_push_update_checks_revision_and_preserves_existing_settings(self):
        old = admin_scripts.create_script(admin_scripts.ScriptCreate(name="remote.py", text="pass"))
        original = self.config.read_bytes().replace(b"30m", b"2h").replace(b"enabled: false", b"enabled: false # note")
        self.config.write_bytes(original)
        for kwargs in ({}, {"revision": "0" * 64}):
            with self.assertRaises(HTTPException) as error:
                self.push("# changed", **kwargs)
            self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.config.read_bytes(), original)
        self.assertFalse(self.sources()["remote"])
        result = self.push("# changed", revision=old["revision"])
        self.assertNotEqual(result["revision"], old["revision"])
        self.assertEqual(result["sources"], ["remote"])
        self.assertEqual(self.config.read_bytes(), original.replace(b"enabled: false", b"enabled: true"))
        self.assertTrue(self.sources()["remote"])
        self.assertEqual(collector.load_config()[-1]["every_s"], 7200)

    def test_push_rejects_bad_input_and_running_update(self):
        original = self.config.read_bytes()
        for name, text in (("../outside.py", "pass"), ("empty.py", "  "), ("bad.py", "if :")):
            with self.assertRaises(HTTPException):
                admin_scripts.push_script(admin_scripts.ScriptPush(name=name, text=text))
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(list(self.scripts.iterdir()), [])
        old = self.push()
        with db.session() as conn:
            conn.execute("UPDATE sources SET running_since=1 WHERE name='remote'")
        with self.assertRaises(HTTPException) as error:
            self.push("print(1)", revision=old["revision"])
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual((self.scripts / "remote.py").read_bytes(), b"pass")

    def test_push_rollback(self):
        original = self.config.read_bytes()
        with patch.object(collector, "sync_sources", side_effect=sqlite3.OperationalError("test failure")):
            with self.assertRaises(HTTPException):
                self.push()
        self.assertFalse((self.scripts / "remote.py").exists())
        self.assertNotIn("remote", self.sources())
        self.assertEqual(self.config.read_bytes(), original)

    def test_client_and_runner_credentials(self):
        self.assertEqual(endpoint("https://pool.example.com/"), "https://pool.example.com/admin/api/scripts/push")
        self.assertTrue(endpoint("http://127.0.0.1:8000").endswith("/scripts/push"))
        for url in ("http://pool.example.com", "https://user@pool.example.com", "https://pool.example.com/?q=test"):
            with self.assertRaises(ValueError):
                endpoint(url)
        secrets = {"ADMIN_TOKEN": "example", "POOL_GATEWAY_AUTH": "example"}
        with patch.dict(os.environ, secrets):
            env, _ = runner._environment(list(secrets))
            self.assertFalse(secrets.keys() & env.keys())
