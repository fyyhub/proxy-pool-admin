import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from pool import admin, admin_scripts, collector, db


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
