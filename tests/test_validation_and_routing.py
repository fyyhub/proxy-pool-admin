import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pool import db, gateway, validator
from pool.validator import Result


class ValidationAndRoutingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        for obj, key, value in (
            (db, "DB_PATH", root / "data/pool.db"),
            (db, "_local", threading.local()),
        ):
            change = patch.object(obj, key, value)
            change.start()
            self.addCleanup(change.stop)
        db.init()
        with db.session() as conn:
            self.addCleanup(conn.close)
        concurrency = patch.object(validator, "CONCURRENCY", 8)
        concurrency.start()
        self.addCleanup(concurrency.stop)

    def add_proxy(self, status="new", https=None, host="8.8.8.8", port=3128):
        now = db.now()
        with db.session() as conn:
            return conn.execute("""
                INSERT INTO proxies (protocol, host, port, status, https, next_check_at, first_seen_at, last_seen_at)
                VALUES ('http', ?, ?, ?, ?, ?, ?, ?)
            """, (host, port, status, https, now, now, now)).lastrowid

    def test_check_prefers_https_then_falls_back_to_plain_http(self):
        row = {"protocol": "http", "host": "8.8.8.8", "port": 3128, "username": "", "password": ""}
        with patch.object(validator, "_probe", return_value="9.9.9.9") as probe:
            result = validator.check(row, "https://probe.test", "http://probe.test")
        self.assertEqual((result.exit_ip, result.https, result.stage), ("9.9.9.9", 1, "https"))
        self.assertEqual(probe.call_count, 1)

        def plain_only(url, proxy):
            return "9.9.9.9" if url.startswith("http://") else None

        with patch.object(validator, "_probe", side_effect=plain_only) as probe:
            result = validator.check(row, "https://probe.test", "http://probe.test")
        self.assertEqual((result.exit_ip, result.https, result.stage), ("9.9.9.9", 0, "http"))
        self.assertEqual(probe.call_count, 2)

        with patch.object(validator, "_probe", return_value=None):
            result = validator.check(row, "https://probe.test", "http://probe.test")
        self.assertIsNone(result.exit_ip)
        self.assertIsNone(result.https)

    def test_save_persists_https_flag_and_stage(self):
        pid = self.add_proxy(status="new")
        with db.session() as conn:
            row = conn.execute("SELECT * FROM proxies WHERE id = ?", (pid,)).fetchone()
        validator.save(row, Result("9.9.9.9", 120, "HTTP 明文探针通过", 0, "http"))
        with db.session() as conn:
            proxy = conn.execute("SELECT status, https, exit_ip FROM proxies WHERE id = ?", (pid,)).fetchone()
            check = conn.execute("SELECT result, stage, https FROM checks WHERE proxy_id = ?", (pid,)).fetchone()
        self.assertEqual((proxy["status"], proxy["https"], proxy["exit_ip"]), ("active", 0, "9.9.9.9"))
        self.assertEqual((check["result"], check["stage"], check["https"]), ("ok", "http", 0))

    def test_due_prioritizes_new_over_failed_proxies(self):
        self.add_proxy(status="cooling", host="8.8.8.8")
        self.add_proxy(status="suspect", host="8.8.4.4")
        self.add_proxy(status="new", host="1.1.1.1")
        self.add_proxy(status="new", host="1.0.0.1")
        with db.session() as conn:
            conn.execute("UPDATE proxies SET next_check_at = ? WHERE status != 'new'", (db.now() - 100,))
        rows = validator.due()
        self.assertEqual([row["status"] for row in rows], ["new", "new", "cooling", "suspect"])

    def test_gateway_candidates_separates_https_capability(self):
        self.add_proxy(status="active", https=1, host="8.8.8.8")
        self.add_proxy(status="active", https=0, host="8.8.4.4")
        all_rows = gateway._candidates(set(), 10)
        connect_rows = gateway._candidates(set(), 10, require_https=True)
        self.assertEqual({row["host"] for row in all_rows}, {"8.8.8.8", "8.8.4.4"})
        self.assertEqual({row["host"] for row in connect_rows}, {"8.8.8.8"})

    def test_configured_validates_plain_probe_host(self):
        with patch.object(validator, "PROBE_URL", "https://api.ipify.org"), \
             patch.object(validator, "HTTP_PROBE_URL", "http://api.ipify.org"):
            self.assertTrue(validator.configured())
        with patch.object(validator, "PROBE_URL", "https://api.ipify.org"), \
             patch.object(validator, "HTTP_PROBE_URL", "http://other.example"):
            with self.assertRaises(ValueError):
                validator.configured()
        with patch.object(validator, "PROBE_URL", "https://api.ipify.org"), \
             patch.object(validator, "HTTP_PROBE_URL", ""):
            self.assertTrue(validator.configured())


if __name__ == "__main__":
    unittest.main()
