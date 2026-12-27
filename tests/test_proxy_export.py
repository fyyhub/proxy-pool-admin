import sqlite3
import unittest
from contextlib import nullcontext
from unittest.mock import patch

from pool import admin, db
from pool.ingest import parse_text_line


class ProxyExportTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(db.SCHEMA)
        session = patch.object(db, "session", return_value=nullcontext(self.conn))
        session.start()
        self.addCleanup(session.stop)

    def add(self, host, port=8080, *, status="active", protocol="http", username="", https=1,
            country="US", exit_ip=None, latency=100):
        self.conn.execute(
            """INSERT INTO proxies
               (protocol, host, port, status, username, password, https, country, exit_ip,
                latency_ms, first_seen_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)""",
            (protocol, host, port, status, username, "secret" if username else "",
             https, country, exit_ip, latency),
        )

    def export(self, **filters):
        response = admin.export_proxies(admin.ProxyFilters(**filters))
        self.assertTrue(response.headers["content-type"].startswith("text/plain"))
        self.assertRegex(response.headers["content-disposition"], r'^attachment; filename="active-proxies-\d{8}-\d{6}\.txt"$')
        lines = response.body.decode("utf-8").splitlines()
        self.assertEqual(int(response.headers["x-export-count"]), len(lines))
        return lines

    def test_only_active_addresses_without_credentials(self):
        for port, status in enumerate(("new", "suspect", "cooling", "banned"), 9000):
            self.add("8.8.8.8", port, status=status)
        self.assertEqual(self.export(), [])
        self.add("8.8.8.8", username="alice", https=0)
        self.add("8.8.8.8", username="bob", https=0)
        self.add("8.8.8.8", protocol="socks4")
        self.add("2606:4700:4700::1111", 1080, protocol="socks5")
        lines = self.export()
        self.assertCountEqual(lines, [
            "http://8.8.8.8:8080", "socks4://8.8.8.8:8080", "socks5://[2606:4700:4700::1111]:1080",
        ])
        for line in lines:
            self.assertIsNone(parse_text_line(line).reason)

    def test_matches_list_filters_and_sort_across_pages(self):
        for port in range(8000, 8250):
            self.add("8.8.4.4", port, exit_ip="1.1.1.1", latency=port)
        filters = dict(protocol="http", https="yes", country="US", q="1.1.", exit_ip="1.1.1.1", sort="latency")
        self.add("8.8.4.4", 7000, exit_ip="1.1.1.1", country="DE")
        self.add("8.8.4.4", 7001, exit_ip="1.1.1.1", https=0)
        self.add("8.8.4.4", 7002, exit_ip="1.1.1.1", protocol="https")
        self.add("8.8.4.4", 7003, exit_ip="1.1.1.2")
        page = admin.list_proxies(admin.ProxyListQuery(**filters, status="active", page=2))
        self.assertEqual((page["total"], len(page["items"])), (250, 50))
        self.assertEqual(self.export(**filters), [f"http://8.8.4.4:{port}" for port in range(8000, 8250)])
        self.assertEqual(self.export(q="%"), [])
        self.assertEqual(self.export(q="8.8.", https="no"), ["http://8.8.4.4:7001"])
