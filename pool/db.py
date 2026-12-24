import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("POOL_DB", ROOT / "data" / "pool.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    name          TEXT PRIMARY KEY,
    run           TEXT NOT NULL,
    every_s       INTEGER NOT NULL,
    timeout_s     INTEGER NOT NULL,
    env           TEXT NOT NULL DEFAULT '[]',
    enabled       INTEGER NOT NULL DEFAULT 1,
    in_config     INTEGER NOT NULL DEFAULT 1,
    health        TEXT NOT NULL DEFAULT 'unknown',  -- unknown / ok / anomaly / failed
    baseline      REAL,                             -- 正常运行时有效条数的滑动平均
    next_run_at   INTEGER NOT NULL DEFAULT 0,
    running_since INTEGER
);

CREATE TABLE IF NOT EXISTS source_runs (
    id             INTEGER PRIMARY KEY,
    source         TEXT NOT NULL,
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER,
    status         TEXT NOT NULL DEFAULT 'running',  -- running / ok / anomaly / failed
    exit_code      INTEGER,
    timed_out      INTEGER NOT NULL DEFAULT 0,
    output_lines   INTEGER NOT NULL DEFAULT 0,
    accepted       INTEGER NOT NULL DEFAULT 0,
    rejected       INTEGER NOT NULL DEFAULT 0,
    new_proxies    INTEGER NOT NULL DEFAULT 0,
    reject_reasons TEXT NOT NULL DEFAULT '{}',
    log            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS source_runs_by_source ON source_runs (source, id DESC);

CREATE TABLE IF NOT EXISTS proxies (
    id            INTEGER PRIMARY KEY,
    protocol      TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    username      TEXT NOT NULL DEFAULT '',
    password      TEXT NOT NULL DEFAULT '',
    rotating      INTEGER NOT NULL DEFAULT 0,
    country       TEXT,
    anonymity     TEXT,
    status        TEXT NOT NULL DEFAULT 'new',  -- new / active / suspect / cooling / banned
    fail_streak   INTEGER NOT NULL DEFAULT 0,
    cool_level    INTEGER NOT NULL DEFAULT 0,
    next_check_at INTEGER,                      -- 拉黑后为 NULL，不再检查
    last_check_at INTEGER,
    last_ok_at    INTEGER,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    success_rate  REAL,
    latency_ms    INTEGER,
    exit_ip       TEXT,
    https         INTEGER,                      -- NULL 未测，0 不支持，1 支持
    ban_reason    TEXT,
    check_trigger TEXT NOT NULL DEFAULT 'schedule',
    UNIQUE (protocol, host, port, username)
);
CREATE INDEX IF NOT EXISTS proxies_due ON proxies (next_check_at);
CREATE INDEX IF NOT EXISTS proxies_status ON proxies (status, protocol);
CREATE INDEX IF NOT EXISTS proxies_exit_ip ON proxies (exit_ip);

CREATE TABLE IF NOT EXISTS proxy_sources (
    proxy_id      INTEGER NOT NULL REFERENCES proxies (id) ON DELETE CASCADE,
    source        TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    PRIMARY KEY (proxy_id, source)
);
CREATE INDEX IF NOT EXISTS proxy_sources_by_source ON proxy_sources (source, last_seen_at);

CREATE TABLE IF NOT EXISTS target_cooldowns (
    exit_ip TEXT NOT NULL,
    domain  TEXT NOT NULL,
    until   INTEGER NOT NULL,
    reason  TEXT,
    PRIMARY KEY (exit_ip, domain)
);

CREATE TABLE IF NOT EXISTS checks (
    id         INTEGER PRIMARY KEY,
    proxy_id   INTEGER NOT NULL REFERENCES proxies (id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL,
    result     TEXT NOT NULL,  -- ok / failed / tampered
    stage      TEXT,           -- 没通过的那一步：tcp / http / https / target
    latency_ms INTEGER,
    exit_ip    TEXT,
    https      INTEGER,
    detail     TEXT,
    trigger    TEXT            -- schedule / manual / report
);
CREATE INDEX IF NOT EXISTS checks_by_proxy ON checks (proxy_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS checks_by_time ON checks (checked_at);

CREATE TABLE IF NOT EXISTS pool_stats (
    taken_at INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    https    INTEGER NOT NULL,
    active   INTEGER NOT NULL,
    PRIMARY KEY (taken_at, protocol, https)
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL,
    kind       TEXT NOT NULL,  -- source_anomaly / source_failed / network_down / mass_failure
    subject    TEXT,
    message    TEXT NOT NULL,
    acked_at   INTEGER
);

CREATE TABLE IF NOT EXISTS heartbeats (
    name    TEXT PRIMARY KEY,  -- collector / validator / gateway
    beat_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS source_overrides (
    name TEXT PRIMARY KEY,
    every_s INTEGER NOT NULL,
    timeout_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEFAULT_SETTINGS = {"min_active": "200", "min_https": "20"}


def now() -> int:
    return int(time.time())


_local = threading.local()


@contextmanager
def session():
    # Windows 上频繁开关 WAL 连接会让 -wal/-shm 被重建，导致同一进程内的写事务
    # 偶发 SQLITE_READONLY；复用线程连接并关闭 WAL 可以消除这个竞态。
    conn = getattr(_local, "conn", None)
    path = str(DB_PATH)
    if conn is None or getattr(_local, "path", None) != path:
        if conn is not None:
            conn.close()
        conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        _local.conn = conn
        _local.path = path
    yield conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    for attempt in range(6):
        try:
            conn.execute("BEGIN IMMEDIATE")
            break
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 5:
                raise
            time.sleep(0.05 * (attempt + 1))
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def init() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with session() as conn:
        conn.execute("PRAGMA journal_mode = " + ("DELETE" if os.name == "nt" else "WAL"))
        conn.executescript(SCHEMA)
        # 兼容已有数据库：新增字段只能通过显式迁移补上。
        columns = {row[1] for row in conn.execute("PRAGMA table_info(proxies)")}
        if "check_trigger" not in columns:
            conn.execute("ALTER TABLE proxies ADD COLUMN check_trigger TEXT NOT NULL DEFAULT 'schedule'")
        conn.executemany(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
            DEFAULT_SETTINGS.items(),
        )


def beat(conn: sqlite3.Connection, name: str) -> None:
    conn.execute(
        "INSERT INTO heartbeats (name, beat_at) VALUES (?, ?) "
        "ON CONFLICT (name) DO UPDATE SET beat_at = excluded.beat_at",
        (name, now()),
    )
