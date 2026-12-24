import asyncio
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from contextlib import nullcontext
from pathlib import Path

import yaml

from . import db
from .ingest import parse_line
from .runner import RunResult, run_source

# 和容器部署一致，管理端只写本地配置，仓库中的来源列表用于首次加载。
SOURCES_FILE = Path(os.environ.get("POOL_SOURCES", db.ROOT / "data" / "sources.yaml"))

POLL_SECONDS = 5
MAX_PARALLEL = 3
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
DURATION = re.compile(r"(\d+)\s*([smhd]?)")
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
log = logging.getLogger("pool.collector")


class ConfigError(ValueError):
    pass


def _seconds(value, field: str, name: str) -> int:
    match = DURATION.fullmatch(str(value).strip())
    if isinstance(value, bool) or not match or int(match[1]) == 0:
        raise ConfigError(f"{name}：{field} 要写成 30s、10m、1h 这样的时长")
    return int(match[1]) * UNITS[match[2]]


def config_path() -> Path:
    if SOURCES_FILE.exists():
        return SOURCES_FILE
    fallback = os.environ.get("POOL_SOURCES_DEFAULT")
    if fallback:
        if Path(fallback).exists():
            return Path(fallback)
        return Path(os.environ.get("POOL_SOURCES_FALLBACK", db.ROOT / "sources.yaml"))
    if "POOL_SOURCES" in os.environ:
        return SOURCES_FILE
    return db.ROOT / "sources.yaml"


def read_config(path: Path | None = None) -> str:
    path = config_path() if path is None else path
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        raise ConfigError(f"找不到 {path}") from None
    except UnicodeDecodeError:
        raise ConfigError("sources.yaml 须使用 UTF-8 编码") from None


def load_config(path: Path | None = None) -> list[dict]:
    return parse_config(read_config(path))


def parse_config(text: str) -> list[dict]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"sources.yaml 不是合法的 YAML：{exc}") from None
    if data is None:
        return []
    if not isinstance(data, list):
        raise ConfigError("sources.yaml 的顶层应该是列表")

    entries, seen = [], set()
    for index, item in enumerate(data, 1):
        if not isinstance(item, dict):
            raise ConfigError(f"第 {index} 项不是键值对")
        name = item.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ConfigError(f"第 {index} 项的 name 只能用小写字母、数字、- 和 _")
        if name in seen:
            raise ConfigError(f"来源 {name} 写了两次")
        seen.add(name)
        run = item.get("run")
        if not isinstance(run, list) or not run or not all(isinstance(arg, str) and arg for arg in run):
            raise ConfigError(f"{name}：run 应该是非空的字符串列表")
        env = item.get("env", [])
        if not isinstance(env, list) or not all(isinstance(e, str) and ENV_NAME.fullmatch(e) for e in env):
            raise ConfigError(f"{name}：env 应该是环境变量名的列表")
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"{name}：enabled 只能是 true 或 false")
        every = _seconds(item.get("every", "1h"), "every", name)
        timeout = _seconds(item.get("timeout", "60s"), "timeout", name)
        if every < 60:
            raise ConfigError(f"{name}：every 不能少于 1 分钟")
        if timeout > 900:
            raise ConfigError(f"{name}：timeout 不能超过 15 分钟")
        entries.append({
            "name": name, "run": json.dumps(run), "env": json.dumps(env),
            "every_s": every, "timeout_s": timeout, "enabled": int(enabled),
        })
    return entries


def sync_sources(conn: sqlite3.Connection, entries: list[dict]) -> dict:
    """enabled 只在第一次登记时生效，之后以管理端的开关为准。"""
    with nullcontext() if conn.in_transaction else db.transaction(conn):
        existing = {row["name"] for row in conn.execute("SELECT name FROM sources WHERE in_config = 1")}
        names = {entry["name"] for entry in entries}
        removed = sorted(existing - names)
        for entry in entries:
            conn.execute(
                """
                INSERT INTO sources (name, run, every_s, timeout_s, env, enabled, in_config)
                VALUES (:name, :run, :every_s, :timeout_s, :env, :enabled, 1)
                ON CONFLICT (name) DO UPDATE SET
                    run = excluded.run, every_s = excluded.every_s,
                    timeout_s = excluded.timeout_s, env = excluded.env, in_config = 1
                """,
                entry,
            )
        conn.executemany("UPDATE sources SET in_config = 0 WHERE name = ?", [(n,) for n in removed])
    return {"added": sorted(names - existing), "updated": sorted(names & existing), "removed": removed}


def reload_sources() -> dict:
    entries = load_config()
    with db.session() as conn:
        return sync_sources(conn, entries)


def _store(source: sqlite3.Row, run_id: int, result: RunResult) -> None:
    now = db.now()
    name = source["name"]
    reasons: Counter[str] = Counter()
    seen: set[tuple] = set()
    accepted = new = 0

    with db.session() as conn, db.transaction(conn):
        for _, raw in result.lines:
            parsed = parse_line(raw)
            if parsed.reason:
                reasons[parsed.reason] += 1
                continue
            if parsed.key in seen:
                continue
            seen.add(parsed.key)
            accepted += 1
            p = parsed.proxy
            row = conn.execute(
                "SELECT id FROM proxies WHERE protocol = ? AND host = ? AND port = ? AND username = ?",
                parsed.key,
            ).fetchone()
            if row is None:
                proxy_id = conn.execute(
                    """
                    INSERT INTO proxies (protocol, host, port, username, password, rotating, country,
                                         anonymity, next_check_at, first_seen_at, last_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*parsed.key, p["password"], int(p["rotating"]), p["country"], p["anonymity"], now, now, now),
                ).lastrowid
                new += 1
            else:
                proxy_id = row["id"]
                conn.execute(
                    """
                    UPDATE proxies SET last_seen_at = ?, password = ?, rotating = ?,
                        country = COALESCE(country, ?), anonymity = COALESCE(anonymity, ?)
                    WHERE id = ?
                    """,
                    (now, p["password"], int(p["rotating"]), p["country"], p["anonymity"], proxy_id),
                )
            conn.execute(
                """
                INSERT INTO proxy_sources (proxy_id, source, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (proxy_id, source) DO UPDATE SET last_seen_at = excluded.last_seen_at
                """,
                (proxy_id, name, now, now),
            )

        baseline = source["baseline"]
        if result.timed_out or result.exit_code != 0:
            status = "failed"
            if result.timed_out:
                message = "超时被终止"
            elif result.exit_code is None:
                message = "脚本无法启动"
            else:
                message = f"退出码 {result.exit_code}"
            if result.lines:
                message += f"，已输出的 {accepted:,} 条照常入库"
        elif accepted == 0:
            status = "anomaly"
            message = "输出 0 条有效代理" + (f"，平时约 {round(baseline):,} 条" if baseline else "")
        elif baseline and accepted < baseline * 0.5:
            status = "anomaly"
            message = f"有效 {accepted:,} 条，不到平时（约 {round(baseline):,} 条）的一半"
        else:
            status = "ok"
            message = ""
            baseline = accepted if baseline is None else baseline * 0.7 + accepted * 0.3

        conn.execute(
            """
            UPDATE source_runs SET finished_at = ?, status = ?, exit_code = ?, timed_out = ?,
                output_lines = ?, accepted = ?, rejected = ?, new_proxies = ?, reject_reasons = ?, log = ?
            WHERE id = ?
            """,
            (now, status, result.exit_code, int(result.timed_out), len(result.lines), accepted,
             sum(reasons.values()), new, json.dumps(reasons), result.log, run_id),
        )
        conn.execute(
            "UPDATE sources SET health = ?, baseline = ?, running_since = NULL, next_run_at = ? WHERE name = ?",
            (status, baseline, now + source["every_s"], name),
        )
        if status != "ok" and source["health"] != status:
            conn.execute(
                "INSERT INTO events (created_at, kind, subject, message) VALUES (?, ?, ?, ?)",
                (now, f"source_{status}", name, message),
            )
        if status == "ok" and source["health"] in ("anomaly", "failed"):
            conn.execute(
                "UPDATE events SET acked_at = ? WHERE subject = ? AND kind LIKE 'source_%' AND acked_at IS NULL",
                (now, name),
            )


async def collect(name: str) -> None:
    with db.session() as conn, db.transaction(conn):
        # 等待并发名额期间，脚本可能已被删除或停用。
        source = conn.execute(
            "SELECT * FROM sources WHERE name = ? AND in_config = 1 AND enabled = 1 AND running_since IS NULL",
            (name,),
        ).fetchone()
        if source is None:
            return
        started = db.now()
        conn.execute("UPDATE sources SET running_since = ? WHERE name = ?", (started, name))
        run_id = conn.execute(
            "INSERT INTO source_runs (source, started_at) VALUES (?, ?)", (name, started)
        ).lastrowid
    try:
        result = await run_source(json.loads(source["run"]), source["timeout_s"], json.loads(source["env"]))
        await asyncio.to_thread(_store, source, run_id, result)
    except BaseException as exc:
        note = "服务停止，这次运行被中断" if isinstance(exc, asyncio.CancelledError) else f"采集程序出错：{exc!r}"
        with db.session() as conn, db.transaction(conn):
            conn.execute(
                "UPDATE source_runs SET finished_at = ?, status = 'failed', log = log || ? WHERE id = ?",
                (db.now(), note, run_id),
            )
            conn.execute(
                "UPDATE sources SET running_since = NULL, health = 'failed', next_run_at = ? WHERE name = ?",
                (db.now() + source["every_s"], name),
            )
        if not isinstance(exc, Exception):
            raise
        log.exception("来源 %s 处理失败", name)


def _recover_interrupted() -> None:
    with db.session() as conn, db.transaction(conn):
        conn.execute(
            "UPDATE source_runs SET status = 'failed', finished_at = ?, log = log || ? WHERE status = 'running'",
            (db.now(), "服务重启，这次运行被中断"),
        )
        conn.execute("UPDATE sources SET running_since = NULL")


def _due(exclude: set[str]) -> list[str]:
    with db.session() as conn:
        db.beat(conn, "collector")
        rows = conn.execute(
            """
            SELECT name FROM sources
            WHERE enabled = 1 AND in_config = 1 AND running_since IS NULL AND next_run_at <= ?
            ORDER BY next_run_at
            """,
            (db.now(),),
        ).fetchall()
    return [row["name"] for row in rows if row["name"] not in exclude]


async def loop() -> None:
    _recover_interrupted()
    limit = asyncio.Semaphore(MAX_PARALLEL)
    active: set[str] = set()
    tasks: set[asyncio.Task] = set()

    async def guarded(name: str) -> None:
        try:
            async with limit:
                await collect(name)
        finally:
            active.discard(name)

    while True:
        try:
            due = await asyncio.to_thread(_due, active)
        except Exception:
            log.exception("读取到期来源失败")
            due = []
        for name in due:
            active.add(name)
            task = asyncio.create_task(guarded(name))
            tasks.add(task)
            task.add_done_callback(tasks.discard)
        await asyncio.sleep(POLL_SECONDS)
