import asyncio
import hmac
import io
import json
import os
import time
from collections import Counter
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import admin_scripts, collector, db, gateway
from .collector import ConfigError, reload_sources
from .ingest import NOTES, REJECT, mask_raw, parse_line, parse_text_line
from .runner import run_source

TOKEN = os.environ.get("ADMIN_TOKEN", "")
HOSTS = {
    host.strip().lower()
    for host in os.environ.get("ADMIN_HOSTS", "127.0.0.1,localhost,[::1]").split(",")
    if host.strip()
}
ADMIN_DIR = db.ROOT / "admin"
STATUSES = ("new", "active", "suspect", "cooling", "banned")
FLOWS = ("collector", "validator", "gateway")
ONLINE_WITHIN_S = 60
DRYRUN_ROWS = 2000
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

dryrun_lock = asyncio.Lock()


def _hostname(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("["):
        return value[: value.find("]") + 1]
    return value.partition(":")[0]


def require_admin(request: Request) -> None:
    """Host 校验挡住 DNS 重绑定，口令挡住本机上的其他程序。"""
    if _hostname(request.headers.get("host", "")) not in HOSTS:
        raise HTTPException(403, "这个 Host 不在 ADMIN_HOSTS 里")
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(token.encode(), TOKEN.encode()):
        raise HTTPException(401, "口令不对", headers={"WWW-Authenticate": "Bearer"})


router = APIRouter(prefix="/admin/api", dependencies=[Depends(require_admin)])
router.include_router(admin_scripts.router)


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SettingsIn(Body):
    min_active: int = Field(ge=0, le=1_000_000)
    min_https: int = Field(ge=0, le=1_000_000)


class DryRunIn(Body):
    source: str = Field(min_length=1, max_length=64)


class BanIn(Body):
    reason: str = Field(default="", max_length=200)


class ImportIn(Body):
    text: str = Field(min_length=1, max_length=8_000_000)
    protocol: Literal["http", "https", "socks4", "socks5"] = "http"


class SourceFileIn(Body):
    text: str = Field(min_length=1, max_length=admin_scripts.MAX_CONFIG_CHARS)
    revision: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


def _labelled(counts: Counter | dict, labels: dict) -> list[dict]:
    ordered = sorted(counts.items(), key=lambda item: -item[1])
    return [{"code": code, "label": labels.get(code, code), "count": n} for code, n in ordered]


def _flows(conn, now: int) -> dict:
    beats = {row["name"]: row["beat_at"] for row in conn.execute("SELECT name, beat_at FROM heartbeats")}
    return {
        name: {"beat_at": beats.get(name), "online": name in beats and now - beats[name] <= ONLINE_WITHIN_S}
        for name in FLOWS
    }


def _get_source(conn, name: str):
    row = conn.execute("SELECT * FROM sources WHERE name = ?", (name,)).fetchone()
    if row is None:
        raise HTTPException(404, "没有这个来源")
    return row


def _get_proxy(conn, proxy_id: int):
    row = conn.execute("SELECT id, status FROM proxies WHERE id = ?", (proxy_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "没有这个代理")
    return row


@router.get("/session")
def session_check():
    return {"ok": True}


@router.get("/overview")
def overview():
    now = db.now()
    with db.session() as conn:
        counts = dict.fromkeys(STATUSES, 0)
        for row in conn.execute("SELECT status, COUNT(*) AS n FROM proxies GROUP BY status"):
            counts[row["status"]] = row["n"]
        kinds = [dict(row) for row in conn.execute(
            """
            SELECT protocol, COUNT(*) AS active, COALESCE(SUM(https = 1), 0) AS https
            FROM proxies WHERE status = 'active'
            GROUP BY protocol ORDER BY active DESC
            """
        )]
        trend = [dict(row) for row in conn.execute(
            """
            SELECT taken_at AS t, SUM(active) AS active,
                   SUM(CASE WHEN https = 1 THEN active ELSE 0 END) AS https
            FROM pool_stats WHERE taken_at > ?
            GROUP BY taken_at ORDER BY taken_at
            """,
            (now - 86400,),
        )]
        settings = {
            row["key"]: int(row["value"])
            for row in conn.execute("SELECT key, value FROM settings")
            if row["key"] in db.DEFAULT_SETTINGS
        }
        alerts = [dict(row) for row in conn.execute(
            """
            SELECT id, created_at, kind, subject, message FROM events
            WHERE acked_at IS NULL ORDER BY created_at DESC LIMIT 20
            """
        )]
        sources = dict(conn.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(enabled), 0) AS enabled,
                   COALESCE(SUM(enabled AND health = 'ok'), 0) AS ok,
                   COALESCE(SUM(enabled AND health = 'anomaly'), 0) AS anomaly,
                   COALESCE(SUM(enabled AND health = 'failed'), 0) AS failed,
                   COALESCE(SUM(running_since IS NOT NULL), 0) AS running
            FROM sources WHERE in_config = 1
            """
        ).fetchone())
        checker = dict(conn.execute(
            """
            SELECT (SELECT MAX(checked_at) FROM checks) AS last_check_at,
                   (SELECT COUNT(*) FROM checks WHERE checked_at > :hour_ago) AS checks_1h,
                   (SELECT COUNT(*) FROM proxies WHERE next_check_at <= :now) AS due,
                   (SELECT MAX(:now - next_check_at) FROM proxies
                     WHERE status = 'active' AND next_check_at <= :now) AS active_lag_s
            """,
            {"now": now, "hour_ago": now - 3600},
        ).fetchone())
        flows = _flows(conn, now)
    return {
        "now": now,
        "counts": counts,
        "total": sum(counts.values()),
        "kinds": kinds,
        "https_active": sum(kind["https"] for kind in kinds),
        "trend": trend,
        "settings": settings,
        "alerts": alerts,
        "sources": sources,
        "checker": checker,
        "flows": flows,
        "gateway": gateway.state(),
    }


@router.put("/settings")
def update_settings(body: SettingsIn):
    with db.session() as conn, db.transaction(conn):
        conn.executemany(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [("min_active", str(body.min_active)), ("min_https", str(body.min_https))],
        )
    return body


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: int):
    with db.session() as conn:
        changed = conn.execute(
            "UPDATE events SET acked_at = ? WHERE id = ? AND acked_at IS NULL", (db.now(), alert_id)
        ).rowcount
    if not changed:
        raise HTTPException(404, "告警不存在或已经确认过")
    return {"message": "已确认"}


SOURCE_STATS = """
WITH recent AS (
    SELECT ps.proxy_id, ps.source
    FROM proxy_sources ps JOIN sources s ON s.name = ps.source
    WHERE s.in_config = 1 AND ps.last_seen_at >= :now - MAX(86400, 2 * s.every_s)
),
spread AS (SELECT proxy_id, COUNT(*) AS n FROM recent GROUP BY proxy_id)
SELECT r.source,
       COUNT(*) AS listed,
       SUM(p.status = 'active') AS listed_active,
       SUM(p.status = 'active' AND spread.n = 1) AS unique_active
FROM recent r
JOIN proxies p ON p.id = r.proxy_id
JOIN spread ON spread.proxy_id = r.proxy_id
GROUP BY r.source
"""


def _run_out(run, with_log: bool = False) -> dict:
    out = {key: run[key] for key in (
        "id", "started_at", "finished_at", "status", "exit_code",
        "output_lines", "accepted", "rejected", "new_proxies",
    )}
    out["timed_out"] = bool(run["timed_out"])
    out["reject_reasons"] = _labelled(json.loads(run["reject_reasons"]), REJECT)
    if with_log:
        out["log"] = run["log"]
    return out


@router.get("/sources/file")
def read_sources_file():
    with admin_scripts.configuration_lock:
        path = collector.config_path()
        if not path.exists():
            raise HTTPException(404, "sources.yaml 不存在")
        try:
            text = collector.read_config(path)
        except ConfigError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"path": str(path), "text": text, "revision": admin_scripts.config_revision(text)}


@router.put("/sources/file")
def write_sources_file(body: SourceFileIn):
    with admin_scripts.configuration_change() as (conn, undo):
        if body.revision and body.revision != admin_scripts.config_revision(collector.read_config()):
            raise HTTPException(409, "来源配置已更新，请刷新页面后再编辑")
        entries = collector.parse_config(body.text)
        if not entries:
            raise ConfigError("sources.yaml 至少要有一个来源")
        result = admin_scripts.save_sources(conn, undo, body.text, entries)
    return {"message": "sources.yaml 已保存并重新加载", **result}


@router.post("/proxies/import")
def import_proxies(body: ImportIn):
    lines = body.text.splitlines()
    accepted = rejected = duplicates = new = 0
    reasons: Counter[str] = Counter()
    now = db.now()
    with db.session() as conn, db.transaction(conn):
        for raw in lines:
            parsed = parse_text_line(raw, body.protocol)
            if parsed.reason:
                rejected += 1
                reasons[parsed.reason] += 1
                continue
            key = parsed.key
            if conn.execute("SELECT 1 FROM proxies WHERE protocol = ? AND host = ? AND port = ? AND username = ?", key).fetchone():
                duplicates += 1
                continue
            p = parsed.proxy
            proxy_id = conn.execute("""
                INSERT INTO proxies (protocol, host, port, username, password, rotating, country, anonymity, next_check_at, first_seen_at, last_seen_at, check_trigger)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'manual')
            """, (*key, p["password"], int(p["rotating"]), p["country"], p["anonymity"], now, now, now)).lastrowid
            new += 1
        if new:
            conn.execute("INSERT INTO events (created_at, kind, subject, message) VALUES (?, 'manual_import', 'manual', ?)", (now, f"网页导入 {new:,} 条代理，等待验证"))
    return {"message": f"导入完成：新增 {new:,} 条，重复 {duplicates:,} 条，拒绝 {rejected:,} 条", "new": new, "duplicates": duplicates, "rejected": rejected, "reasons": _labelled(reasons, REJECT)}


@router.get("/sources")
def list_sources():
    now = db.now()
    file_path = str(collector.config_path())
    with db.session() as conn:
        # 切换启用状态时保留原行位置，避免下一条来源跳到刚点击的按钮下方。
        rows = conn.execute("SELECT * FROM sources ORDER BY in_config DESC, name").fetchall()
        last_runs = {row["source"]: row for row in conn.execute(
            """
            SELECT r.* FROM source_runs r
            JOIN (SELECT source, MAX(id) AS id FROM source_runs WHERE status != 'running' GROUP BY source) latest
              ON latest.id = r.id
            """
        )}
        stats = {row["source"]: row for row in conn.execute(SOURCE_STATS, {"now": now})}
        flows = _flows(conn, now)

    sources = []
    for row in rows:
        stat = stats.get(row["name"])
        run = last_runs.get(row["name"])
        sources.append({
            "name": row["name"],
            "file_path": file_path,
            "enabled": bool(row["enabled"]),
            "in_config": bool(row["in_config"]),
            "health": row["health"],
            "run": json.loads(row["run"]),
            "env": json.loads(row["env"]),
            "every_s": row["every_s"],
            "timeout_s": row["timeout_s"],
            "running_since": row["running_since"],
            "next_run_at": row["next_run_at"],
            "baseline": None if row["baseline"] is None else round(row["baseline"]),
            "last_run": _run_out(run) if run else None,
            "listed": stat["listed"] if stat else 0,
            "listed_active": stat["listed_active"] if stat else 0,
            "unique_active": stat["unique_active"] if stat else 0,
        })
    return {"now": now, "collector": flows["collector"], "sources": sources}


@router.get("/sources/{name}/runs")
def source_runs(name: str, limit: int = Query(20, ge=1, le=100)):
    with db.session() as conn:
        _get_source(conn, name)
        rows = conn.execute(
            "SELECT * FROM source_runs WHERE source = ? ORDER BY id DESC LIMIT ?", (name, limit)
        ).fetchall()
    return {"runs": [_run_out(row) for row in rows]}


@router.get("/runs/{run_id}")
def run_detail(run_id: int):
    with db.session() as conn:
        row = conn.execute("SELECT * FROM source_runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "没有这次运行")
    return {"source": row["source"], **_run_out(row, with_log=True)}


@router.post("/sources/reload")
def reload_config():
    try:
        with admin_scripts.configuration_lock:
            return reload_sources()
    except ConfigError as exc:
        raise HTTPException(400, str(exc)) from None


@router.post("/sources/{name}/run", status_code=202)
def run_now(name: str):
    with db.session() as conn:
        source = _get_source(conn, name)
        if not source["in_config"]:
            raise HTTPException(409, "sources.yaml 里已经没有这个来源")
        if not source["enabled"]:
            raise HTTPException(409, "来源已停用。想先看看输出，用试运行")
        if source["running_since"]:
            raise HTTPException(409, "正在运行，等这次结束")
        conn.execute("UPDATE sources SET next_run_at = 0 WHERE name = ?", (name,))
        online = _flows(conn, db.now())["collector"]["online"]
    if online:
        return {"message": "已排队，采集流程几秒内会执行"}
    return {"message": "已排队，但采集流程现在没有运行，启动后才会执行"}


def _set_enabled(name: str, enabled: bool) -> dict:
    with db.session() as conn, db.transaction(conn):
        source = _get_source(conn, name)
        if enabled and not source["in_config"]:
            raise HTTPException(409, "sources.yaml 里已经没有这个来源")
        conn.execute("UPDATE sources SET enabled = ? WHERE name = ?", (int(enabled), name))
    message = f"{name} 已启用" if enabled else f"{name} 已停用，正在进行的运行不受影响"
    return {"message": message, "enabled": enabled}


@router.post("/sources/{name}/enable")
def enable_source(name: str):
    return _set_enabled(name, True)


@router.post("/sources/{name}/disable")
def disable_source(name: str):
    return _set_enabled(name, False)


@router.post("/sources/{name}/accept-baseline")
def accept_baseline(name: str):
    with db.session() as conn, db.transaction(conn):
        _get_source(conn, name)
        run = conn.execute(
            """
            SELECT accepted FROM source_runs
            WHERE source = ? AND status IN ('ok', 'anomaly')
            ORDER BY id DESC LIMIT 1
            """,
            (name,),
        ).fetchone()
        if run is None or run["accepted"] == 0:
            raise HTTPException(409, "最近一次正常退出的运行没有有效代理，不能当作基准")
        conn.execute("UPDATE sources SET baseline = ?, health = 'ok' WHERE name = ?", (run["accepted"], name))
        conn.execute(
            "UPDATE events SET acked_at = ? WHERE subject = ? AND kind LIKE 'source_%' AND acked_at IS NULL",
            (db.now(), name),
        )
    return {"message": f"以后按约 {run['accepted']:,} 条判断是否异常"}


def _dryrun_source(name: str):
    with admin_scripts.configuration_lock, db.session() as conn:
        source = _get_source(conn, name)
        if not source["in_config"]:
            raise HTTPException(409, "sources.yaml 里已经没有这个来源")
        admin_scripts.dryrun_paths.update(admin_scripts.script_paths(source))
    return source


def _dryrun_report(source, result) -> dict:
    reasons: Counter[str] = Counter()
    notes: Counter[str] = Counter()
    seen: set[tuple] = set()
    flagged: list[dict] = []
    plain: list[dict] = []
    accepted = duplicates = 0

    for lineno, raw in result.lines:
        parsed = parse_text_line(raw)
        row = {"n": lineno, "raw": mask_raw(raw)[:500]}
        if parsed.reason:
            reasons[parsed.reason] += 1
            row |= {"status": "rejected", "reason": parsed.reason,
                    "label": REJECT[parsed.reason], "detail": parsed.detail}
        else:
            notes.update(code for code, _ in parsed.notes)
            row["notes"] = [{"code": c, "label": NOTES[c], "text": t} for c, t in parsed.notes]
            if parsed.key in seen:
                duplicates += 1
                row["status"] = "duplicate"
            else:
                seen.add(parsed.key)
                accepted += 1
                proxy = {k: v for k, v in parsed.proxy.items() if k != "password"}
                proxy["has_password"] = bool(parsed.proxy["password"])
                row |= {"status": "accepted", "proxy": proxy, "key": parsed.key}
        target = flagged if row["status"] != "accepted" or row.get("notes") else plain
        if len(target) < DRYRUN_ROWS:
            target.append(row)

    with db.session() as conn:
        known = {
            key for key in seen
            if conn.execute(
                "SELECT 1 FROM proxies WHERE protocol = ? AND host = ? AND port = ? AND username = ?", key
            ).fetchone()
        }
    shown = flagged + plain[: max(0, DRYRUN_ROWS - len(flagged))]
    for row in shown:
        if "key" in row:
            row["known"] = row.pop("key") in known
    shown.sort(key=lambda row: row["n"])

    return {
        "source": source["name"],
        "command": json.loads(source["run"]),
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "duration_ms": result.duration_ms,
        "truncated": result.truncated,
        "log": result.log,
        "summary": {
            "lines": len(result.lines),
            "accepted": accepted,
            "rejected": sum(reasons.values()),
            "duplicates": duplicates,
            "known": len(known),
            "new": accepted - len(known),
        },
        "reasons": _labelled(reasons, REJECT),
        "notes": _labelled(notes, NOTES),
        "rows": shown,
    }


@router.post("/dryrun")
async def dryrun(body: DryRunIn):
    """只运行 sources.yaml 里登记过的来源，结果不入库。"""
    if dryrun_lock.locked():
        raise HTTPException(409, "已经有一个试运行在进行，等它结束")
    async with dryrun_lock:
        try:
            source = await asyncio.to_thread(_dryrun_source, body.source)
            result = await run_source(json.loads(source["run"]), source["timeout_s"], json.loads(source["env"]))
        finally:
            admin_scripts.dryrun_paths.clear()
        return await asyncio.to_thread(_dryrun_report, source, result)


LIST_COLUMNS = """
    id, protocol, host, port, username, password != '' AS has_password, rotating, status, https,
    exit_ip, country, latency_ms, success_rate, fail_streak, cool_level,
    last_check_at, next_check_at, first_seen_at
"""
SORTS = {
    "recent": "last_check_at IS NULL, last_check_at DESC, id DESC",
    "latency": "latency_ms IS NULL, latency_ms, id",
    "success": "success_rate IS NULL, success_rate DESC, id",
    "next_check": "next_check_at IS NULL, next_check_at, id",
    "first_seen": "first_seen_at DESC, id DESC",
}
HTTPS_FILTERS = {"yes": "https = 1", "no": "https = 0", "unknown": "https IS NULL"}


def _proxy_out(row) -> dict:
    out = dict(row)
    out["has_password"] = bool(out["has_password"])
    out["rotating"] = bool(out["rotating"])
    if out["success_rate"] is not None:
        out["success_rate"] = round(out["success_rate"], 3)
    return out


def _like_prefix(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class ProxyFilters(BaseModel):
    protocol: Literal["http", "https", "socks4", "socks5"] | None = None
    https: Literal["yes", "no", "unknown"] | None = None
    country: str | None = Field(None, max_length=64)
    exit_ip: str | None = Field(None, max_length=64)
    q: str | None = Field(None, max_length=100)
    sort: Literal["recent", "latency", "success", "next_check", "first_seen"] = "recent"


class ProxyListQuery(ProxyFilters):
    status: Literal["new", "active", "suspect", "cooling", "banned"] | None = None
    page: int = Field(1, ge=1, le=10_000)
    page_size: int = Field(50, ge=10, le=200)


def _proxy_where(filters: ProxyFilters, status: str | None) -> tuple[str, dict]:
    where, params = [], {}
    for column, value in (
        ("status", status), ("protocol", filters.protocol), ("country", filters.country), ("exit_ip", filters.exit_ip),
    ):
        if value:
            where.append(f"{column} = :{column}")
            params[column] = value
    if filters.https:
        where.append(HTTPS_FILTERS[filters.https])
    if filters.q and filters.q.strip():
        where.append("(host LIKE :q ESCAPE '\\' OR exit_ip LIKE :q ESCAPE '\\')")
        params["q"] = _like_prefix(filters.q.strip())
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    return clause, params


@router.get("/proxies")
def list_proxies(query: Annotated[ProxyListQuery, Query()]):
    clause, params = _proxy_where(query, query.status)
    page, page_size = query.page, query.page_size
    with db.session() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM proxies {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT {LIST_COLUMNS},
                   (SELECT COUNT(*) FROM proxy_sources ps WHERE ps.proxy_id = proxies.id) AS source_count
            FROM proxies {clause}
            ORDER BY {SORTS[query.sort]}
            LIMIT :limit OFFSET :offset
            """,
            params | {"limit": page_size, "offset": (page - 1) * page_size},
        ).fetchall()
        countries = [row["country"] for row in conn.execute(
            "SELECT country FROM proxies WHERE country IS NOT NULL GROUP BY country ORDER BY COUNT(*) DESC LIMIT 80"
        )]
    return {
        "now": db.now(),
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_proxy_out(row) for row in rows],
        "countries": countries,
    }


@router.get("/proxies/export", response_class=PlainTextResponse)
def export_proxies(filters: Annotated[ProxyFilters, Query()]):
    # 只导出当前可用的入口地址。不同认证账号共用同一入口时只写一行。
    clause, params = _proxy_where(filters, "active")
    output = io.BytesIO()
    count = 0
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT DISTINCT protocol, host, port FROM proxies {clause} ORDER BY {SORTS[filters.sort]}",
            params,
        )
        for row in rows:
            host = row["host"]
            if ":" in host:
                host = f"[{host}]"
            output.write(f"{row['protocol']}://{host}:{row['port']}\n".encode("utf-8"))
            count += 1
    filename = time.strftime("active-proxies-%Y%m%d-%H%M%S.txt")
    return PlainTextResponse(output.getvalue(), headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Export-Count": str(count),
    })


@router.get("/proxies/{proxy_id}")
def proxy_detail(proxy_id: int):
    now = db.now()
    with db.session() as conn:
        row = conn.execute(
            f"SELECT {LIST_COLUMNS}, anonymity, last_ok_at, last_seen_at, ban_reason FROM proxies WHERE id = ?",
            (proxy_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(404, "没有这个代理")
        sources = [dict(r) for r in conn.execute(
            "SELECT source, first_seen_at, last_seen_at FROM proxy_sources WHERE proxy_id = ? ORDER BY first_seen_at",
            (proxy_id,),
        )]
        checks = [dict(r) for r in conn.execute(
            """
            SELECT checked_at, result, stage, latency_ms, exit_ip, https, detail, trigger
            FROM checks WHERE proxy_id = ? ORDER BY checked_at DESC LIMIT 100
            """,
            (proxy_id,),
        )]
        cooldowns, same_exit_ip = [], 0
        if row["exit_ip"]:
            cooldowns = [dict(r) for r in conn.execute(
                "SELECT domain, until, reason FROM target_cooldowns WHERE exit_ip = ? AND until > ? ORDER BY until DESC",
                (row["exit_ip"], now),
            )]
            same_exit_ip = conn.execute(
                "SELECT COUNT(*) FROM proxies WHERE exit_ip = ? AND id != ?", (row["exit_ip"], proxy_id)
            ).fetchone()[0]
    return {
        "now": now,
        "proxy": _proxy_out(row),
        "sources": sources,
        "checks": checks,
        "cooldowns": cooldowns,
        "same_exit_ip": same_exit_ip,
    }


@router.post("/proxies/{proxy_id}/recheck")
def recheck_proxy(proxy_id: int):
    with db.session() as conn:
        if _get_proxy(conn, proxy_id)["status"] == "banned":
            raise HTTPException(409, "拉黑的代理不再检查，先解除拉黑")
        conn.execute("UPDATE proxies SET next_check_at = ?, check_trigger = 'manual' WHERE id = ?", (db.now(), proxy_id))
        online = _flows(conn, db.now())["validator"]["online"]
    if online:
        return {"message": "已安排复查，验证流程下一轮会处理"}
    return {"message": "已安排复查，但验证流程现在没有运行"}


@router.post("/proxies/{proxy_id}/ban")
def ban_proxy(proxy_id: int, body: BanIn):
    reason = body.reason.strip() or "未填写原因"
    with db.session() as conn:
        _get_proxy(conn, proxy_id)
        conn.execute(
            "UPDATE proxies SET status = 'banned', next_check_at = NULL, ban_reason = ? WHERE id = ?",
            (f"手动拉黑：{reason}", proxy_id),
        )
    return {"message": "已拉黑，不再提供给爬虫"}


@router.post("/proxies/{proxy_id}/unban")
def unban_proxy(proxy_id: int):
    with db.session() as conn:
        if _get_proxy(conn, proxy_id)["status"] != "banned":
            raise HTTPException(409, "这个代理没有被拉黑")
        conn.execute(
            """
            UPDATE proxies SET status = 'new', next_check_at = ?, fail_streak = 0,
                cool_level = 0, ban_reason = NULL
            WHERE id = ?
            """,
            (db.now(), proxy_id),
        )
    return {"message": "已解除拉黑，按新代理重新验证"}


def install(app: FastAPI) -> None:
    if len(TOKEN) < 16:
        raise RuntimeError(
            "管理端需要口令：设置环境变量 ADMIN_TOKEN（至少 16 个字符），"
            'Linux 上可以用 python -c "import secrets; print(secrets.token_urlsafe(32))" 生成'
        )
    app.include_router(router)

    @app.get("/admin", include_in_schema=False)
    def admin_root():
        return RedirectResponse("/admin/")

    app.mount("/admin", StaticFiles(directory=ADMIN_DIR, html=True), name="admin")

    @app.middleware("http")
    async def admin_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/admin"):
            response.headers.update(SECURITY_HEADERS)
            api = request.url.path.startswith("/admin/api/")
            response.headers["Cache-Control"] = "no-store" if api else "no-cache"
        return response
