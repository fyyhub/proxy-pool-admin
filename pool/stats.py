import asyncio
import logging

from . import db

KEEP_STATS_S = 8 * 86400
KEEP_CHECKS_S = 7 * 86400
log = logging.getLogger("pool.stats")


def snapshot() -> None:
    """记一次各协议的可用数量，总览页用它画 24 小时曲线。"""
    taken_at = db.now() // 60 * 60
    with db.session() as conn, db.transaction(conn):
        rows = conn.execute(
            """
            SELECT protocol, COALESCE(https, 0) AS https, COUNT(*) AS active
            FROM proxies WHERE status = 'active'
            GROUP BY protocol, COALESCE(https, 0)
            """
        ).fetchall()
        values = [(taken_at, r["protocol"], r["https"], r["active"]) for r in rows] or [(taken_at, "http", 0, 0)]
        conn.executemany(
            "INSERT OR REPLACE INTO pool_stats (taken_at, protocol, https, active) VALUES (?, ?, ?, ?)",
            values,
        )
        conn.execute("DELETE FROM pool_stats WHERE taken_at < ?", (taken_at - KEEP_STATS_S,))
        conn.execute("DELETE FROM checks WHERE checked_at < ?", (taken_at - KEEP_CHECKS_S,))


async def loop(interval_s: int = 600) -> None:
    while True:
        try:
            await asyncio.to_thread(snapshot)
        except Exception:
            log.exception("记录可用数量失败")
        await asyncio.sleep(interval_s)
