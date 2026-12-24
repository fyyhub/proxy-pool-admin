import asyncio
import ipaddress
import logging
import os
import socket
import time
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import requests

from . import db
from .ingest import classify_ip

log = logging.getLogger(__name__)
PROBE_URL = os.environ.get("POOL_PROBE_URL", "https://api.ipify.org").strip()
_HTTP_PROBE = os.environ.get("POOL_HTTP_PROBE_URL", "").strip()
# 默认跟随 HTTPS 探针的主机，仅把协议换成 http，避免自定义探针主机时配置不一致。
HTTP_PROBE_URL = _HTTP_PROBE or (urlsplit(PROBE_URL)._replace(scheme="http").geturl() if PROBE_URL else "")
CONCURRENCY = max(1, min(64, int(os.environ.get("POOL_VALIDATE_CONCURRENCY", "24") or 24)))


@dataclass(frozen=True)
class Result:
    exit_ip: str | None = None
    latency_ms: int | None = None
    detail: str = "HTTPS 与 HTTP 探针均未通过"
    https: int | None = None
    stage: str = "https"


def public_address(host, port):
    # 校验后按数字地址连接，避免请求库再次解析不可信代理域名。
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        addresses = [ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    if not addresses or any(classify_ip(ip) for ip in addresses):
        raise ValueError("代理地址不属于公网")
    return addresses[0]


def _probe(url: str, proxy: str) -> str | None:
    """经上游代理请求纯文本出口 IP 探针，返回公网 IP；失败返回 None。"""
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.get(url, proxies={"https": proxy, "http": proxy}, timeout=(3, 4), stream=True,
                             allow_redirects=False, headers={"Accept-Encoding": "identity"}) as response:
                if response.status_code != 200:
                    return None
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    return None
                raw = response.raw.read(129, decode_content=False)
                if len(raw) > 128:
                    return None
                exit_ip = ipaddress.ip_address(raw.decode("ascii").strip())
                if classify_ip(exit_ip):
                    return None
        return str(exit_ip)
    except (ValueError, OSError, requests.RequestException):
        return None


def check(row, url=None, http_url=None):
    """先测 HTTPS CONNECT（https=1），不通过再测明文 HTTP 转发（https=0）。"""
    url = PROBE_URL if url is None else url
    http_url = HTTP_PROBE_URL if http_url is None else http_url
    started = time.monotonic()
    try:
        ip = public_address(row["host"], row["port"])
        host = f"[{ip}]" if ip.version == 6 else str(ip)
        protocol = {"socks4": "socks4a", "socks5": "socks5h"}.get(row["protocol"], row["protocol"])
        auth = ""
        if row["username"] or row["password"]:
            auth = quote(row["username"], safe="") + ":" + quote(row["password"], safe="") + "@"
        proxy = f"{protocol}://{auth}{host}:{row['port']}"
        exit_ip = _probe(url, proxy)
        if exit_ip is not None:
            return Result(exit_ip, round((time.monotonic() - started) * 1000), "HTTPS 探针通过", 1, "https")
        if http_url:
            exit_ip = _probe(http_url, proxy)
            if exit_ip is not None:
                return Result(exit_ip, round((time.monotonic() - started) * 1000), "HTTP 明文探针通过", 0, "http")
    except (ValueError, OSError, requests.RequestException):
        pass
    return Result()


def due():
    with db.session() as conn:
        db.beat(conn, "validator")
        return conn.execute("""
            SELECT id, protocol, host, port, username, password, status, fail_streak,
                   next_check_at, last_check_at, check_trigger
            FROM proxies WHERE status != 'banned' AND next_check_at <= ?
            ORDER BY check_trigger = 'manual' DESC, status = 'active' DESC,
                     status = 'new' DESC, next_check_at, id LIMIT ?
        """, (db.now(), CONCURRENCY)).fetchall()


def save(row, result):
    now = db.now()
    ok = result.exit_ip is not None
    streak = 0 if ok else row["fail_streak"] + 1
    level = 0 if ok else min(8, streak - 1)
    status = "active" if ok else ("suspect" if streak == 1 else "cooling")
    delay = 900 if ok else 60 * 2 ** level
    with db.session() as conn, db.transaction(conn):
        updated = conn.execute("""
            UPDATE proxies SET status = ?, fail_streak = ?, cool_level = ?,
                last_check_at = ?, last_ok_at = CASE WHEN ? THEN ? ELSE last_ok_at END,
                latency_ms = ?, exit_ip = ?, https = ?, next_check_at = ?, check_trigger = 'schedule',
                success_rate = COALESCE(success_rate * 0.8 + ? * 0.2, ?)
            WHERE id = ? AND status = ? AND password = ? AND next_check_at = ?
              AND last_check_at IS ? AND check_trigger = ?
        """, (status, streak, level, now, ok, now, result.latency_ms, result.exit_ip,
              result.https, now + delay, ok, ok, row["id"], row["status"], row["password"],
              row["next_check_at"], row["last_check_at"], row["check_trigger"])).rowcount
        if updated:
            conn.execute("""
                INSERT INTO checks (proxy_id, checked_at, result, stage, latency_ms, exit_ip, https, detail, trigger)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (row["id"], now, "ok" if ok else "failed", result.stage if ok else "https",
                  result.latency_ms, result.exit_ip, result.https, result.detail, row["check_trigger"]))


async def loop():
    async def heartbeat():
        while True:
            with db.session() as conn:
                db.beat(conn, "validator")
            await asyncio.sleep(15)

    async def run(row):
        try:
            result = await asyncio.to_thread(check, row, PROBE_URL, HTTP_PROBE_URL)
            await asyncio.to_thread(save, row, result)
        except Exception:
            log.exception("验证代理 #%s 时出错", row["id"])

    beat = asyncio.create_task(heartbeat())
    try:
        while True:
            rows = await asyncio.to_thread(due)
            if rows:
                await asyncio.gather(*(run(row) for row in rows))
            await asyncio.sleep(1 if rows else 5)
    finally:
        beat.cancel()
        await asyncio.gather(beat, return_exceptions=True)


def configured():
    if not PROBE_URL:
        return False
    url = urlsplit(PROBE_URL)
    if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None:
        raise ValueError("POOL_PROBE_URL 必须是受信任的 HTTPS 端点，返回纯文本出口 IP")
    if HTTP_PROBE_URL:
        plain = urlsplit(HTTP_PROBE_URL)
        if (plain.scheme != "http" or plain.hostname != url.hostname
                or plain.username is not None or plain.password is not None):
            raise ValueError("POOL_HTTP_PROBE_URL 必须指向与 POOL_PROBE_URL 相同的主机，返回纯文本出口 IP")
    return True
