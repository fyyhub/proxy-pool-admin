"""统一的代理出口：业务方连这里，网关从可用池挑一个上游转发。

只做 HTTP 代理入口（CONNECT 隧道 + 普通 http:// 请求），监听地址和认证都由环境变量控制。
"""

import asyncio
import base64
import hmac
import ipaddress
import logging
import os
import ssl
import struct
import time
from contextlib import suppress
from urllib.parse import urlsplit

from . import db
from .ingest import classify_ip

log = logging.getLogger("pool.gateway")

ENABLED = os.environ.get("POOL_GATEWAY", "1") != "0"
HOST = os.environ.get("POOL_GATEWAY_HOST", "127.0.0.1")
PORT = int(os.environ.get("POOL_GATEWAY_PORT", "8081") or 8081)
AUTH = os.environ.get("POOL_GATEWAY_AUTH", "")
ALLOW_PRIVATE = os.environ.get("POOL_GATEWAY_ALLOW_PRIVATE", "0") == "1"
CONNECT_TIMEOUT = float(os.environ.get("POOL_GATEWAY_CONNECT_TIMEOUT", "8") or 8)
TRIES = max(1, min(10, int(os.environ.get("POOL_GATEWAY_TRIES", "3") or 3)))
HEAD_LIMIT = 64 * 1024
MAX_ACTIVE = 256

STATUS_TEXT = {
    400: "Bad Request",
    407: "Proxy Authentication Required",
    431: "Request Header Fields Too Large",
    502: "Bad Gateway",
    503: "Service Unavailable",
}

_TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_TLS.check_hostname = False
_TLS.verify_mode = ssl.CERT_NONE

_bound_port: int | None = None
stats = {
    "started_at": int(time.time()),
    "requests": 0,
    "ok": 0,
    "failed": 0,
    "active": 0,
    "bytes_up": 0,
    "bytes_down": 0,
    "last_error": "",
    "last_error_at": None,
}


def state() -> dict:
    port = _bound_port or PORT
    return {
        "enabled": ENABLED,
        "host": HOST,
        "port": port,
        "url": f"http://{HOST}:{port}",
        "auth": bool(AUTH),
        "allow_private": ALLOW_PRIVATE,
        "stats": {k: v for k, v in stats.items()},
    }


# ---------- 目标与上游选择 ----------

def _target_allowed(host: str) -> bool:
    if ALLOW_PRIVATE:
        return True
    name = host.strip("[]").lower()
    if name == "localhost" or name.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        return False
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return True
    return classify_ip(ip) is None


def _parse_authority(value: str) -> tuple[str, int]:
    host, sep, raw_port = value.rpartition(":")
    if not sep:
        raise ValueError("缺少端口")
    host = host.strip("[]")
    port = int(raw_port)
    if not host or not 0 < port < 65536:
        raise ValueError("目标地址或端口不对")
    return host, port


def _candidates(exclude: set[int], limit: int, require_https: bool = False) -> list:
    # CONNECT 隧道要求上游支持 CONNECT（https=1）；明文 HTTP 转发可用仅 HTTP 节点（https=0）。
    clause = "AND https = 1" if require_https else ""
    with db.session() as conn:
        rows = conn.execute(
            f"""
            SELECT id, protocol, host, port, username, password FROM proxies
            WHERE status = 'active' AND next_check_at IS NOT NULL
              AND protocol IN ('http', 'https', 'socks4', 'socks5')
              {clause}
            ORDER BY RANDOM() LIMIT ?
            """,
            (limit + len(exclude) + 1,),
        ).fetchall()
    return [row for row in rows if row["id"] not in exclude][:limit]


def _report_failure(proxy_id: int, detail: str) -> None:
    """网关发现代理连不上，立即降级并安排验证流程复查。"""
    now = db.now()
    with db.session() as conn, db.transaction(conn):
        updated = conn.execute(
            """
            UPDATE proxies SET fail_streak = fail_streak + 1,
                status = CASE WHEN fail_streak + 1 >= 2 THEN 'cooling' ELSE 'suspect' END,
                cool_level = MIN(8, MAX(cool_level, fail_streak)),
                next_check_at = ?, last_check_at = ?
            WHERE id = ? AND status = 'active'
            """,
            (now + 60, now, proxy_id),
        ).rowcount
        if updated:
            conn.execute(
                """
                INSERT INTO checks (proxy_id, checked_at, result, stage, detail, trigger)
                VALUES (?, ?, 'failed', 'tcp', ?, 'report')
                """,
                (proxy_id, now, detail[:200]),
            )


# ---------- 上游协议握手 ----------

async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    try:
        return await asyncio.wait_for(reader.readexactly(n), CONNECT_TIMEOUT)
    except asyncio.IncompleteReadError as exc:
        raise OSError("上游代理提前断开") from exc


async def _open_upstream(proxy):
    if proxy["protocol"] == "https":
        return await asyncio.wait_for(
            asyncio.open_connection(proxy["host"], proxy["port"], ssl=_TLS, server_hostname=proxy["host"]),
            CONNECT_TIMEOUT,
        )
    return await asyncio.wait_for(asyncio.open_connection(proxy["host"], proxy["port"]), CONNECT_TIMEOUT)


async def _http_connect(reader, writer, host: str, port: int) -> None:
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\r\n".encode())
    await writer.drain()
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), CONNECT_TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        raise OSError("上游代理没有返回响应") from exc
    parts = head.split(b"\r\n", 1)[0].split(None, 2)
    if len(parts) < 2 or not parts[1].startswith(b"2"):
        code = parts[1].decode("ascii", "replace") if len(parts) > 1 else "无效响应"
        raise OSError(f"上游代理拒绝连接（{code}）")


async def _socks5_connect(reader, writer, proxy, host: str, port: int) -> None:
    user, password = proxy["username"] or "", proxy["password"] or ""
    writer.write(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
    await writer.drain()
    reply = await _read_exact(reader, 2)
    if reply[0] != 5:
        raise OSError("上游不是 SOCKS5")
    method = reply[1]
    if method == 0x02:
        if not user:
            raise OSError("SOCKS5 需要认证")
        u, p = user.encode("utf-8"), password.encode("utf-8")
        if len(u) > 255 or len(p) > 255:
            raise OSError("SOCKS5 认证信息过长")
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        if (await _read_exact(reader, 2))[1] != 0:
            raise OSError("SOCKS5 认证失败")
    elif method != 0x00:
        raise OSError("SOCKS5 没有可用的认证方式")

    try:
        ip = ipaddress.ip_address(host)
        addr = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        try:
            name = host.encode("idna")
        except UnicodeError as exc:
            raise OSError("目标域名无效") from exc
        if len(name) > 255:
            raise OSError("目标域名过长")
        addr = b"\x03" + bytes([len(name)]) + name
    writer.write(b"\x05\x01\x00" + addr + struct.pack("!H", port))
    await writer.drain()
    head = await _read_exact(reader, 4)
    if head[0] != 5 or head[1] != 0:
        raise OSError(f"SOCKS5 连接失败（代码 {head[1]}）")
    if head[3] == 1:
        await _read_exact(reader, 6)
    elif head[3] == 4:
        await _read_exact(reader, 18)
    elif head[3] == 3:
        size = (await _read_exact(reader, 1))[0]
        await _read_exact(reader, size + 2)
    else:
        raise OSError("SOCKS5 响应格式异常")


async def _socks4_connect(reader, writer, proxy, host: str, port: int) -> None:
    user = (proxy["username"] or "").encode("utf-8")[:255]
    try:
        ip = ipaddress.ip_address(host)
        if ip.version != 4:
            raise OSError("SOCKS4 不支持 IPv6 目标")
        header_ip, suffix = ip.packed, b""
    except ValueError:
        # SOCKS4a：让上游代解析域名
        try:
            name = host.encode("idna")
        except UnicodeError as exc:
            raise OSError("目标域名无效") from exc
        if len(name) > 255:
            raise OSError("目标域名过长")
        header_ip, suffix = b"\x00\x00\x00\x01", name + b"\x00"
    writer.write(b"\x04\x01" + struct.pack("!H", port) + header_ip + user + b"\x00" + suffix)
    await writer.drain()
    reply = await _read_exact(reader, 8)
    if reply[0] != 0 or reply[1] != 0x5A:
        raise OSError(f"SOCKS4 连接失败（代码 {reply[1]}）")


async def _dial(proxy, host: str, port: int):
    """经上游代理建立到 host:port 的隧道，返回 (reader, writer)。"""
    reader, writer = await _open_upstream(proxy)
    try:
        protocol = proxy["protocol"]
        if protocol in ("http", "https"):
            await _http_connect(reader, writer, host, port)
        elif protocol == "socks5":
            await _socks5_connect(reader, writer, proxy, host, port)
        elif protocol == "socks4":
            await _socks4_connect(reader, writer, proxy, host, port)
        else:
            raise OSError("不支持的代理协议")
        return reader, writer
    except BaseException:
        await _close(writer)
        raise


async def _close(writer) -> None:
    with suppress(Exception):
        writer.close()
        await writer.wait_closed()


async def _open_with_retry(host: str, port: int, require_https: bool = False):
    """依次尝试最多 TRIES 个可用代理，失败就换下一个。"""
    tried: set[int] = set()
    last_error: Exception | None = None
    for _ in range(TRIES):
        rows = await asyncio.to_thread(_candidates, tried, 1, require_https)
        if not rows:
            break
        proxy = rows[0]
        tried.add(proxy["id"])
        try:
            reader, writer = await _dial(proxy, host, port)
            return reader, writer, proxy
        except Exception as exc:
            last_error = exc
            await asyncio.to_thread(_report_failure, proxy["id"], f"网关转发失败：{type(exc).__name__}: {exc}")
    if last_error is None:
        raise OSError("池里没有可用代理")
    raise last_error


# ---------- 入口处理 ----------

def _authorized(headers: list[str]) -> bool:
    if not AUTH:
        return True
    for line in headers:
        name, _, value = line.partition(":")
        if name.strip().lower() != "proxy-authorization":
            continue
        scheme, _, token = value.strip().partition(" ")
        if scheme.lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        return hmac.compare_digest(decoded.encode("utf-8"), AUTH.encode("utf-8"))
    return False


def _clean_head(head: str, first_line: str | None = None, ensure_host: str | None = None) -> bytes:
    lines = head.split("\r\n")
    out = [first_line if first_line is not None else lines[0]]
    has_host = False
    for line in lines[1:]:
        if not line:
            continue
        name = line.partition(":")[0].strip().lower()
        if name in ("proxy-authorization", "proxy-connection"):
            continue
        if name == "host":
            has_host = True
        out.append(line)
    if ensure_host and not has_host:
        out.append(f"Host: {ensure_host}")
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin-1")


async def _send_error(writer, code: int, message: str) -> None:
    body = message.encode("utf-8")
    extra = 'Proxy-Authenticate: Basic realm="proxy-pool"\r\n' if code == 407 else ""
    head = (
        f"HTTP/1.1 {code} {STATUS_TEXT.get(code, 'Error')}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"{extra}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode("latin-1")
    with suppress(Exception):
        writer.write(head + body)
        await writer.drain()


async def _pump(src: asyncio.StreamReader, dst, counter: str) -> None:
    while chunk := await src.read(65536):
        dst.write(chunk)
        await dst.drain()
        stats[counter] += len(chunk)
    with suppress(Exception):
        if dst.can_write_eof():
            dst.write_eof()


async def _relay(client_reader, client_writer, up_reader, up_writer) -> None:
    tasks = [
        asyncio.create_task(_pump(client_reader, up_writer, "bytes_up")),
        asyncio.create_task(_pump(up_reader, client_writer, "bytes_down")),
    ]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def _record_failure(exc: Exception) -> None:
    stats["failed"] += 1
    stats["last_error"] = f"{type(exc).__name__}: {exc}"[:200]
    stats["last_error_at"] = db.now()


async def _serve_connect(reader, writer, host: str, port: int) -> None:
    try:
        up_reader, up_writer, _proxy = await _open_with_retry(host, port, require_https=True)
    except Exception as exc:
        _record_failure(exc)
        await _send_error(writer, 502, "没有可用上游代理")
        return
    stats["ok"] += 1
    try:
        writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: proxy-pool\r\n\r\n")
        await writer.drain()
        await _relay(reader, writer, up_reader, up_writer)
    finally:
        await _close(up_writer)


async def _serve_http(reader, writer, head: str, method: str, target: str, version: str) -> None:
    url = urlsplit(target)
    if url.scheme.lower() != "http" or not url.hostname:
        await _send_error(writer, 400, "只支持 http:// 绝对地址或 CONNECT 隧道")
        return
    try:
        host = url.hostname
        port = url.port or 80
    except ValueError:
        await _send_error(writer, 400, "目标地址或端口不对")
        return
    path = url.path or "/"
    if url.query:
        path = f"{path}?{url.query}"
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    # HTTP 上游代理认绝对 URI；SOCKS 上游拿到的是直连隧道，要用相对路径。
    absolute_head = _clean_head(head, ensure_host=authority)
    origin_head = _clean_head(head, first_line=f"{method} {path} {version}", ensure_host=authority)

    tried: set[int] = set()
    last_error: Exception | None = None
    for _ in range(TRIES):
        rows = await asyncio.to_thread(_candidates, tried, 1)
        if not rows:
            break
        proxy = rows[0]
        tried.add(proxy["id"])
        up_writer = None
        try:
            if proxy["protocol"] in ("http", "https"):
                up_reader, up_writer = await _open_upstream(proxy)
                payload = absolute_head
            else:
                up_reader, up_writer = await _dial(proxy, host, port)
                payload = origin_head
            up_writer.write(payload)
            await up_writer.drain()
        except Exception as exc:
            last_error = exc
            await asyncio.to_thread(_report_failure, proxy["id"], f"网关转发失败：{type(exc).__name__}: {exc}")
            if up_writer is not None:
                await _close(up_writer)
            continue
        stats["ok"] += 1
        try:
            await _relay(reader, writer, up_reader, up_writer)
        finally:
            await _close(up_writer)
        return
    _record_failure(last_error or OSError("池里没有可用代理"))
    await _send_error(writer, 502, "没有可用上游代理")


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    if stats["active"] >= MAX_ACTIVE:
        await _send_error(writer, 503, "网关连接数已满")
        await _close(writer)
        return
    stats["active"] += 1
    try:
        with suppress(TimeoutError):
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            except asyncio.IncompleteReadError:
                return
            except asyncio.LimitOverrunError:
                await _send_error(writer, 431, "请求头过大")
                return
            if len(raw) > HEAD_LIMIT:
                await _send_error(writer, 431, "请求头过大")
                return
            head = raw.decode("latin-1")
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                await _send_error(writer, 400, "请求行格式不对")
                return
            method, target, version = parts
            if not _authorized(lines[1:]):
                stats["requests"] += 1
                stats["failed"] += 1
                stats["last_error"] = "407 需要代理认证"
                stats["last_error_at"] = db.now()
                await _send_error(writer, 407, "需要代理认证")
                return
            stats["requests"] += 1
            if method.upper() == "CONNECT":
                try:
                    host, port = _parse_authority(target)
                except ValueError as exc:
                    await _send_error(writer, 400, str(exc))
                    return
                if not _target_allowed(host):
                    await _send_error(writer, 400, "目标是内网或本机地址，已拒绝")
                    return
                await _serve_connect(reader, writer, host, port)
            else:
                url = urlsplit(target)
                if url.scheme.lower() != "http" or not url.hostname:
                    await _send_error(writer, 400, "只支持 http:// 绝对地址或 CONNECT 隧道")
                    return
                if not _target_allowed(url.hostname):
                    await _send_error(writer, 400, "目标是内网或本机地址，已拒绝")
                    return
                await _serve_http(reader, writer, head, method, target, version)
    except (ConnectionError, OSError):
        pass
    except Exception:
        log.exception("处理网关请求时出错")
    finally:
        stats["active"] -= 1
        await _close(writer)


# ---------- 生命周期 ----------

async def loop() -> None:
    global _bound_port
    server = None
    while server is None:
        try:
            server = await asyncio.start_server(handle_client, HOST, PORT, limit=HEAD_LIMIT)
        except OSError as exc:
            log.error("网关无法监听 %s:%s：%s", HOST, PORT, exc)
            await asyncio.sleep(10)
    sockets = server.sockets or []
    if sockets:
        _bound_port = sockets[0].getsockname()[1]
    log.info("网关代理已监听 %s:%s（%s）", HOST, _bound_port or PORT, "需要认证" if AUTH else "未启用认证")
    try:
        async with server:
            while True:
                with db.session() as conn:
                    db.beat(conn, "gateway")
                await asyncio.sleep(15)
    finally:
        _bound_port = None
