import asyncio
import os
import signal
import sys
import time
from dataclasses import dataclass

from .db import ROOT
from .ingest import MAX_LINE_BYTES

MAX_LINES = 200_000
LOG_LIMIT = 64 * 1024
PASS_ENV = ("PATH", "LANG", "LC_ALL", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR")
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
             "http_proxy", "https_proxy", "all_proxy", "no_proxy")


@dataclass
class RunResult:
    lines: list[tuple[int, str]]
    exit_code: int | None
    timed_out: bool
    truncated: bool
    log: str
    duration_ms: int


def _environment(names: list[str]) -> tuple[dict, list[str]]:
    # Windows 网络栈需要系统目录和临时目录。采集进程不应继承管理口令。
    keys = PASS_ENV
    if os.name == "nt":
        keys += ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    env.update({key: os.environ[key] for key in PROXY_ENV if key in os.environ})
    env.setdefault("LANG", "C.UTF-8")
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    secrets = []
    for name in names:
        if name.upper() not in ("ADMIN_TOKEN", "POOL_GATEWAY_AUTH") and name in os.environ:
            env[name] = os.environ[name]
            secrets.append(os.environ[name])
    return env, secrets


def _redact(text: str, secrets: list[str]) -> str:
    for value in secrets:
        if len(value) >= 6:
            text = text.replace(value, "******")
    return text


def _kill_group(pid: int) -> None:
    """结束来源脚本及其子进程，兼容 Linux 容器和 Windows 开发机。"""
    try:
        if hasattr(os, "killpg"):
            os.killpg(pid, signal.SIGKILL)
        else:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    except (ProcessLookupError, PermissionError, OSError):
        pass


async def _read_lines(stream: asyncio.StreamReader) -> tuple[list[tuple[int, str]], bool]:
    lines: list[tuple[int, str]] = []
    buf = bytearray()
    lineno = 0
    truncated = False

    def finish_line() -> None:
        nonlocal lineno, truncated
        lineno += 1
        text = buf.decode("utf-8", "replace").strip()
        buf.clear()
        if not text:
            return
        if len(lines) < MAX_LINES:
            lines.append((lineno, text))
        else:
            truncated = True

    while chunk := await stream.read(65536):
        start = 0
        while True:
            newline = chunk.find(b"\n", start)
            end = len(chunk) if newline == -1 else newline
            room = MAX_LINE_BYTES + 1 - len(buf)
            if room > 0:
                buf += chunk[start:min(end, start + room)]
            if newline == -1:
                break
            finish_line()
            start = newline + 1
    if buf:
        finish_line()
    return lines, truncated


async def _read_tail(stream: asyncio.StreamReader) -> str:
    tail = bytearray()
    dropped = False
    while chunk := await stream.read(65536):
        tail += chunk
        if len(tail) > LOG_LIMIT:
            del tail[:-LOG_LIMIT]
            dropped = True
    text = tail.decode("utf-8", "replace")
    return ("…（前面的日志已截断）\n" + text) if dropped else text


async def run_source(command: list[str], timeout_s: int, env_names: list[str]) -> RunResult:
    """运行一个来源脚本：只传声明过的环境变量，超时连同子进程一起结束。"""
    env, secrets = _environment(env_names)
    if command[0] in ("python", "python3"):
        command = [sys.executable, *command[1:]]
    started = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            cwd=ROOT,
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return RunResult([], None, False, False, f"无法启动 {command[0]}：{exc.strerror or exc}", 0)

    stdout = asyncio.create_task(_read_lines(proc.stdout))
    stderr = asyncio.create_task(_read_tail(proc.stderr))
    timed_out = False
    try:
        await asyncio.wait_for(proc.wait(), timeout_s)
    except TimeoutError:
        timed_out = True
    except asyncio.CancelledError:
        _kill_group(proc.pid)
        stdout.cancel()
        stderr.cancel()
        raise
    _kill_group(proc.pid)
    await proc.wait()
    (lines, truncated), log = await asyncio.gather(stdout, stderr)

    if timed_out:
        log += f"\n超过 {timeout_s} 秒，已终止"
    if truncated:
        log += f"\n输出超过 {MAX_LINES:,} 行，后面的行没有处理"
    return RunResult(
        lines=[(n, _redact(text, secrets)) for n, text in lines],
        exit_code=None if timed_out else proc.returncode,
        timed_out=timed_out,
        truncated=truncated,
        log=_redact(log.strip(), secrets),
        duration_ms=int((time.monotonic() - started) * 1000),
    )
