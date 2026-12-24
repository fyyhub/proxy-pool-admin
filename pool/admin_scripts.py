import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import tempfile
import tokenize
from collections import defaultdict
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from . import collector, db, source_yaml

router = APIRouter(prefix="/scripts")
configuration_lock = Lock()
dryrun_paths: set[Path] = set()
ScriptKind = Literal["builtin", "custom"]
DIRECTORIES: dict[ScriptKind, Path] = {"builtin": Path("sources"), "custom": Path("data/scripts")}
FILENAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\.py")
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])\.py")
MAX_BYTES = 128 * 1024
MAX_CONFIG_CHARS = 128_000


class ScriptContent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=MAX_BYTES)


class ScriptCreate(ScriptContent):
    name: str = Field(max_length=66)
    enabled: bool = False


class ScriptUpdate(ScriptContent):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")


class ScriptPush(ScriptContent):
    name: str = Field(max_length=66)
    revision: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


def _valid_name(name: str) -> bool:
    return bool(FILENAME.fullmatch(name) and not WINDOWS_DEVICE.fullmatch(name))


def _directory(kind: ScriptKind) -> Path:
    path = db.ROOT / DIRECTORIES[kind]
    if path.resolve() != path or path.is_symlink():
        raise HTTPException(409, "脚本目录必须是项目内的实际目录")
    return path


def _path(kind: ScriptKind, name: str) -> Path:
    if not _valid_name(name):
        raise HTTPException(400, "脚本名须以小写字母或数字开头，可用小写字母、数字、下划线和连字符，并以 .py 结尾")
    return _directory(kind) / name


def _file_info(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info if stat.S_ISREG(info.st_mode) else None


def _read_script(path: Path) -> bytes:
    if _file_info(path) is None:
        raise HTTPException(404, "找不到这个脚本")
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise HTTPException(404, "找不到这个脚本") from None
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "脚本最大为 128 KiB")
    return data


def _metadata(kind: ScriptKind, path: Path, info: os.stat_result, references: dict) -> dict:
    return {
        "kind": kind,
        "name": path.name,
        "path": (DIRECTORIES[kind] / path.name).as_posix(),
        "updated_at": info.st_mtime,
        "sources": sorted(references.get(path, ())),
    }


def script_paths(entry) -> set[Path]:
    return {
        Path(os.path.abspath(db.ROOT / arg))
        for arg in json.loads(entry["run"])
        if arg.lower().endswith(".py") and "\0" not in arg
    }


def _references(entries) -> dict[Path, set[str]]:
    references = defaultdict(set)
    for entry in entries:
        for path in script_paths(entry):
            references[path].add(entry["name"])
    return references


def validate_references(entries: list[dict]) -> None:
    directory = db.ROOT / DIRECTORIES["custom"]
    for path, names in _references(entries).items():
        if path.parent == directory and _file_info(_path("custom", path.name)) is None:
            raise collector.ConfigError(f"{'、'.join(sorted(names))} 引用的自定义脚本 {path.name} 不存在")


def _source_references() -> dict[Path, set[str]]:
    try:
        entries = collector.load_config()
    except collector.ConfigError:
        entries = []
    with db.session() as conn:
        entries.extend(conn.execute("SELECT name, run FROM sources WHERE in_config = 1 OR running_since IS NOT NULL"))
    return _references(entries)


def _script_bytes(text: str, name: str) -> bytes:
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise HTTPException(400, "脚本须使用 UTF-8 编码") from None
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "脚本最大为 128 KiB")
    try:
        decoded = data.decode("utf-8-sig")
        # Python 会按文件内的编码声明读取字节，须与编辑器显示一致。
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        if data.decode(encoding) != decoded:
            raise HTTPException(400, "脚本的编码声明与 UTF-8 文件内容不符")
        compile(data, name, "exec")
    except SyntaxError as exc:
        line = f"第 {exc.lineno} 行，" if exc.lineno else ""
        raise HTTPException(400, f"Python 语法错误（{line}{exc.msg}）") from None
    except UnicodeError:
        raise HTTPException(400, "脚本的编码声明与 UTF-8 文件内容不符") from None
    return data


def _save(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    candidate = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            candidate = Path(tmp.name)
            tmp.write(data)
        os.replace(candidate, path)
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)


def _revision(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_revision(path: Path, revision: str) -> bytes:
    data = _read_script(path)
    if _revision(data) != revision:
        raise HTTPException(409, "脚本已被修改，请刷新页面查看最新版本")
    return data


@contextmanager
def configuration_change():
    # 采集任务也在写事务内领取，必须等脚本、YAML 和来源表全部更新后才能启动。
    try:
        with configuration_lock, ExitStack() as undo, db.session() as conn:
            with db.transaction(conn):
                yield conn, undo
            undo.pop_all()
    except collector.ConfigError as exc:
        raise HTTPException(400, str(exc)) from None
    except (OSError, sqlite3.Error) as exc:
        raise HTTPException(500, f"更新来源失败：{exc}") from None


def config_revision(text: str) -> str:
    return _revision(text.encode("utf-8"))


def save_sources(conn, undo: ExitStack, text: str, entries: list[dict]) -> dict:
    validate_references(entries)
    path = collector.SOURCES_FILE
    original = path.read_bytes() if path.exists() else None
    data = text.encode("utf-8")
    if original != data:
        _save(path, data)
        if original is None:
            undo.callback(path.unlink, missing_ok=True)
        else:
            undo.callback(_save, path, original)
    return collector.sync_sources(conn, entries)


def _source_name(stem: str, entries: list[dict]) -> str:
    taken = {entry["name"] for entry in entries}
    name = stem
    number = 2
    while name in taken:
        suffix = f"-{number}"
        name = stem[:64 - len(suffix)] + suffix
        number += 1
    return name


@router.get("")
def list_scripts():
    with configuration_lock:
        references = _source_references()
        scripts = []
        for kind in DIRECTORIES:
            for path in sorted(_directory(kind).glob("*.py")):
                if _valid_name(path.name) and (info := _file_info(path)) is not None:
                    scripts.append(_metadata(kind, path, info, references))
    return {"scripts": scripts}


@router.get("/{kind}/{name}")
def read_script(kind: ScriptKind, name: str):
    with configuration_lock:
        path = _path(kind, name)
        data = _read_script(path)
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(415, "脚本须使用 UTF-8 编码") from None
        return {**_metadata(kind, path, path.stat(), _source_references()), "text": text, "revision": _revision(data)}


def _save_custom_script(
    path: Path, data: bytes, *, revision: str | None = None, enabled: bool = False, push: bool = False,
) -> dict:
    """新建和保存旧脚本共用同一事务。只给没有配置的脚本补来源。"""
    with configuration_change() as (conn, undo):
        previous = None
        if revision is not None:
            previous = _check_revision(path, revision)
        elif os.path.lexists(path):
            if not push:
                raise HTTPException(409, "已有同名自定义脚本")
            previous = _read_script(path)
            if previous != data:
                raise HTTPException(409, "同名脚本内容不同，请提供当前脚本的 revision 再推送")
        if push and previous != data:
            running = conn.execute("SELECT name, run FROM sources WHERE running_since IS NOT NULL")
            if path in dryrun_paths or path in _references(running):
                raise HTTPException(409, "脚本正在运行，请等运行结束后再推送新版本")
        config = collector.config_path()
        if config.exists() or conn.execute("SELECT 1 FROM sources WHERE in_config = 1 LIMIT 1").fetchone():
            text = collector.read_config(config)
        else:
            text = ""
        entries = collector.parse_config(text)
        names = sorted(_references(entries).get(path, ()))
        new_name = None
        if not names:
            new_name = _source_name(path.stem, entries)
            text = source_yaml.append_source(text, {
                "name": new_name,
                "run": ["python", (DIRECTORIES["custom"] / path.name).as_posix()],
                "every": "30m",
                "timeout": "60s",
                "enabled": enabled or push,
            })
            if len(text) > MAX_CONFIG_CHARS:
                raise collector.ConfigError("添加后 sources.yaml 超过 128,000 字符")
            entries = collector.parse_config(text)
            names = sorted(_references(entries).get(path, ()))
            if names != [new_name]:
                raise collector.ConfigError("无法在 sources.yaml 中确认新增的脚本来源")
        elif push:
            text, entries = source_yaml.enable_sources(text, entries, set(names))
        if previous != data:
            _save(path, data)
            if previous is None:
                undo.callback(path.unlink, missing_ok=True)
            else:
                undo.callback(_save, path, previous)
        if push or previous is None or new_name:
            save_sources(conn, undo, text, entries)
        if push:
            # 网络重试不重复调度同一版本。首次添加、内容更新和恢复启用时立即排队。
            conn.executemany(
                """UPDATE sources SET enabled = 1,
                       next_run_at = CASE WHEN enabled = 0 OR ? THEN 0 ELSE next_run_at END
                   WHERE name = ? AND in_config = 1""",
                [(previous != data or bool(new_name), name) for name in names],
            )
        elif new_name:
            # 删除后同名重建时，旧记录的启用状态和调度时间不适用于新脚本。
            conn.execute("UPDATE sources SET enabled = ?, next_run_at = 0 WHERE name = ?", (enabled, new_name))
    message = "脚本已创建" if previous is None else "脚本已保存"
    if push:
        message = f"脚本已推送，已启用来源 {'、'.join(names)}"
    elif new_name:
        status = "已启用" if enabled else "未启用"
        message += f"，来源 {new_name} 已写入 sources.yaml（{status}）"
    return {"name": path.name, "revision": _revision(data), "sources": names, "added": new_name, "message": message}


@router.post("", status_code=201)
def create_script(body: ScriptCreate):
    path = _path("custom", body.name)
    return _save_custom_script(path, _script_bytes(body.text, body.name), enabled=body.enabled)


@router.post("/push")
def push_script(body: ScriptPush):
    """受管理端鉴权保护，只接收自定义采集脚本。"""
    path = _path("custom", body.name)
    if not body.text.strip():
        raise HTTPException(400, "推送脚本不能为空")
    data = _script_bytes(body.text, body.name)
    result = _save_custom_script(path, data, revision=body.revision, push=True)
    return {**result, "enabled": True}


@router.put("/custom/{name}")
def update_script(name: str, body: ScriptUpdate):
    path = _path("custom", name)
    return _save_custom_script(path, _script_bytes(body.text, name), revision=body.revision)


@router.delete("/custom/{name}")
def delete_script(name: str, revision: str = Query(pattern=r"^[a-f0-9]{64}$"), sources: str | None = None):
    with configuration_change() as (conn, undo):
        path = _path("custom", name)
        data = _check_revision(path, revision)
        running = conn.execute("SELECT name, run FROM sources WHERE running_since IS NOT NULL")
        if path in dryrun_paths or path in _references(running):
            raise HTTPException(409, "脚本正在运行，请等运行结束后再删除")
        text = collector.read_config()
        entries = collector.parse_config(text)
        names = _references(entries).get(path, set())
        if sources is not None and names.difference(sources.split(",")):
            raise HTTPException(409, "引用脚本的来源已有变化，请刷新后再确认删除")
        if names:
            text = source_yaml.remove_sources(text, entries, names)
            remaining = collector.parse_config(text)
            if remaining != [entry for entry in entries if entry["name"] not in names]:
                raise collector.ConfigError("移除脚本会影响其他来源，请检查 sources.yaml")
            save_sources(conn, undo, text, remaining)
        else:
            collector.sync_sources(conn, entries)
        path.unlink()
        undo.callback(_save, path, data)
    message = f"脚本已删除，已移除 {len(names)} 个来源" if names else "脚本已删除"
    return {"message": message, "removed": sorted(names)}
