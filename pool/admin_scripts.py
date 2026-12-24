import hashlib
import io
import json
import os
import re
import stat
import tempfile
import tokenize
from collections import defaultdict
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from . import collector, db

router = APIRouter(prefix="/scripts")
configuration_lock = Lock()
ScriptKind = Literal["builtin", "custom"]
DIRECTORIES: dict[ScriptKind, Path] = {"builtin": Path("sources"), "custom": Path("data/scripts")}
FILENAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\.py")
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])\.py")
MAX_BYTES = 128 * 1024


class ScriptContent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=MAX_BYTES)


class ScriptCreate(ScriptContent):
    name: str = Field(max_length=66)


class ScriptUpdate(ScriptContent):
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")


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


def _references(entries) -> dict[Path, set[str]]:
    references = defaultdict(set)
    for entry in entries:
        for arg in json.loads(entry["run"]):
            if arg.lower().endswith(".py") and "\0" not in arg:
                path = Path(os.path.abspath(db.ROOT / arg))
                references[path].add(entry["name"])
    return references


def validate_references(entries: list[dict]) -> None:
    directory = db.ROOT / DIRECTORIES["custom"]
    for path, names in _references(entries).items():
        if path.parent == directory and _file_info(_path("custom", path.name)) is None:
            raise collector.ConfigError(f"{'、'.join(sorted(names))} 引用的自定义脚本 {path.name} 不存在")


def _source_references(*, require_config: bool = False) -> dict[Path, set[str]]:
    try:
        entries = collector.load_config()
    except collector.ConfigError as exc:
        if require_config:
            raise HTTPException(409, f"请先修正来源配置。{exc}") from None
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


def _check_revision(path: Path, revision: str) -> None:
    if _revision(_read_script(path)) != revision:
        raise HTTPException(409, "脚本已被修改，请刷新页面查看最新版本")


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


@router.post("", status_code=201)
def create_script(body: ScriptCreate):
    path = _path("custom", body.name)
    data = _script_bytes(body.text, body.name)
    with configuration_lock:
        if os.path.lexists(path):
            raise HTTPException(409, "已有同名自定义脚本")
        _save(path, data)
    return {"name": body.name, "message": "脚本已创建"}


@router.put("/custom/{name}")
def update_script(name: str, body: ScriptUpdate):
    path = _path("custom", name)
    data = _script_bytes(body.text, name)
    with configuration_lock:
        _check_revision(path, body.revision)
        _save(path, data)
    return {"revision": _revision(data), "message": "脚本已保存"}


@router.delete("/custom/{name}")
def delete_script(name: str, revision: str = Query(pattern=r"^[a-f0-9]{64}$")):
    with configuration_lock:
        path = _path("custom", name)
        _check_revision(path, revision)
        references = _source_references(require_config=True).get(path, ())
        if references:
            raise HTTPException(409, f"请先移除来源配置中的脚本引用。引用来源：{'、'.join(sorted(references))}")
        path.unlink()
    return {"message": "脚本已删除"}
