"""向代理池管理服务推送一个可信的 Python 采集脚本。"""

import argparse
import getpass
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import requests


def endpoint(server: str) -> str:
    url = urlsplit(server)
    if not url.hostname or url.username is not None or url.query or url.fragment or url.path not in ("", "/"):
        raise ValueError("请填写服务根地址，不要附带路径、口令或查询参数")
    if url.scheme != "https" and not (
        url.scheme == "http" and url.hostname in ("127.0.0.1", "::1", "localhost")
    ):
        raise ValueError("远程推送请使用 HTTPS，或通过 SSH 隧道连接本地端口")
    return server.rstrip("/") + "/admin/api/scripts/push"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("script", type=Path, help="要推送的 UTF-8 .py 文件")
    parser.add_argument("--server", default=os.environ.get("POOL_ADMIN_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--revision", help="更新脚本时传入服务器上的当前版本号")
    args = parser.parse_args()
    try:
        url = endpoint(args.server)
        with args.script.open("rb") as stream:
            data = stream.read(128 * 1024 + 1)
        if len(data) > 128 * 1024:
            parser.error("文件超过 128 KiB")
        payload = {"name": args.script.name, "text": data.decode("utf-8")}
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.revision:
        payload["revision"] = args.revision
    token = os.environ.get("ADMIN_TOKEN") or getpass.getpass("管理端口令（ADMIN_TOKEN） ")
    if not token:
        parser.error("需要管理端口令")
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(
                url, json=payload, headers={"Authorization": f"Bearer {token}"},
                timeout=(8, 60), allow_redirects=False,
            )
    except requests.RequestException as exc:
        raise SystemExit(f"推送请求失败（{type(exc).__name__}），请检查连接和服务器状态") from None
    try:
        result = response.json()
    except ValueError:
        raise SystemExit(f"服务未返回有效 JSON（HTTP {response.status_code}）") from None
    if response.status_code != 200 or not isinstance(result, dict) or result.get("enabled") is not True:
        detail = result.get("detail") if isinstance(result, dict) else None
        message = detail if isinstance(detail, str) else "请检查推送地址、脚本名和请求参数"
        raise SystemExit(f"推送失败（HTTP {response.status_code}）{message}")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
