"""从 ProxyLister 公开目录一次性导出免费代理，按代理池格式逐行输出。"""

import json

import requests

EXPORT_URL = "https://proxylister.com/api/v1/proxies/export"
# 公开列表中的 HTTPS 表示支持 CONNECT，代理本身仍通过 HTTP 连接。
PROTOCOLS = {"HTTP": "http", "HTTPS": "http", "SOCKS4": "socks4", "SOCKS5": "socks5"}


def fetch_proxies():
    response = requests.get(EXPORT_URL, params={"format": "json", "limit": 10000}, timeout=(8, 30))
    if response.status_code == 429:
        retry = response.headers.get("Retry-After", "30")
        raise SystemExit(f"ProxyLister 导出限流（HTTP 429），请稍后重试（Retry-After: {retry}）")
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        raise SystemExit("ProxyLister 导出格式异常，预期为 JSON 数组")
    return rows


def normalize(rows):
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        host, port = row.get("ip_address"), row.get("port")
        protocols = row.get("protocols")
        if not isinstance(host, str) or not isinstance(port, int) or not isinstance(protocols, list):
            continue
        location = row.get("location")
        country = location.get("country_code") if isinstance(location, dict) else None
        for label in protocols:
            protocol = PROTOCOLS.get(str(label).upper())
            key = protocol, host, port
            if not protocol or key in seen:
                continue
            seen.add(key)
            yield {
                "protocol": protocol,
                "host": host,
                "port": port,
                "country": country,
                "anonymity": row.get("anonymity"),
            }


if __name__ == "__main__":
    try:
        for proxy in normalize(fetch_proxies()):
            print(json.dumps(proxy))
    except requests.RequestException as exc:
        raise SystemExit(f"ProxyLister 导出失败：{exc}") from None
