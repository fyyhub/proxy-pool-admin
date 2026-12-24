import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

PROTOCOLS = ("http", "https", "socks4", "socks5")
FIELDS = {"protocol", "host", "port", "username", "password", "rotating", "country", "anonymity"}
MAX_LINE_BYTES = 4096

REJECT = {
    "too_long": "单行超过 4 KB",
    "not_json": "不是 JSON",
    "not_object": "不是 JSON 对象",
    "missing_field": "缺少必填字段",
    "bad_protocol": "协议不对",
    "bad_host": "地址格式不对",
    "bad_port": "端口不对",
    "bad_field": "选填字段不对",
    "private_ip": "内网或本机地址",
    "multicast_ip": "组播地址",
    "reserved_ip": "保留地址",
}

NOTES = {
    "https_protocol": "协议写的是 https",
    "domain_host": "地址是域名",
    "unknown_field": "有约定之外的字段",
}

INTERNAL_NETS = [
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
        "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
    )
]
INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
HOST_PORT_TEXT = re.compile(r"(?:[a-z0-9]+://)?[\w.\-\[\]:]+:\d+", re.I)


@dataclass
class Parsed:
    proxy: dict | None = None
    reason: str | None = None
    detail: str = ""
    notes: list[tuple[str, str]] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        p = self.proxy
        return p["protocol"], p["host"], p["port"], p["username"]


def _show(value) -> str:
    return json.dumps(value, ensure_ascii=False)[:60]


def classify_ip(ip) -> str | None:
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_multicast:
        return "multicast_ip"
    if any(ip.version == net.version and ip in net for net in INTERNAL_NETS):
        return "private_ip"
    if not ip.is_global:
        return "reserved_ip"
    return None


def check_host(value) -> tuple[str | None, str, str | None]:
    """返回 (拒收原因, 规范化后的地址, 提醒)"""
    if not isinstance(value, str) or not value.strip():
        return "bad_host", _show(value), None
    host = value.strip()
    try:
        ip = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        ip = None
    if ip is not None:
        return classify_ip(ip), ip.compressed, None

    name = host.rstrip(".").lower()
    if name == "localhost" or name.endswith(INTERNAL_SUFFIXES):
        return "private_ip", name, None
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or re.fullmatch(r"[0-9.]+", name)
        or labels[-1].isdigit()
        or not all(LABEL.fullmatch(label) for label in labels)
    ):
        return "bad_host", _show(value), None
    return None, name, "domain_host"


def parse_text_line(raw: str, default_protocol: str = "http") -> Parsed:
    """解析 JSON 行，也兼容常见的 protocol://host:port 或 host:port。"""
    text = raw.strip()
    if text and not text.startswith("{"):
        candidate = text if "://" in text else f"{default_protocol}://{text}"
        try:
            parsed = urlsplit(candidate)
            if parsed.hostname and parsed.port and parsed.scheme in PROTOCOLS:
                return parse_line(json.dumps({
                    "protocol": parsed.scheme,
                    "host": parsed.hostname,
                    "port": parsed.port,
                    "username": parsed.username or "",
                    "password": parsed.password or "",
                }, ensure_ascii=False))
        except ValueError:
            pass
    return parse_line(raw)


def parse_line(raw: str) -> Parsed:
    if len(raw.encode("utf-8", "replace")) > MAX_LINE_BYTES:
        return Parsed(reason="too_long", detail="可能把整份结果打印成了一行")
    text = raw.strip()
    try:
        data = json.loads(text)
    except ValueError:
        if HOST_PORT_TEXT.fullmatch(text):
            detail = "看起来是 host:port 文本，需要转成 JSON"
        elif text.startswith("<"):
            detail = "看起来是 HTML，日志应写到标准错误"
        else:
            detail = "无法解析"
        return Parsed(reason="not_json", detail=detail)
    if not isinstance(data, dict):
        kind = {list: "列表", str: "字符串"}.get(type(data), "数字或布尔值")
        return Parsed(reason="not_object", detail=f"每行应是一个对象，收到的是{kind}")

    missing = [name for name in ("protocol", "host", "port") if data.get(name) is None]
    if missing:
        return Parsed(reason="missing_field", detail="缺少 " + "、".join(missing))

    protocol = data["protocol"]
    if protocol not in PROTOCOLS:
        if isinstance(protocol, str) and protocol.strip().lower() in PROTOCOLS:
            detail = f"要写成小写 {protocol.strip().lower()}"
        else:
            detail = f"收到 {_show(protocol)}，只接受 http、https、socks4、socks5"
        return Parsed(reason="bad_protocol", detail=detail)

    port = data["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        if isinstance(port, str):
            detail = f"要写成整数，现在是字符串 {_show(port)}"
        else:
            detail = f"收到 {_show(port)}，应是 1 到 65535 的整数"
        return Parsed(reason="bad_port", detail=detail)

    reason, host, host_note = check_host(data["host"])
    if reason:
        return Parsed(reason=reason, detail=host)

    proxy = {
        "protocol": protocol, "host": host, "port": port,
        "username": "", "password": "", "rotating": False,
        "country": None, "anonymity": None,
    }
    for name, limit in (("username", 255), ("password", 255), ("country", 64), ("anonymity", 32)):
        value = data.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > limit:
            return Parsed(reason="bad_field", detail=f"{name} 应是不超过 {limit} 个字符的字符串")
        proxy[name] = value.strip() or proxy[name]
    rotating = data.get("rotating", False)
    if not isinstance(rotating, bool):
        return Parsed(reason="bad_field", detail="rotating 应是 true 或 false")
    proxy["rotating"] = rotating

    notes = []
    if protocol == "https":
        notes.append(("https_protocol", "只有代理自身走 TLS 才填 https。列表里标的 HTTPS 通常是支持 CONNECT 的 HTTP 代理，应填 http"))
    if host_note:
        notes.append((host_note, "连接前会解析一次，再检查是不是内网地址"))
    extra = sorted(set(data) - FIELDS)
    if extra:
        notes.append(("unknown_field", "、".join(extra) + " 不在约定里，入库时忽略"))
    return Parsed(proxy=proxy, notes=notes)


def mask_raw(raw: str) -> str:
    if '"password"' not in raw:
        return raw
    try:
        data = json.loads(raw)
    except ValueError:
        return raw
    if isinstance(data, dict) and data.get("password"):
        data["password"] = "******"
        return json.dumps(data, ensure_ascii=False)
    return raw
