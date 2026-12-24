"""生成一个演示数据库：python demo/seed.py [data/demo.db]

地址全部来自文档专用网段（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24），
正式入库时这些地址会被当作保留地址拒收，这里直接写库只为看界面。
"""
import json
import math
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TARGET = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "data" / "demo.db").resolve()
os.environ["POOL_DB"] = str(TARGET)
os.environ.setdefault("POOL_SOURCES", str(ROOT / "demo" / "sources.yaml"))

from pool import collector, db, stats  # noqa: E402

rng = random.Random(20261223)
NOW = db.now()
MIN, HOUR, DAY = 60, 3600, 86400
COOLDOWN = [6 * HOUR, 1 * DAY, 3 * DAY, 7 * DAY]
OUTAGE = (NOW - 6 * HOUR - 20 * MIN, NOW - 6 * HOUR)

DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")
PORTS = [80, 999, 1080, 1081, 3128, 3129, 4145, 4153, 5678, 7890, 8000, 8080, 8081, 8118, 8443, 8888, 9050, 9999, 10808]
COUNTRIES = [
    ("US", 14), ("DE", 7), ("BR", 7), ("ID", 6), ("RU", 6), ("CN", 5), ("IN", 5), ("FR", 4), ("NL", 4),
    ("SG", 4), ("JP", 3), ("GB", 3), ("VN", 3), ("TH", 3), ("CO", 3), ("MX", 2), ("UA", 2), ("PL", 2),
]
STATUS_COUNTS = {"active": 596, "suspect": 44, "cooling": 17975, "new": 420, "banned": 25}
ACTIVE_PROTOCOLS = {"http": 270, "socks5": 205, "socks4": 118, "https": 3}
HTTPS_ACTIVE = {"http": 6, "socks5": 6, "socks4": 2, "https": 1}
OTHER_PROTOCOLS = {"http": 43, "socks5": 32, "socks4": 25}
SOURCE_PROTOCOLS = {
    "proxifly": {"http", "socks4", "socks5", "https"},
    "geonode": {"http", "socks4", "socks5"},
    "speedx-socks5": {"socks5"},
    "monosans": {"http", "socks4", "socks5"},
    "speedx-http": {"http"},
    "free-proxy-list": {"http"},
}
RUNS = {
    "proxifly": (13877, {"reserved_ip": 7}, (3, 8)),
    "geonode": (5408, {"private_ip": 7}, (14, 26)),
    "speedx-socks5": (1874, {}, (1, 3)),
    "monosans": (1197, {}, (2, 5)),
    "speedx-http": (2154, {}, (1, 3)),
    "free-proxy-list": (300, {}, (1, 4)),
}
GEONODE_TRACEBACK = """Traceback (most recent call last):
  File "/app/sources/geonode.py", line 9, in <module>
    body = requests.get(URL, params=query, timeout=20).json()
           ~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/lib/python3.13/site-packages/requests/api.py", line 73, in get
    return request("get", url, params=params, **kwargs)
  File "/usr/local/lib/python3.13/site-packages/requests/adapters.py", line 713, in send
    raise ReadTimeout(e, request=request)
requests.exceptions.ReadTimeout: HTTPSConnectionPool(host='proxylist.geonode.com', port=443): Read timed out. (read timeout=20)"""


def pick(weights: dict):
    return rng.choices(list(weights), weights=list(weights.values()))[0]


def doc_ip() -> str:
    return rng.choice(DOC_NETS) + str(rng.randint(1, 254))


def reset_db() -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(f"{TARGET}{suffix}").unlink(missing_ok=True)
    db.init()
    with db.session() as conn:
        collector.sync_sources(conn, collector.load_config())


def seed_runs(conn) -> dict[str, int]:
    """按各来源的频率补出最近 48 小时的运行记录，返回每个来源最近一次运行的时间。"""
    last_started = {}
    sources = {row["name"]: row for row in conn.execute("SELECT * FROM sources WHERE enabled = 1")}
    for name, (typical, rejected, seconds) in RUNS.items():
        every = sources[name]["every_s"]
        latest = NOW - 25 * MIN if name == "free-proxy-list" else NOW - rng.randint(2 * MIN, every - 2 * MIN)
        starts, at = [], latest
        while at > NOW - 48 * HOUR:
            starts.append(at)
            at -= every + rng.randint(0, 40)
        for started in reversed(starts):
            accepted = round(typical * rng.uniform(0.97, 1.03))
            status, exit_code, log, reasons = "ok", 0, "", dict(rejected)
            if name == "geonode" and NOW - 11 * HOUR <= started < NOW - 10 * HOUR:
                status, exit_code, log, accepted = "failed", 1, GEONODE_TRACEBACK, 1500
            if name == "free-proxy-list" and started == latest:
                status, accepted, reasons = "anomaly", 0, {}
            finished = started + rng.randint(*seconds)
            conn.execute(
                """
                INSERT INTO source_runs (source, started_at, finished_at, status, exit_code, output_lines,
                                         accepted, rejected, new_proxies, reject_reasons, log)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (name, started, finished, status, exit_code, accepted + sum(reasons.values()), accepted,
                 sum(reasons.values()), rng.randint(0, max(1, accepted // 400)), json.dumps(reasons), log),
            )
            last_started[name] = started
        health = "anomaly" if name == "free-proxy-list" else "ok"
        conn.execute(
            "UPDATE sources SET health = ?, baseline = ?, next_run_at = ? WHERE name = ?",
            (health, typical, last_started[name] + every, name),
        )
    return last_started


def seed_proxies(conn, last_started: dict[str, int]) -> None:
    plan = []
    for protocol, n in ACTIVE_PROTOCOLS.items():
        flags = [1] * HTTPS_ACTIVE[protocol] + [0] * (n - HTTPS_ACTIVE[protocol])
        plan += [("active", protocol, flag) for flag in flags]
    for status in ("suspect", "cooling", "new", "banned"):
        for _ in range(STATUS_COUNTS[status]):
            protocol = "https" if rng.random() < 0.0005 else pick(OTHER_PROTOCOLS)
            plan.append((status, protocol, None))
    rng.shuffle(plan)

    used, rows, checks, memberships = set(), [], [], []
    for status, protocol, https_flag in plan:
        while True:
            host = doc_ip()
            port = rng.choice(PORTS) if rng.random() < 0.7 else rng.randint(1025, 65000)
            if (protocol, host, port) not in used:
                used.add((protocol, host, port))
                break
        country = pick(dict(COUNTRIES)) if rng.random() < 0.85 else None
        anonymity = rng.choice(["elite", "anonymous", "transparent", None])
        first_seen = NOW - rng.randint(HOUR, 7 * DAY)
        row = {
            "protocol": protocol, "host": host, "port": port, "country": country, "anonymity": anonymity,
            "status": status, "fail_streak": 0, "cool_level": 0, "next_check_at": None, "last_check_at": None,
            "last_ok_at": None, "first_seen_at": first_seen, "last_seen_at": NOW - rng.randint(60, 50 * MIN),
            "success_rate": None, "latency_ms": None, "exit_ip": None, "https": None, "ban_reason": None,
        }
        exit_ip = host if rng.random() < 0.63 else doc_ip()
        latency = int(min(6000, max(120, rng.lognormvariate(math.log(900), 0.5))))

        if status in ("active", "suspect"):
            last = NOW - rng.randint(0, 590)
            streak = 0 if status == "active" else rng.choice([1, 1, 2])
            row |= {
                "fail_streak": streak, "last_check_at": last, "exit_ip": exit_ip, "latency_ms": latency,
                "https": https_flag if https_flag is not None else int(rng.random() < 0.03),
                "next_check_at": last + (600 if status == "active" else (60, 300)[streak - 1]),
                "success_rate": rng.uniform(0.62, 0.99) if status == "active" else rng.uniform(0.3, 0.65),
                "last_ok_at": last if status == "active" else last - rng.randint(10 * MIN, HOUR),
            }
            if status == "active" and rng.random() < 0.015:
                row["next_check_at"] = NOW - rng.randint(2, 20)
            step = last
            while step > NOW - DAY:
                if not OUTAGE[0] <= step <= OUTAGE[1]:
                    jitter = int(latency * rng.uniform(0.7, 1.4))
                    if rng.random() < 0.04:
                        stage = rng.choice(["tcp", "http", "http"])
                        detail = {"tcp": "连接超时（3 秒）", "http": "读取超时"}[stage]
                        checks.append((row, step - 540, "failed", stage, None, None, None, detail, "schedule"))
                        checks.append((row, step - 480, "ok", None, jitter, exit_ip, row["https"], None, "schedule"))
                    else:
                        trigger = "report" if rng.random() < 0.02 else "schedule"
                        checks.append((row, step, "ok", None, jitter, exit_ip, row["https"], None, trigger))
                step -= 600
            if status == "suspect":
                for k in range(streak):
                    checks.append((row, last - k * 60, "failed", "http", None, None, None, "读取超时", "schedule"))
        elif status == "cooling":
            level = rng.choices([1, 2, 3, 4], weights=[30, 30, 22, 18])[0]
            last = NOW - rng.randint(0, COOLDOWN[level - 1])
            ever_ok = rng.random() < 0.22
            row |= {
                "fail_streak": 2 + level + rng.randint(0, 3), "cool_level": level, "last_check_at": last,
                "next_check_at": last + COOLDOWN[level - 1],
                "success_rate": rng.uniform(0.02, 0.3) if ever_ok else 0.0,
                "exit_ip": exit_ip if ever_ok else None, "latency_ms": latency if ever_ok else None,
                "https": int(rng.random() < 0.02) if ever_ok else None,
                "last_ok_at": last - rng.randint(DAY, 6 * DAY) if ever_ok else None,
            }
            if rng.random() < 0.15:
                row["delisted"] = True
                row["last_seen_at"] = NOW - rng.randint(2 * DAY, 6 * DAY)
                row["first_seen_at"] = min(row["first_seen_at"], row["last_seen_at"] - DAY)
            at = last
            for k in range(level):
                if at < NOW - 7 * DAY:
                    break
                stage = rng.choice(["tcp", "tcp", "tcp", "http"])
                detail = {"tcp": rng.choice(["连接超时（3 秒）", "连接被拒绝"]), "http": "返回内容里没有随机串"}[stage]
                checks.append((row, at, "failed", stage, None, None, None, detail, "schedule"))
                if k + 1 < level:
                    at -= COOLDOWN[level - 2 - k]
        elif status == "new":
            row |= {"first_seen_at": last_started["proxifly"], "next_check_at": NOW - rng.randint(0, 90)}
        else:
            last = NOW - rng.randint(HOUR, 5 * DAY)
            reason, stage = rng.choice([
                ("篡改内容：返回的页面被插入了脚本", "http"),
                ("篡改内容：随机串被替换", "http"),
                ("伪造证书：HTTPS 检查时证书签发者不对", "https"),
            ])
            if rng.random() < 0.12:
                reason, stage = "手动拉黑：给目标网站返回过广告页", None
            row |= {"last_check_at": last, "ban_reason": reason, "exit_ip": exit_ip}
            if stage:
                checks.append((row, last, "tampered", stage, latency, exit_ip, None, reason.split("：")[1], "schedule"))

        row["id"] = conn.execute(
            """
            INSERT INTO proxies (protocol, host, port, country, anonymity, status, fail_streak, cool_level,
                next_check_at, last_check_at, last_ok_at, first_seen_at, last_seen_at, success_rate,
                latency_ms, exit_ip, https, ban_reason)
            VALUES (:protocol, :host, :port, :country, :anonymity, :status, :fail_streak, :cool_level,
                :next_check_at, :last_check_at, :last_ok_at, :first_seen_at, :last_seen_at, :success_rate,
                :latency_ms, :exit_ip, :https, :ban_reason)
            """,
            row,
        ).lastrowid

        rows.append(row)

    listed_at = {name: last_started[name] for name in RUNS}
    listed_at["free-proxy-list"] -= 1800
    covered: set[int] = set()
    for name, (typical, _, _) in RUNS.items():
        candidates = [
            r for r in rows
            if r["protocol"] in SOURCE_PROTOCOLS[name] and not r.get("delisted") and r["status"] != "new"
        ]
        fresh = [r for r in rows if r["status"] == "new"] if name == "proxifly" else []
        chosen = fresh + rng.sample(candidates, min(len(candidates), typical - len(fresh)))
        for r in chosen:
            memberships.append((r["id"], name, r["first_seen_at"], listed_at[name]))
            covered.add(r["id"])
    for r in rows:
        if r["id"] in covered:
            continue
        name = rng.choice([n for n in RUNS if r["protocol"] in SOURCE_PROTOCOLS[n]])
        seen = r["last_seen_at"] if r.get("delisted") else listed_at[name] - 2 * HOUR
        memberships.append((r["id"], name, r["first_seen_at"], max(seen, r["first_seen_at"])))

    conn.executemany(
        "INSERT INTO checks (proxy_id, checked_at, result, stage, latency_ms, exit_ip, https, detail, trigger) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(r["id"], *rest) for r, *rest in checks],
    )
    conn.executemany(
        "INSERT INTO proxy_sources (proxy_id, source, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)",
        memberships,
    )
    conn.execute(
        "UPDATE proxies SET last_seen_at = (SELECT MAX(last_seen_at) FROM proxy_sources WHERE proxy_id = proxies.id)"
    )


def seed_extras(conn) -> None:
    exits = [r["exit_ip"] for r in conn.execute("SELECT DISTINCT exit_ip FROM proxies WHERE status = 'active' LIMIT 40")]
    for exit_ip in exits[:30]:
        for domain in rng.sample(["example.com", "example.org", "example.net"], rng.choice([1, 1, 2])):
            conn.execute(
                "INSERT OR REPLACE INTO target_cooldowns (exit_ip, domain, until, reason) VALUES (?, ?, ?, ?)",
                (exit_ip, domain, NOW + rng.randint(2 * MIN, 30 * MIN), "爬虫回报 blocked（429）"),
            )
    free_run = conn.execute(
        "SELECT started_at FROM source_runs WHERE source = 'free-proxy-list' ORDER BY id DESC LIMIT 1"
    ).fetchone()["started_at"]
    events = [
        (NOW - 10 * HOUR - 30 * MIN, "source_failed", "geonode", "退出码 1，已输出的 1,500 条照常入库", NOW - 10 * HOUR + 20 * MIN),
        (OUTAGE[0] + 30, "network_down", None, "不走代理访问判定接口失败，跳过 3 批，没有改任何代理的状态", NOW - 5 * HOUR),
        (free_run + 4, "source_anomaly", "free-proxy-list", "输出 0 条有效代理，平时约 300 条", None),
    ]
    conn.executemany(
        "INSERT INTO events (created_at, kind, subject, message, acked_at) VALUES (?, ?, ?, ?, ?)", events
    )

    shares = {p: n / sum(ACTIVE_PROTOCOLS.values()) for p, n in ACTIVE_PROTOCOLS.items()}
    https_shares = {p: n / sum(HTTPS_ACTIVE.values()) for p, n in HTTPS_ACTIVE.items()}
    for taken_at in range((NOW - DAY) // 600 * 600 + 600, NOW - 300, 600):
        hours_ago = (NOW - taken_at) / HOUR
        total = round(596 + 34 * math.sin(hours_ago / 3.2) + 18 * math.sin(hours_ago * 1.7) + rng.randint(-6, 6))
        https = max(6, round(15 + 3 * math.sin(hours_ago / 2.1 + 1) + rng.randint(-1, 1)))
        for protocol in ACTIVE_PROTOCOLS:
            with_https = round(https * https_shares[protocol])
            conn.execute(
                "INSERT INTO pool_stats (taken_at, protocol, https, active) VALUES (?, ?, 1, ?), (?, ?, 0, ?)",
                (taken_at, protocol, with_https, taken_at, protocol, max(0, round(total * shares[protocol]) - with_https)),
            )
    for name in ("collector", "validator", "gateway"):
        db.beat(conn, name)


def main() -> None:
    reset_db()
    with db.session() as conn, db.transaction(conn):
        last_started = seed_runs(conn)
        seed_proxies(conn, last_started)
        seed_extras(conn)
    stats.snapshot()
    with db.session() as conn:
        counts = dict(conn.execute("SELECT status, COUNT(*) FROM proxies GROUP BY status").fetchall())
        checks = conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
    print(f"已生成 {TARGET}")
    print(f"代理 {sum(counts.values()):,} 个：{counts}，检查记录 {checks:,} 条")
    print("启动：")
    print(f"  POOL_DB={TARGET} POOL_SOURCES=demo/sources.yaml POOL_COLLECT=0 \\")
    print("  ADMIN_TOKEN=<至少 16 个字符> uvicorn pool.main:app --port 8000")


if __name__ == "__main__":
    main()
