"""演示用的“写到一半的脚本”：故意混入各种不合约定的输出，用来看试运行页的效果。"""
import json
import sys

LINES = [
    {"protocol": "http", "host": "gw1.vendor.example", "port": 8000,
     "username": "user-session-a1", "password": "demo-password", "rotating": True},
    {"protocol": "socks5", "host": "gw2.vendor.example", "port": 1080},
    {"protocol": "https", "host": "gw3.vendor.example", "port": 8443},
    {"protocol": "HTTP", "host": "gw4.vendor.example", "port": 8080},
    {"protocol": "http", "host": "10.0.3.7", "port": 3128},
    {"protocol": "http", "host": "127.0.0.1", "port": 8080},
    {"protocol": "socks5", "host": "224.0.0.251", "port": 5353},
    {"protocol": "http", "host": "203.0.113.24", "port": 3128},
    {"protocol": "http", "host": "gw5.vendor.example", "port": "8080"},
    {"protocol": "http", "host": "gw6.vendor.example", "port": 70000},
    "gw7.vendor.example:8080",
    {"protocol": "socks5", "host": "gw2.vendor.example", "port": 1080},
    {"host": "gw8.vendor.example", "port": 8080},
    {"protocol": "http", "host": "gw9.vendor.example", "port": 3128, "country": "US", "speed_ms": 120},
    [{"protocol": "http", "host": "gw10.vendor.example", "port": 80}],
    {"protocol": "http", "host": "bad_host!", "port": 80},
    "<html><body>Access denied</body></html>",
    {"protocol": "http", "host": "gw11.vendor.example", "port": 8080, "rotating": "yes"},
]

print("抓取第 1 页", file=sys.stderr)
for item in LINES:
    print(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False))
print("第 2 页返回 HTTP 503，停止", file=sys.stderr)
sys.exit(1)
