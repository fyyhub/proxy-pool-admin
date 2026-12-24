import json
import requests

URL = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"

for row in requests.get(URL, timeout=30).json():
    country = ((row.get("geolocation") or {}).get("country") or {}).get("iso_code")
    print(json.dumps({
        "protocol": row["protocol"],
        "host": row["host"],
        "port": row["port"],
        "country": country,
    }))
