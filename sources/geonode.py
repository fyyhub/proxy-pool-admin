import json, time
import requests

URL = "https://proxylist.geonode.com/api/proxy-list"

page, seen, total = 1, 0, 1
while seen < total:
    query = {"limit": 500, "page": page, "sort_by": "lastChecked", "sort_type": "desc"}
    body = requests.get(URL, params=query, timeout=20).json()
    if not body["data"]:
        break
    for row in body["data"]:
        for protocol in row["protocols"]:
            print(json.dumps({
                "protocol": protocol.replace("https", "http"),
                "host": row["ip"],
                "port": int(row["port"]),
                "country": row["country"],
                "anonymity": row["anonymityLevel"],
            }))
    page, seen, total = page + 1, seen + len(body["data"]), body["total"]
    time.sleep(1)
