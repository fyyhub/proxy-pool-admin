import json
import requests
from bs4 import BeautifulSoup

html = requests.get("https://free-proxy-list.net/", timeout=20).text
for cell in BeautifulSoup(html, "html.parser").select("td.fpl-ip"):
    host, port = cell.get_text(strip=True).rsplit(":", 1)
    protocol = cell.find_next_sibling("td").get_text(strip=True).lower()
    print(json.dumps({
        "protocol": protocol.replace("https", "http"),
        "host": host,
        "port": int(port),
    }))
