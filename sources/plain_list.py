import json, sys
import requests

url, default_protocol = sys.argv[1], sys.argv[2]

for line in requests.get(url, timeout=20).text.split():
    scheme, _, address = line.rpartition("://")
    host, port = address.rsplit(":", 1)
    protocol = (scheme or default_protocol).replace("https", "http")
    print(json.dumps({"protocol": protocol, "host": host, "port": int(port)}))
