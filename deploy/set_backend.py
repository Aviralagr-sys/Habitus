"""Point vercel.json at the backend: python deploy/set_backend.py https://api.example.com"""
import json, re, sys
url = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else ""
if not re.fullmatch(r"https://[\w.-]+(:\d+)?", url):
    sys.exit("usage: set_backend.py https://backend.host  (https required)")
cfg = json.load(open("vercel.json"))
cfg["rewrites"][0]["destination"] = url + "/api/:path*"
json.dump(cfg, open("vercel.json", "w"), indent=2)
print("vercel.json ->", url)
