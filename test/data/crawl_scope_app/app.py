# Serves two hosts from one container: crawl-scope-app.test (the crawl target) and
# crawl-scope-app-mirror.test, a different host whose name contains the target's label.
# The target homepage links to the mirror pages first and to its own page last.
# GET /requests-per-host returns how many pages each host has served so far.
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock

TARGET_HOST = "crawl-scope-app.test"
MIRROR_HOST = "crawl-scope-app-mirror.test"
MIRROR_PAGE_COUNT = 50

requests_per_host: Counter[str] = Counter()
requests_per_host_lock = Lock()


def _links(hrefs: list[str]) -> bytes:
    anchors = "".join(f'<a href="{href}">{href}</a>\n' for href in hrefs)
    return f"<html><body>\n{anchors}</body></html>".encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if self.path == "/requests-per-host":
            with requests_per_host_lock:
                body = json.dumps(requests_per_host).encode()
            content_type = "application/json"
        else:
            with requests_per_host_lock:
                requests_per_host[host] += 1
            if host == TARGET_HOST and self.path == "/":
                body = _links([f"http://{MIRROR_HOST}/page{n}" for n in range(MIRROR_PAGE_COUNT)] + ["/own-page"])
            else:
                body = _links([])
            content_type = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
