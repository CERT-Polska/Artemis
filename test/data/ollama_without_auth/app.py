# A minimal imitation of an Ollama server (https://github.com/ollama/ollama/blob/main/docs/api.md) that doesn't
# require authentication. Ollama listens on port 11434; port 80 serves an unrelated website, so that we can check
# whether Ollama is found on 11434 when scanning a different port of the same host.
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODELS = {
    "models": [
        {
            "name": "llama3.2:1b",
            "model": "llama3.2:1b",
            "modified_at": "2026-11-20T10:00:00.000000000Z",
            "size": 1321098329,
            "digest": "baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878",
            "details": {"format": "gguf", "family": "llama", "parameter_size": "1.2B", "quantization_level": "Q8_0"},
        }
    ]
}


class OllamaHandler(BaseHTTPRequestHandler):
    def _send(self, content_type: str, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send("text/plain; charset=utf-8", b"Ollama is running")
        elif self.path == "/api/tags":
            self._send("application/json; charset=utf-8", json.dumps(MODELS).encode())
        elif self.path == "/api/version":
            self._send("application/json; charset=utf-8", b'{"version":"0.13.0"}')
        else:
            self.send_error(404)


class WebsiteHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"<html><body>Hello world</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 11434), OllamaHandler).serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), WebsiteHandler).serve_forever()
