# A minimal imitation of an MCP server (https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)
# using the Streamable HTTP transport on /mcp without authentication. It only answers the `initialize` request.
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class MCPHandler(BaseHTTPRequestHandler):
    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/":
            self._send(200, "text/html", b"<html><body>Hello world</body></html>")
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self.send_error(404)
            return

        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if request.get("method") != "initialize":
            self.send_error(400)
            return

        response = {
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "test-mcp-server", "version": "1.0.0"},
            },
        }
        self._send(200, "application/json", json.dumps(response).encode())


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), MCPHandler).serve_forever()
