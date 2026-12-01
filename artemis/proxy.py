"""
The egress chokepoint of the services that opt into it (currently karton-vcs only): an HTTP(S)
proxy run as a compose service, enforced by the network topology. Connections are checked here
against artemis/ssrf.py and the port allowlist, so a container using it can't reach the Artemis
infrastructure or internal networks even by IP - the proxy resolves the hostnames and connects
to the checked addresses itself.

Listens on port 3128, matching the http_proxy envs set in docker-compose.yaml.
"""

import asyncio
import socket
from urllib.parse import urlsplit

from artemis.ssrf import SSRFDetected, ip_bad
from artemis.utils import build_logger

LOGGER = build_logger(__name__)

PORT = 3128
# What the proxied containers are expected to reach: web and web APIs. DNS and whois scanners
# don't transit this proxy at all (they speak raw TCP and stay on the egress network instead).
ALLOWED_PORTS = (80, 443)
CONNECT_TIMEOUT_SECONDS = 10


async def _connect_to_allowed_address(host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if port not in ALLOWED_PORTS:
        raise SSRFDetected(f"port {port} not in {ALLOWED_PORTS}")
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise SSRFDetected(f"{host} doesn't resolve")
    errors = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        ip = str(sockaddr[0])
        if ip_bad(ip):
            raise SSRFDetected(f"{host} resolves to a blocked address {ip}")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=ip, port=port), CONNECT_TIMEOUT_SECONDS
            )
            return reader, writer
        except OSError as e:
            errors.append(str(e))
    raise OSError(f"unable to connect to {host}:{port}: {errors}")


async def _splice(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    finally:
        writer.close()


async def _handle(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
    upstream = None
    request_line = "?"
    try:
        request_line = (
            (await asyncio.wait_for(client_reader.readline(), CONNECT_TIMEOUT_SECONDS)).decode("latin1").rstrip("\r\n")
        )
        headers = []
        while (line := await asyncio.wait_for(client_reader.readline(), CONNECT_TIMEOUT_SECONDS)) not in (
            b"\r\n",
            b"\n",
            b"",
        ):
            headers.append(line.decode("latin1").rstrip("\r\n"))
        method, target, version = request_line.split(" ")
        if method == "CONNECT":
            host, raw_port = target.rsplit(":", 1)
            upstream = await _connect_to_allowed_address(host, int(raw_port))
            client_writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            # Absolute-form request (scheme://host:port/path), the way clients talk to a forward
            # proxy - rewrite it to origin form (path). The request body (if any) flows through
            # the splice below, and the Connection: close header makes the response terminate
            # the connection, so no request or response framing needs to be parsed.
            url = urlsplit(target)
            if not url.hostname:
                raise SSRFDetected(f"unparsable target {target}")
            port = url.port or (443 if url.scheme == "https" else 80)
            upstream = await _connect_to_allowed_address(url.hostname, port)
            headers = [h for h in headers if not h.lower().startswith(("connection:", "proxy-connection:"))]
            headers.append("Connection: close")
            forwarded = " ".join([method, url.path or "/", version]).encode("latin1") + b"\r\n"
            forwarded += b"\r\n".join(h.encode("latin1") for h in headers) + b"\r\n\r\n"
            upstream[1].write(forwarded)
        await upstream[1].drain()
        await asyncio.gather(_splice(client_reader, upstream[1]), _splice(upstream[0], client_writer))
    except (SSRFDetected, OSError, ValueError, asyncio.TimeoutError) as e:
        LOGGER.info("Rejected %s: %r", request_line.strip(), e)
        body = f"blocked by the Artemis proxy: {e!r}".encode()
        client_writer.write(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        await client_writer.drain()
    finally:
        client_writer.close()
        if upstream:
            upstream[1].close()


async def _serve(port: int) -> None:
    server = await asyncio.start_server(_handle, "0.0.0.0", port)
    LOGGER.info("Proxy listening on %s, allowing ports %s", port, ALLOWED_PORTS)
    async with server:
        await server.serve_forever()


def main() -> None:
    asyncio.run(_serve(PORT))


if __name__ == "__main__":
    main()
