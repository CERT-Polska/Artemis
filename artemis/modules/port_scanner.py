#!/usr/bin/env python3
import collections
import copy
import enum
import json
import os
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Set, Tuple

import requests
from karton.core import Task

from artemis import load_risk_class
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.ip_utils import is_ip_address
from artemis.module_base import ArtemisBase
from artemis.resolvers import lookup
from artemis.ssrf import ip_bad, ssrf_fence
from artemis.task_utils import get_target_host
from artemis.utils import check_output_log_on_error


# fingerprintx reports these services under a separate name when they use TLS
TLS_SERVICE_NAMES = ("https", "imaps", "ldaps", "pop3s", "smtps")


def load_ports(file_name: str) -> Set[int]:
    with open(os.path.join(os.path.dirname(__file__), "data", file_name), encoding="utf-8") as f:
        ports = ",".join([line for line in f if not line.startswith("#")])

    result: Set[int] = set()
    for port in ports.split(","):
        port = port.strip()
        if not port:
            continue

        if "-" in port:
            port_from, port_to = port.split("-")
            for port_int in range(int(port_from), int(port_to) + 1):
                result.add(port_int)
        else:
            result.add(int(port))
    return result


if Config.Modules.PortScanner.CUSTOM_PORT_SCANNER_PORTS:
    PORTS_SET = set(Config.Modules.PortScanner.CUSTOM_PORT_SCANNER_PORTS)

else:
    if Config.Modules.PortScanner.PORT_SCANNER_PORT_LIST not in ["short", "long"]:
        raise ValueError(
            "Unable to start port scanner - Config.Modules.PortScanner.PORT_LIST should be `short` or `long`"
        )

    if Config.Modules.PortScanner.PORT_SCANNER_PORT_LIST == "short":
        PORTS_SET = load_ports("ports-artemis-short.txt")
    else:
        PORTS_SET = load_ports("ports-naabu.txt") | {
            23,  # telnet
            139,  # SMB
            445,  # SMB
            4433,  # FortiOS
            6379,  # redis
            8000,  # http
            8080,  # http
            3389,  # RDP
            9200,  # Elasticsearch
            9443,  # FortiOS
            10443,  # FortiOS
            27017,  # MongoDB
            27018,  # MongoDB
        }

    PORTS_SET_SHORT = load_ports("ports-artemis-short.txt")

# Used also with CUSTOM_PORT_SCANNER_PORTS, to trim the results for hosts with too many open ports
PORTS_SET_TOP10 = load_ports("ports-artemis-top10.txt")

PORTS = sorted(list(PORTS_SET))

SSL_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE

# Alerts a server sends when it speaks TLS but doesn't complete the handshake (OpenSSL reasons), e.g.
# protocol_version from a server that supports only TLS 1.0 or 1.1, as this context requires at least TLS 1.2
TLS_ALERT_REASON_PREFIXES = ("SSLV3_ALERT_", "TLSV1_ALERT_", "TLSV13_ALERT_")

# Reasons for a ServerHello this context refuses: a version older than it accepts (e.g. TLS 1.0 from an old server)
# and no support for secure renegotiation (RFC 5746), as on servers from before it
TLS_SERVER_HELLO_REFUSED_REASONS = ("UNSUPPORTED_PROTOCOL", "UNSAFE_LEGACY_RENEGOTIATION_DISABLED")

# Parts of the body of the 400 a TLS port answers a plain HTTP request with
HTTPS_PORT_ERRORS = (
    "The plain HTTP request was sent to HTTPS port",  # nginx
    "speaking plain HTTP to an SSL-enabled server port",  # Apache
)


class TlsCheckResult(enum.Enum):
    # The handshake succeeded, or the server answered with a TLS alert or a ServerHello this client refuses
    TLS = "tls"
    # The server speaks TLS but doesn't serve this name over TLS (unrecognized_name alert), e.g. nginx with
    # ssl_reject_handshake, common on shared hosting for domains without a certificate on that server
    NAME_REJECTED = "name_rejected"
    # The port answered with something other than TLS, e.g. plain HTTP or an SSH banner
    NOT_TLS = "not_tls"
    # No conclusive answer, e.g. a timeout or a closed connection. A service that waits for the client to speak
    # its own protocol first (e.g. Redis) also ends up here, as it never answers the ClientHello.
    UNKNOWN = "unknown"


def _tls_handshake_attempt(ip: str, port: int, domain: str, timeout: float) -> Tuple[TlsCheckResult, str]:
    """Returns the result of a single TLS handshake and, if it failed, a short description of why."""
    assert is_ip_address(ip)

    if Config.SSRF.SSRF_PROTECTION_ENABLED and ip_bad(ip):
        return TlsCheckResult.UNKNOWN, "SSRF detected"

    try:
        with ssrf_fence(), socket.create_connection((ip, port), timeout=timeout) as sock:
            with SSL_CONTEXT.wrap_socket(sock, server_hostname=domain):
                return TlsCheckResult.TLS, ""
    except ssl.SSLError as e:
        reason = e.reason or ""
        if reason == "TLSV1_UNRECOGNIZED_NAME":
            return TlsCheckResult.NAME_REJECTED, reason
        # OpenSSL reports WRONG_VERSION_NUMBER when a record from the server has an unexpected version, e.g.:
        # - the first one, when the port doesn't speak TLS at all ("Doesn't look like TLS" in the OpenSSL source),
        #   such as a plain HTTP response or an SSH banner,
        # - an alert a TLS server sends after its ServerHello in a record with another version.
        # The reason alone can't tell these apart, so all of them end up as NOT_TLS.
        if reason == "WRONG_VERSION_NUMBER":
            return TlsCheckResult.NOT_TLS, reason
        if reason.startswith(TLS_ALERT_REASON_PREFIXES):
            return TlsCheckResult.TLS, reason
        if reason in TLS_SERVER_HELLO_REFUSED_REASONS:
            return TlsCheckResult.TLS, reason
        return TlsCheckResult.UNKNOWN, f"{type(e).__name__}: {reason or e}"
    except Exception as e:
        return TlsCheckResult.UNKNOWN, f"{type(e).__name__}: {e}"


def _port_description(port: str, result: Dict[str, Any], note: str = "") -> str:
    """A port in the status reason, e.g. "443 (service: http ssl: True, version: nginx)", with an optional note."""
    description = f"{port} (service: {result['service']} ssl: {result['ssl']}, version: {result['version']}"
    return f"{description}, {note})" if note else f"{description})"


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class PortScanner(ArtemisBase):
    """
    Scans ports with `naabu` and fingerprints the services with `fingerprintx`.
    """

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    # We want to scan domains (but maybe using cached results for given IP) so that if there
    # are multiple domains for a single IP, service entries will get created for each one (which
    # matters e.g. for HTTP vhosts).
    identity = "port_scanner"
    filters = [
        {"type": TaskType.IP.value},
        {"type": TaskType.DOMAIN.value},
    ]
    batch_tasks = True
    task_max_batch_size = Config.Modules.PortScanner.PORT_SCANNER_MAX_BATCH_SIZE

    @dataclass
    class PortResult:
        service: Service
        ssl: bool
        version: str

    def _scan(self, target_ips: List[str]) -> Dict[str, Dict[str, Dict[str, Any]]]:
        result: Dict[str, Dict[str, Dict[str, Any]]] = {}
        protect_local_networks = Config.SSRF.SSRF_PROTECTION_ENABLED

        new_target_ips = []
        for target_ip in target_ips:
            # Require an unscoped IP literal for Naabu's host list and Shodan's URL path.
            if not isinstance(target_ip, str) or "%" in target_ip or not is_ip_address(target_ip):
                self.log.warning("Skipping port scan of invalid IP address %r", target_ip)
                continue

            if protect_local_networks and ip_bad(target_ip):
                self.log.info("Skipping port scan of %s due to SSRF protection", target_ip)
                continue

            # We deduplicate identical tasks, but even if two task are different (e.g. contain
            # different domain names), they may point to the same IP, and therefore scanning both
            # would be a waste of resources.
            if (cache := self.cache.get(target_ip)) is not None:
                self.log.info(f"host {target_ip} in redis cache")
                result[target_ip] = json.loads(cache)
            elif target_ip not in new_target_ips:
                new_target_ips.append(target_ip)

        if new_target_ips:
            self.log.info(f"scanning {new_target_ips}")
            time_start = time.time()
            naabu = subprocess.Popen(
                [
                    "naabu",
                    "-host",
                    ",".join(new_target_ips),
                    "-port",
                    ",".join(map(str, PORTS)),
                    "-silent",
                    "-input-read-timeout",
                    "1s",
                    "-timeout",
                    str(Config.Modules.PortScanner.PORT_SCANNER_TIMEOUT_MILLISECONDS),
                ]
                + (
                    # Naabu accepts only whole numbers. Without this option it sends 1000 or more packets per second.
                    ["-rate", str(max(1, int(self.requests_per_second_for_current_tasks * len(new_target_ips))))]
                    if self.requests_per_second_for_current_tasks
                    else []
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            # We don't use `wait()` because of the following warning in the doc:
            #
            # This will deadlock when using stdout=PIPE and/or stderr=PIPE and the child process generates enough
            # output to a pipe such that it blocks waiting for the OS pipe buffer to accept more data. Use
            # communicate() to avoid that.
            stdout, stderr = naabu.communicate()
            if stderr:
                self.log.warning(
                    f"naabu returned the following stderr content: {stderr.decode('utf-8', errors='ignore')}"
                )

            if naabu.returncode != 0:
                self.log.error(f"naabu exited with code {naabu.returncode} for targets {new_target_ips}")
                raise subprocess.CalledProcessError(naabu.returncode, "naabu", stdout, stderr)

            self.log.info(f"scanning of {new_target_ips} took {time.time() - time_start} seconds")

            if stdout:
                lines = stdout.decode("ascii").split("\n")
            else:
                lines = []

            time_start = time.time()
            lines = [line for line in lines if line]
            found_ports: Dict[str, List[str]] = collections.defaultdict(list)

            for line in lines:
                ip, port_str = line.rsplit(":", 1)
                if protect_local_networks and ip not in new_target_ips:
                    continue
                found_ports[ip].append(port_str)

            if Config.Modules.PortScanner.ADD_PORTS_FROM_SHODAN_INTERNETDB:
                for new_target_ip in new_target_ips:
                    try:
                        with requests.get(
                            "https://internetdb.shodan.io/" + new_target_ip,
                            timeout=5,
                        ) as response:
                            response.raise_for_status()
                            data = response.json()
                    except (requests.RequestException, ValueError) as e:
                        self.log.warning("Shodan internetdb request failed for %s: %s", new_target_ip, e)
                        continue
                    if "ports" in data:
                        for port in data["ports"]:
                            self.log.info(f"Detected port {port} on {new_target_ip} from Shodan internetdb")
                            found_ports[new_target_ip].append(str(port))
                    else:
                        self.log.error(f"No 'ports' key in {data}")

            for ip in found_ports.keys():
                if len(found_ports[ip]) > Config.Modules.PortScanner.PORT_SCANNER_MAX_NUM_PORTS:
                    self.log.warning(
                        "We observed more than %s open ports on %s, trimming to top10 most popular ones",
                        Config.Modules.PortScanner.PORT_SCANNER_MAX_NUM_PORTS,
                        ip,
                    )
                    found_ports[ip] = [port_str for port_str in found_ports[ip] if int(port_str) in PORTS_SET_TOP10]

            for ip in found_ports:
                for port_str in found_ports[ip]:
                    try:
                        output = self.throttle_request(
                            lambda: check_output_log_on_error(
                                ["fingerprintx", "--json"], self.log, input=f"{ip}:{port_str}".encode("ascii")
                            ).strip()
                        )
                    except subprocess.CalledProcessError:
                        self.log.exception("Unable to fingerprint %s:%s", ip, port_str)
                        continue

                    if not output:
                        continue

                    data = json.loads(output)
                    port = int(data["port"])
                    ssl = data["tls"]
                    service = data["protocol"]
                    version = data.get("version", None) or data.get("metadata", {}).get("fingerprint", None) or "N/A"
                    if ssl and service in TLS_SERVICE_NAMES:
                        service = service.removesuffix("s")

                    if ip not in result:
                        result[ip] = {}
                    result[ip][str(port)] = self.PortResult(service, ssl, version).__dict__

            self.log.info(f"fingerprinting of {new_target_ips} took {time.time() - time_start} seconds")

            for target_ip in new_target_ips:
                self.cache.set(target_ip, json.dumps(result.get(target_ip, {})).encode("utf-8"))
        return result

    def tls_handshake(
        self,
        ip: str,
        port: int,
        domain: str,
        timeout: float = 3.0,
        retry: bool = False,
    ) -> TlsCheckResult:
        """With retry=True, an inconclusive handshake is repeated once and logged if it stays inconclusive."""
        result, _ = _tls_handshake_attempt(ip, port, domain, timeout)
        if result != TlsCheckResult.UNKNOWN or not retry:
            return result

        # A timeout or a dropped connection may be a one-off, so give the port a second chance
        result, failure = _tls_handshake_attempt(ip, port, domain, timeout)
        if result == TlsCheckResult.UNKNOWN:
            # One line per HTTP port of a domain: this happens for many domains, so no traceback and not a warning
            self.log.info("TLS check of %s on %s:%s inconclusive twice, last time: %s", domain, ip, port, failure)
        return result

    def plain_http_gets_https_port_error(
        self, ip: str, port: int, domain: str, timeout: float = 3.0
    ) -> Tuple[bool, str]:
        """Sends one plain HTTP request with the domain as Host. Returns whether the answer is the error of a TLS port
        (see HTTPS_PORT_ERRORS) and a short description of the answer."""
        try:
            response = self.http_get(
                f"http://{ip}:{port}/", headers={"Host": domain}, allow_redirects=False, timeout=timeout
            )
        except Exception as e:
            return False, f"{type(e).__name__}: {e}"
        is_https_port_error = response.status_code == 400 and any(
            error in response.content for error in HTTPS_PORT_ERRORS
        )
        return is_https_port_error, f"HTTP {response.status_code}"

    def run_multiple(self, tasks: List[Task]) -> None:
        hosts_per_task = {}
        hosts: List[str] = []

        for task in tasks:
            target = get_target_host(task)
            task_type = task.headers["type"]

            # convert domain to IPs
            if task_type == TaskType.DOMAIN:
                hosts_per_task[task] = lookup(target)
            elif task_type == TaskType.IP:
                hosts_per_task[task] = {target}
            else:
                raise ValueError("Unknown task type")
            hosts.extend(hosts_per_task[task])

        scan_results = self._scan(hosts)

        for task in tasks:
            target = get_target_host(task)
            all_results: Dict[str, Dict[str, Dict[str, Any]]] = {}
            open_ports = []
            interesting_port_descriptions = []
            for host in hosts_per_task[task]:
                all_results[host] = {}

                for port, scan_result in scan_results.get(host, {}).items():
                    # A copy, as the scan results of an IP are shared by all tasks in the batch with that IP
                    result = copy.deepcopy(scan_result)
                    all_results[host][port] = result
                    is_http = result["service"].lower() == Service.HTTP
                    if task.headers["type"] == TaskType.DOMAIN:
                        # we want to perform tls_hadnshake if target is a domain cause TLS can be hostname dependent (SNI)
                        # ip deduplication therefore can lead to false negatives
                        # Retried only where fingerprintx saw HTTP: there a wrong result creates an HTTP service
                        # the HTTP modules can't scan. Other services, e.g. Redis, may never answer a ClientHello,
                        # and a retry would only add another timeout for each of them.
                        tls_check = self.tls_handshake(ip=host, port=int(port), domain=target, retry=is_http)
                        if tls_check in (TlsCheckResult.TLS, TlsCheckResult.NAME_REJECTED):
                            result["ssl"] = True
                        elif tls_check == TlsCheckResult.NOT_TLS:
                            result["ssl"] = False
                        # On an inconclusive answer, the fingerprintx result for the IP stays, unless plain HTTP
                        # shows a TLS port (below).

                        if tls_check == TlsCheckResult.NAME_REJECTED and is_http:
                            # A port may speak TLS and plain HTTP at once (e.g. behind sslh, or HAProxy choosing the
                            # backend by the first bytes), so the service is skipped only if plain HTTP gets the
                            # error of a TLS port: then the domain is served neither over TLS nor without it.
                            is_https_port_error, answer = self.plain_http_gets_https_port_error(
                                ip=host, port=int(port), domain=target
                            )
                            if is_https_port_error:
                                self.log.info(
                                    "Not creating an HTTP service for %s on %s:%s: TLS rejects this name and plain "
                                    "HTTP gets the error of a TLS port (%s)",
                                    target,
                                    host,
                                    port,
                                    answer,
                                )
                                open_ports.append(int(port))
                                interesting_port_descriptions.append(
                                    _port_description(port, result, "not scanned: TLS rejects this name")
                                )
                                continue

                            self.log.info(
                                "Creating an HTTP service without TLS for %s on %s:%s: TLS rejects this name, but "
                                "plain HTTP got %s",
                                target,
                                host,
                                port,
                                answer,
                            )
                            result["ssl"] = False
                        elif tls_check == TlsCheckResult.UNKNOWN and is_http and not result["ssl"]:
                            # fingerprintx connects without SNI, so it reports plain HTTP for a port that completes
                            # TLS only for the names it serves: its plain HTTP request gets the error of a TLS port.
                            # If plain HTTP with this domain gets that error too, the port speaks TLS. The service
                            # isn't skipped, as an inconclusive handshake (e.g. two timeouts) doesn't show that the
                            # name is rejected; over plain HTTP the HTTP modules would only get that error.
                            is_https_port_error, answer = self.plain_http_gets_https_port_error(
                                ip=host, port=int(port), domain=target
                            )
                            if is_https_port_error:
                                self.log.info(
                                    "Creating an HTTP service with TLS for %s on %s:%s: the TLS check was "
                                    "inconclusive, but plain HTTP gets the error of a TLS port (%s)",
                                    target,
                                    host,
                                    port,
                                    answer,
                                )
                                result["ssl"] = True

                    new_task = Task(
                        {
                            "type": TaskType.SERVICE,
                            "service": Service(result["service"].lower()),
                        },
                        payload={
                            "host": target,
                            "port": int(port),
                            "ssl": result["ssl"],
                        },
                    )

                    self.add_task(task, new_task)
                    open_ports.append(int(port))
                    interesting_port_descriptions.append(_port_description(port, result))

            if len(interesting_port_descriptions):
                status = TaskStatus.INTERESTING
                status_reason = "Found ports: " + ", ".join(sorted(interesting_port_descriptions))
            else:
                status = TaskStatus.OK
                status_reason = None
            # save raw results
            self.save_task_result(task=task, status=status, status_reason=status_reason, data=all_results)


if __name__ == "__main__":
    PortScanner.parallel_loop()
