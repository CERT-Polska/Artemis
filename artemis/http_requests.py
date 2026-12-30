import copy
import dataclasses
import functools
import json
import logging
import os
import ssl
import urllib.parse
from typing import Any, Dict, Optional

import chardet
import requests

from artemis.config import Config
from artemis.ip_utils import is_ip_address
from artemis.ssrf import SSRFDetected, ip_bad, ssrf_fence
from artemis.utils import build_logger, throttle_request

LOGGER = build_logger(__name__)


# As our goal in Artemis is to access the sites in order to test their security, let's
# enable SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION in order to make a connection even if it's
# not secure.
#
# Building the SSL context loads and parses the whole system CA bundle and the result is
# identical for every request. We therefore build it once at import time instead of on
# every mount() - in modules that make thousands of requests this otherwise burns a lot
# of CPU re-parsing the same certificates.
SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION = 1 << 18

_SSL_CONTEXT = ssl.create_default_context()
_SSL_CONTEXT.check_hostname = False
_SSL_CONTEXT.options |= SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION
# Shared across all sessions and threads - treat as read-only after this point.
# Never mutate it per-request (e.g. load_verify_locations / set_ciphers), or the
# change would leak into every other caller.


class SSLContextAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):  # type: ignore
        kwargs["ssl_context"] = _SSL_CONTEXT
        return super().init_poolmanager(*args, **kwargs)


requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)  # type: ignore

if Config.Miscellaneous.CUSTOM_USER_AGENT:
    HEADERS = {"User-Agent": Config.Miscellaneous.CUSTOM_USER_AGENT}
else:
    HEADERS = {}


# We create a simple response class that is just a container for a status code and decoded
# string, without any streaming capabilities - returning a Response would require us to implement
# more.
@dataclasses.dataclass
class HTTPResponse:
    status_code: int
    content_bytes: bytes
    encoding: str
    is_redirect: bool
    url: str
    headers: Dict[str, str]
    redirect_history: tuple[str, ...] = ()

    def json(self) -> Any:
        return json.loads(self.content)

    @property
    def text(self) -> str:
        return self.content

    @functools.cached_property
    def content(self) -> str:
        # Computed once per response and cached: callers read .content several times
        # and re-decoding the content bytes on each access is pure waste.
        if self.encoding and self.encoding != "binary":
            try:
                return self.content_bytes.decode(self.encoding, errors="ignore")
            except (LookupError, ValueError):
                # ValueError is for names such as "undefined" or "idna", which are Python codecs that
                # raise UnicodeError here, and for names with a NUL character.
                pass

        encoding = chardet.detect(self.content_bytes).get("encoding") or "utf-8"
        try:
            return self.content_bytes.decode(encoding, errors="ignore")
        except LookupError:
            return self.content_bytes.decode("utf-8", errors="ignore")


def _skip_redirect_body(response: requests.Response, *args: Any, **kwargs: Any) -> requests.Response:
    # When following redirects, requests reads the whole decoded body of every intermediate 3xx
    # response into memory (Session.resolve_redirects() accesses response.content), ignoring max_size.
    # A scanned server could therefore send a small compressed redirect body that expands to gigabytes.
    # We never use these bodies, so mark them as already read - response hooks run for every hop,
    # before resolve_redirects() touches the body.
    #
    # The connection has to be closed, not just left alone: resolve_redirects() releases it back to the pool,
    # and a keep-alive connection with an unread body would be reused for the next hop, failing with
    # ResponseNotReady('Request-sent'). Headers (and therefore cookies) are already parsed at this point.
    if response.is_redirect:
        response.raw.close()
        response._content = b""
    return response


def request(
    method_name: str,
    url: str,
    allow_redirects: bool = True,
    data: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    session: Optional[requests.Session] = None,
    max_size: int = Config.Miscellaneous.CONTENT_PREFIX_SIZE,
    requests_per_second: float = Config.Limits.REQUESTS_PER_SECOND,
    timeout: Optional[float] = None,
    *,
    logger: Optional[logging.Logger] = None,
    json_body: Optional[Any] = None,
    **kwargs: Any,
) -> HTTPResponse:
    if "RUNNING_TESTS" in os.environ:
        # The de facto limit is 2000 according to
        # https://stackoverflow.com/questions/417142/what-is-the-maximum-length-of-a-url-in-different-browsers
        # so let's check whether our modules aren't exceeding the limit e.g.
        # when batching parameters for SQL injection check.
        assert len(url) < 2000, f"URL too long, has {len(url)} characters"

    def _internal_request() -> HTTPResponse:
        nonlocal session
        headers = copy.copy(HEADERS)
        headers.update(kwargs["headers"]) if "headers" in kwargs else headers

        if not session:
            session = requests.Session()
        url_parsed = urllib.parse.urlparse(url)
        if url_parsed.scheme.lower() == "https":
            # Mount once per session (keyed by the "https://" prefix). This previously ran on
            # every request, rebuilding the adapter - and the SSL context - each time, which
            # defeated connection reuse for callers that pass a shared session.
            if not isinstance(session.adapters.get("https://"), SSLContextAdapter):
                session.mount("https://", SSLContextAdapter())

        if url_parsed.username or url_parsed.password:
            LOGGER.debug(
                "%s %s",
                method_name,
                urllib.parse.urlunparse(url_parsed._replace(netloc="***:***@" + (url_parsed.hostname or ""))),
            )
        else:
            LOGGER.debug("%s %s", method_name, url)

        response = None
        log_url = url_parsed._replace(netloc=url_parsed.netloc.rsplit("@", 1)[-1], query="", fragment="")
        try:
            with ssrf_fence():
                if (
                    Config.SSRF.SSRF_PROTECTION_ENABLED
                    and url_parsed.hostname
                    and is_ip_address(url_parsed.hostname)
                    and ip_bad(url_parsed.hostname)
                ):
                    raise SSRFDetected()

                response = getattr(session, method_name)(
                    url,
                    allow_redirects=allow_redirects,
                    data=data,
                    json=json_body,
                    cookies=cookies,
                    verify=False,
                    stream=True,
                    timeout=timeout if timeout is not None else Config.Limits.REQUEST_TIMEOUT_SECONDS,
                    headers=headers,
                    # With allow_redirects=False the 3xx response is the result, so its body must stay readable.
                    hooks={"response": _skip_redirect_body} if allow_redirects else None,
                )

            # Handling situations where the response is very long, which is not handled by requests timeout
            result = b""
            # Sometimes the returned chunks are significantly shorter than max_size, therefore we iterate until
            # we run out of chunks or we complete a result of expected size.
            for item in response.iter_content(max_size):
                result += item

                if len(result) >= max_size:
                    break

            if logger is not None:
                logger.info(
                    "HTTP_REQUEST method=%s status=%s url=%r",
                    method_name.upper(),
                    response.status_code,
                    log_url.geturl(),
                )

            return HTTPResponse(
                status_code=response.status_code,
                content_bytes=result[:max_size],
                encoding=response.encoding if response.encoding else "utf-8",
                is_redirect=bool(response.history),
                url=response.url,
                headers=response.headers,
                redirect_history=tuple(hop.url for hop in response.history),
            )
        except Exception as e:
            if logger is not None:
                logger.info(
                    "HTTP_REQUEST method=%s exc_class=%s url=%r",
                    method_name.upper(),
                    e.__class__.__name__,
                    log_url.geturl(),
                )
            raise
        finally:
            if response is not None:
                response.close()

    return throttle_request(_internal_request, requests_per_second)  # type: ignore


def get(
    url: str,
    allow_redirects: bool = True,
    data: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    requests_per_second: float = Config.Limits.REQUESTS_PER_SECOND,
    **kwargs: Any,
) -> HTTPResponse:
    return request("get", url, allow_redirects, data, cookies, requests_per_second=requests_per_second, **kwargs)


def post(
    url: str,
    allow_redirects: bool = True,
    data: Optional[Dict[str, str]] = None,
    cookies: Optional[Dict[str, str]] = None,
    requests_per_second: float = Config.Limits.REQUESTS_PER_SECOND,
    **kwargs: Any,
) -> HTTPResponse:
    return request("post", url, allow_redirects, data, cookies, requests_per_second=requests_per_second, **kwargs)
