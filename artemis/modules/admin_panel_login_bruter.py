import base64
import binascii
import logging
import os
import random
import urllib.parse
from itertools import pairwise
from typing import IO, Any, List, Optional, Tuple

import requests
from bs4 import BeautifulSoup
from karton.core import Task
from karton.core.task import TaskPriority
from pydantic import BaseModel

from artemis import http_requests, load_risk_class, scanned_assets_api
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.module_base import ArtemisBase
from artemis.password_utils import get_passwords, username_passwords
from artemis.task_utils import get_target_url


class RateLimitedError(Exception):
    """Raised when a target responds with HTTP 429. Rate limiting is per-host, so
    there is no point in trying other credentials or paths — the whole scan of the
    host is aborted."""


def _abort_if_rate_limited(response: Any) -> None:
    if response is not None and response.status_code == 429:
        raise RateLimitedError()


def _get_login_page(
    url: str, logger: logging.Logger, session: requests.Session
) -> Optional[http_requests.HTTPResponse]:
    try:
        response = http_requests.get(url, session=session, logger=logger)
    except requests.RequestException as e:
        logger.error(f"Error checking URL {url}: {e}")
        return None
    _abort_if_rate_limited(response)
    # Retrying the original URL can repeat a 401 if Requests strips Authorization on the way.
    # Use Requests' own policy to avoid classifying redirects as same-origin or cross-origin ourselves.
    # https://github.com/CERT-Polska/Artemis/pull/3859
    redirects = pairwise((*response.redirect_history, response.url))
    if any(session.should_strip_auth(old, new) for old, new in redirects):  # type: ignore[no-untyped-call]
        return None
    return response


COMMON_USERNAMES: List[str] = ["admin"]

# Substrings in an <input name="..."> that identify the identifier ("username")
# field and the password field of a login form, matched case-insensitively.
# Kept as substrings to tolerate the loose real-world naming of login inputs:
# "mail" covers email/e-mail/user_email, "user"/"usr"/"name" cover username/uname.
# Field type and the autocomplete attribute are checked before these (see
# brute_force_login_path), as they are more reliable signals than the name.
USERNAME_FIELD_HINTS: List[str] = ["user", "name", "usr", "log", "mail", "account", "identifier", "phone"]
PASSWORD_FIELD_HINTS: List[str] = ["pass", "pwd", "psw"]


def read_file(file: IO[str]) -> List[str]:
    return [line.strip() for line in file if not line.startswith("#")]


def read_credential_pairs(file: IO[str]) -> List[Tuple[str, str]]:
    pairs = []
    for line in read_file(file):
        if ":" not in line:
            continue
        username, password = line.split(":", 1)
        if not password:  # no empty passwords for now
            continue
        pairs.append((username, password))
    return pairs


COMMON_FAILURE_MESSAGES: List[str]
with open(
    os.path.join(os.path.dirname(__file__), "data", "admin_panel_login_bruter", "common_failure_messages.txt"),
    encoding="utf-8",
) as f:
    COMMON_FAILURE_MESSAGES = read_file(f)

LOGOUT_MESSAGES: List[str]
with open(
    os.path.join(os.path.dirname(__file__), "data", "admin_panel_login_bruter", "logout_messages.txt"),
    encoding="utf-8",
) as f:
    LOGOUT_MESSAGES = read_file(f)

COMMON_LOGIN_PATHS: List[str]
with open(
    os.path.join(os.path.dirname(__file__), "data", "admin_panel_login_bruter", "common_login_paths.txt"),
    encoding="utf-8",
) as f:
    COMMON_LOGIN_PATHS = read_file(f)

COMMON_CREDENTIAL_PAIRS: List[Tuple[str, str]]
with open(
    os.path.join(os.path.dirname(__file__), "data", "admin_panel_login_bruter", "common_credential_pairs.txt"),
    encoding="utf-8",
) as f:
    COMMON_CREDENTIAL_PAIRS = read_credential_pairs(f)

# JSON-only API login endpoints that do not respond to GET with 200 (POST-only).
# These are always tried regardless of discovery, because _is_login_path(GET) would fail.
JSON_API_PATHS = [
    "/api/login",  # Grafana
    "/api/auth",  # Portainer and other tools
]


class AdminPanelLoginBruterResult(BaseModel):
    url: str
    username: str
    password: str
    indicators: List[str]


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class AdminPanelLoginBruter(ArtemisBase):
    """
    Attempts to brute-force login pages of admin panels using common credentials.
    """

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    identity = "admin_panel_login_bruter"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    def _is_basic_auth_challenge(self, response: Optional[http_requests.HTTPResponse]) -> bool:
        if response is None or response.status_code != 401:
            return False
        return response.headers.get("WWW-Authenticate", "").lower().startswith("basic")

    def _is_login_path(self, url: str) -> bool:
        with requests.Session() as session:
            response = _get_login_page(url, self.log, session)
        return response is not None and (response.status_code == 200 or self._is_basic_auth_challenge(response))

    def _try_json_login(
        self, session: requests.Session, login_url: str, username: str, password: str
    ) -> Tuple[bool, Optional[AdminPanelLoginBruterResult]]:
        """Try JSON API login for panels that don't use HTML forms (e.g. Grafana, Portainer)."""
        payloads = [
            {"user": username, "password": password},  # Grafana style
            {"username": username, "password": password},  # Portainer / Generic style
        ]

        self.log.debug("Trying JSON POST to %s", login_url)
        is_json_api = False

        for payload in payloads:
            try:
                post_response = self.throttle_request(
                    lambda: http_requests.request(
                        "post", login_url, session=session, json_body=payload, logger=self.log
                    )
                )
                if post_response is None:
                    continue

                _abort_if_rate_limited(post_response)

                if post_response.status_code in (200, 400, 401, 403, 422):
                    content_type = post_response.headers.get("Content-Type", "").lower()
                    if "application/json" in content_type:
                        is_json_api = True

                if post_response.status_code != 200:
                    continue

                try:
                    data = post_response.json()
                except ValueError:
                    data = {}

                # Look for common success tokens in JSON response
                # Grafana: {"message": "Logged in"}, Portainer: {"jwt": "..."}
                has_token = (
                    "token" in data
                    or "jwt" in data
                    or (
                        isinstance(data, dict)
                        and isinstance(data.get("message"), str)
                        and data.get("message", "").lower() == "logged in"
                    )
                )
                has_error = "error" in data or data.get("status", "") == "error"

                if has_token and not has_error:
                    self.log.info(
                        "successful JSON API brute force on %s username=%s password=%s", login_url, username, password
                    )
                    return (
                        True,
                        AdminPanelLoginBruterResult(
                            url=login_url,
                            username=username,
                            password=password,
                            indicators=["json_api_token"],
                        ),
                    )
            except requests.RequestException as e:
                self.log.debug("Error submitting JSON to %s: %s", login_url, e)

        return (is_json_api, None)

    def _try_basic_auth(
        self, session: requests.Session, login_url: str, username: str, password: str
    ) -> Tuple[bool, Optional[AdminPanelLoginBruterResult]]:
        """Try HTTP Basic auth for panels that respond with a 401 Basic challenge."""
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self.log.debug("Trying HTTP Basic auth on %s", login_url)
        try:
            response = self.throttle_request(
                lambda: http_requests.request(
                    "get",
                    login_url,
                    session=session,
                    headers={"Authorization": f"Basic {token}"},
                    logger=self.log,
                )
            )
        except requests.RequestException as e:
            self.log.debug("Error during Basic auth on %s: %s", login_url, e)
            return (False, None)

        _abort_if_rate_limited(response)

        if response is not None and response.status_code == 200:
            self.log.info("successful Basic auth on %s username=%s password=%s", login_url, username, password)
            return (
                True,
                AdminPanelLoginBruterResult(
                    url=login_url,
                    username=username,
                    password=password,
                    indicators=["http_basic_auth"],
                ),
            )
        return (True, None)

    def discover_login_paths(self, priority: TaskPriority, base_url: str) -> List[str]:
        """
        Discovers common admin login paths by checking predefined URLs.
        """

        found_paths = []
        not_found_paths = []
        paths = list(
            dict.fromkeys(
                COMMON_LOGIN_PATHS + scanned_assets_api.get_assets(priority, "get_admin_panel_urls", base_url)
            )
        )
        for path in paths:
            full_url = urllib.parse.urljoin(base_url, path)
            if self._is_login_path(full_url):
                self.log.info("Discovered login path: %s", full_url)
                found_paths.append(path)
            else:
                not_found_paths.append(path)
        self.log.info("Not found login paths on: %s", not_found_paths)
        return found_paths

    def detect_redirect(self, response: requests.Response, login_url: str) -> bool:
        """
        Detects if a redirect occurred that likely indicates a successful login.
        """
        login_path = urllib.parse.urlparse(login_url).path.rstrip("/")

        # Case 1: redirect not followed
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")
            if location:
                final_url = urllib.parse.urljoin(login_url, location)
                final_path = urllib.parse.urlparse(final_url).path.rstrip("/")

                if final_path and final_path != login_path:
                    return True

        # Case 2: redirect followed automatically
        if response.url:
            final_path = urllib.parse.urlparse(response.url).path.rstrip("/")

            if final_path and final_path != login_path:
                return True

        return False

    def brute_force_login_path(
        self,
        base_url: str,
        login_path: str,
        username: str,
        password: str,
        detected_logins: Optional[set[tuple[str, str]]] = None,
    ) -> Tuple[bool, Optional[AdminPanelLoginBruterResult]]:
        """
        Attempts to brute-force a single login path.
        Returns a tuple: (login_mechanism_found, AdminPanelLoginBruterResult)
        """
        self.log.debug("Trying %s:%s on %s/%s", username, password, base_url, login_path.lstrip("/"))
        login_url = urllib.parse.urljoin(base_url, login_path)
        session = requests.session()
        login_mechanism_found = False

        try:
            response = self.throttle_request(lambda: _get_login_page(login_url, self.log, session))
            if response is None:
                return False, None
            if self._is_basic_auth_challenge(response):
                if detected_logins is not None:
                    detected_logins.add((login_url, "http_basic_auth"))
                return self._try_basic_auth(session, login_url, username, password)
            if response.status_code != 200:
                # GET failed — the path may still be a JSON-only API endpoint;
                # attempt JSON login before giving up.
                return self._try_json_login(session, login_url, username, password)

            original_cookies = session.cookies.get_dict()
            soup = BeautifulSoup(response.text, "html.parser")
            forms = soup.find_all("form")

            # Form actions are relative to the page containing the form, which isn't login_url after a redirect
            # (e.g. /admin -> /panel/login.php). The fragment is dropped, as requests carries it over.
            page_url = login_url
            if urllib.parse.urlsplit(response.url).hostname == urllib.parse.urlsplit(login_url).hostname:
                page_url = urllib.parse.urldefrag(response.url).url

            for form in forms:
                action = form.get("action")
                form_url = urllib.parse.urljoin(page_url, action) if action else page_url
                inputs = form.find_all("input")

                form_data = {}
                found_username = False
                found_password = False

                for input_tag in inputs:
                    input_name = input_tag.get("name")
                    input_value = input_tag.get("value", "")
                    if input_name:
                        name_lower = input_name.lower()
                        input_type = input_tag.get("type", "").lower()
                        autocomplete = input_tag.get("autocomplete", "").lower()
                        if input_type == "hidden":
                            form_data[input_name] = input_value
                        # type="password" / autocomplete="current-password" are the
                        # most reliable password signals, so check them before the
                        # username hints (a name like "login_password" must not be
                        # mistaken for the identifier field).
                        elif (
                            input_type == "password"
                            or "password" in autocomplete
                            or any(hint in name_lower for hint in PASSWORD_FIELD_HINTS)
                        ):
                            form_data[input_name] = password
                            found_password = True
                        elif (
                            input_type in ("email", "tel")
                            or autocomplete == "username"
                            or any(hint in name_lower for hint in USERNAME_FIELD_HINTS)
                        ):
                            form_data[input_name] = username
                            found_username = True
                        else:
                            form_data[input_name] = input_value

                if not found_username or not found_password:
                    self.log.debug("Didn't find username/pwd in form, ignoring...")
                    continue
                else:
                    self.log.debug("Found username/pwd in form on %s, proceeding", login_url)
                    login_mechanism_found = True
                    if detected_logins is not None:
                        detected_logins.add((login_url, "html_login_form"))

                try:
                    self.log.debug("Post data: %s", form_data)
                    post_response = self.throttle_request(
                        lambda: http_requests.request(
                            "post",
                            form_url,
                            data=form_data,
                            session=session,
                            logger=self.log,
                        )
                    )
                except requests.RequestException as e:
                    self.log.debug(f"Error submitting to {form_url}: {e}")
                    continue

                if post_response is None:
                    continue

                _abort_if_rate_limited(post_response)

                redirect_detected = self.detect_redirect(post_response, form_url)

                indicators = []

                if redirect_detected:
                    indicators.append("redirect")

                new_cookies = session.cookies.get_dict()
                if len(new_cookies) > len(original_cookies):
                    indicators.append("session_cookie")

                if any(logout_message.lower() in post_response.text.lower() for logout_message in LOGOUT_MESSAGES):
                    indicators.append("logout_link")

                failure_detected = any(
                    msg.lower() in post_response.text.lower() and msg.lower() not in response.text.lower()
                    for msg in COMMON_FAILURE_MESSAGES
                )

                positive_signal = redirect_detected or "logout_link" in indicators or "session_cookie" in indicators

                if not failure_detected and positive_signal:
                    indicators.append("no_failure_messages")
                    login_success = True
                else:
                    login_success = False

                if login_success and indicators:
                    self.log.info(
                        "successful brute force form_url=%s username=%s password=%s", form_url, username, password
                    )
                    return (
                        True,
                        AdminPanelLoginBruterResult(
                            url=form_url,
                            username=username,
                            password=password,
                            indicators=indicators,
                        ),
                    )

        except RateLimitedError:
            # Rate limiting is per-host; propagate so scan() can abort the whole host.
            raise
        except Exception as e:
            self.log.warning(f"Error during brute force on {login_url}: {e}")

        if not login_mechanism_found:
            # No HTML form found — try JSON API login (e.g. Grafana, Portainer)
            return self._try_json_login(session, login_url, username, password)

        return (login_mechanism_found, None)

    def scan(
        self,
        task: Task,
        base_url: str,
        login_paths: List[str],
        detected_logins: Optional[set[tuple[str, str]]] = None,
    ) -> Tuple[List[AdminPanelLoginBruterResult], bool]:
        """
        Scans the target URL for vulnerable login paths using common credentials.
        Returns (results, rate_limited); rate_limited is True if the target responded
        with HTTP 429 and the scan was aborted before completing.
        """
        results: dict[tuple[str, str, str], AdminPanelLoginBruterResult] = {}
        credential_pairs = set()
        rate_limited = False

        try:
            for path in login_paths:
                self.log.info("Checking login path: %s", path)
                login_url = urllib.parse.urljoin(base_url, path)
                usernames = scanned_assets_api.get_assets(task.priority, "get_usernames", login_url)
                num_rechecked_credentials = 0
                passwords = get_passwords(task)
                credentials = [
                    (username, password)
                    for username in set(COMMON_USERNAMES + usernames)
                    for password in passwords + username_passwords(username)
                ]
                credentials = list(dict.fromkeys(credentials + COMMON_CREDENTIAL_PAIRS))
                random.shuffle(credentials)
                for username, password in credentials:
                    login_mechanism_found, result = self.brute_force_login_path(
                        base_url, path, username, password, detected_logins
                    )
                    if result:
                        self.log.info("Checking whether %s:%s indeed works", username, password)
                        rechecked = True
                        num_rechecked_credentials += 1
                        if (
                            num_rechecked_credentials
                            > Config.Modules.AdminPanelLoginBruter.ADMIN_PANEL_LOGIN_BRUTER_MAX_RECHECKS_PER_PATH
                        ):
                            self.log.info(
                                "Reached maximum number of rechecks (%d), skipping further rechecks to prevent spending too much time on this path",
                                Config.Modules.AdminPanelLoginBruter.ADMIN_PANEL_LOGIN_BRUTER_MAX_RECHECKS_PER_PATH,
                            )
                            break

                        for _ in range(Config.Modules.AdminPanelLoginBruter.ADMIN_PANEL_LOGIN_BRUTER_NUM_RECHECKS):
                            _, result_good_password = self.brute_force_login_path(base_url, path, username, password)
                            # We also try the random password, to make sure we don't "log in" with that password - if we do, that is a false
                            # positive.
                            has_login_mechanism_fake_password, result_fake_password = self.brute_force_login_path(
                                base_url,
                                path,
                                "this-username-should-not-exist",
                                binascii.hexlify(os.urandom(16)).decode("ascii"),
                            )

                            if not (
                                result_good_password and has_login_mechanism_fake_password and not result_fake_password
                            ):
                                rechecked = False
                                break

                        if rechecked:
                            # Different discovery paths can submit to the same login form.
                            key = (result.url, result.username, result.password)
                            if key in results:
                                existing = results[key]
                                existing.indicators = list(dict.fromkeys(existing.indicators + result.indicators))
                            else:
                                results[key] = result
                            credential_pairs.add((username, password))
                            self.log.info("rechecked - works!")
                        else:
                            self.log.info("rechecked - doesn't work")

                    if not login_mechanism_found:  # not worth trying all other credential pairs
                        break
        except RateLimitedError:
            rate_limited = True
            self.log.info("Aborting scan of %s: target is rate-limiting (HTTP 429)", base_url)

        if len(credential_pairs) > 1:
            # More than one successful working credential pair is most probably a FP. We do
            # accept working credentials on different paths though.
            results.clear()

        return list(results.values()), rate_limited

    def run(self, current_task: Task) -> None:
        url = get_target_url(current_task)
        results: List[AdminPanelLoginBruterResult] = []
        detected_logins: set[tuple[str, str]] = set()
        rate_limited = False
        try:
            login_paths = self.discover_login_paths(current_task.priority, url)

            # Always include known JSON-only API paths that won't pass the GET check.
            for path in JSON_API_PATHS:
                if path not in login_paths:
                    login_paths.append(path)

            random.shuffle(login_paths)

            results, rate_limited = self.scan(current_task, url, login_paths, detected_logins)
        except RateLimitedError:
            # 429 during discovery (before scan() runs). scan() catches 429 raised
            # during brute forcing itself, so this only fires in the discovery phase.
            rate_limited = True
            self.log.info("Aborting scan of %s during discovery: target is rate-limiting (HTTP 429)", url)

        if results:
            status = TaskStatus.INTERESTING
            status_reason = "Found weak credentials on admin panel(s): " + ", ".join(
                [f"{result.username}:{result.password} at {result.url}" for result in results]
            )
            if rate_limited:
                status_reason += " (scan aborted early: target rate-limited, HTTP 429)"
        elif rate_limited:
            status = TaskStatus.OK
            status_reason = "Scan aborted: target rate-limited (HTTP 429); results may be incomplete"
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(
            task=current_task,
            status=status,
            status_reason=status_reason,
            data={
                "results": [result.model_dump() for result in results],
                "detected_logins": [{"url": url, "method": method} for url, method in sorted(detected_logins)],
            },
        )


if __name__ == "__main__":
    AdminPanelLoginBruter.parallel_loop()
