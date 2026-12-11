import datetime
import re
import time
from enum import Enum
from timeit import default_timer as timer
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import parse_qs, unquote, urlencode, urlparse, urlunparse

import more_itertools
import requests
from karton.core import Task

from artemis import load_risk_class
from artemis.config import Config
from artemis.http_requests import HTTPResponse
from artemis.modules.base.injection_detector_base import InjectionDetectorBase
from artemis.sql_injection_data import HEADERS, SQL_ERROR_MESSAGES


class Statements(Enum):
    sql_injection = "sql_injection"
    sql_time_based_injection = "sql_time_based_injection"
    headers_sql_injection = "headers_sql_injection"
    headers_time_based_sql_injection = "headers_time_based_sql_injection"


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.HIGH)
class SqlInjectionDetector(InjectionDetectorBase):
    """
    Module for detecting SQL injection and time-based SQL injection vulnerabilities.
    """

    identity = "sql_injection_detector"

    @staticmethod
    def change_sleep_to_0(payload: str) -> str:
        # Replace sleep(5) with sleep(0) so the baseline injects an empty sleep rather than an
        # empty parameter, which may hit different, faster code paths.
        return payload.replace(f"({Config.Modules.SqlInjectionDetector.SQL_INJECTION_TIME_THRESHOLD})", "(0)")

    @staticmethod
    def change_url_params(url: str, payload: str, param_batch: tuple[Any, ...]) -> str:
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)
        params = list(query_params.keys())
        new_query_params = {param: [payload] for param in params}
        assignments = {key: payload for key in param_batch}

        new_query_string = urlencode(new_query_params, doseq=True)
        new_url = urlunparse(
            (
                parsed_url.scheme,
                parsed_url.netloc,
                parsed_url.path,
                parsed_url.params,
                new_query_string,
                parsed_url.fragment,
            )
        )
        concatenation = "&" if SqlInjectionDetector.is_url_with_parameters(new_url) else "?"
        new_url = f"{new_url}" + concatenation + "&".join(f"{key}={value}" for key, value in assignments.items())
        return unquote(new_url)

    def measure_request_time(self, url: str, session: requests.Session, **kwargs: Dict[str, Any]) -> float:
        start = timer()
        try:
            if "headers" not in kwargs:
                self.session_clear_cookies_forgiving_http_get(session, url)
            else:
                self.session_clear_cookies_forgiving_http_get(session, url, headers=kwargs.get("headers"))
        except requests.exceptions.Timeout:
            return Config.Modules.SqlInjectionDetector.SQL_INJECTION_TIME_THRESHOLD

        return datetime.timedelta(seconds=timer() - start).seconds

    def contains_error(self, url: str, response: Optional[HTTPResponse]) -> str | None:
        if response is None:
            return None

        # 500 error code will not be matched as it's a significant source of FPs
        for message in SQL_ERROR_MESSAGES:
            if re.search(message, response.content):
                self.log.debug("Matched error: %s on %s", message, url)
                return message
        return None

    def _create_injected_url(
        self, url: str, payload: str, param_batch: tuple[Any, ...], use_change_url_params: bool
    ) -> str:
        if use_change_url_params:
            return self.change_url_params(url=url, payload=payload, param_batch=param_batch)
        return self.create_url_with_batch_payload(url=url, param_batch=param_batch, payload=payload)

    def _is_error_vulnerable(
        self,
        url_with: str,
        url_without: str,
        session: requests.Session,
        headers_with: Optional[Dict[str, str]] = None,
        headers_without: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        kwargs_with: Dict[str, Any] = {"headers": headers_with} if headers_with is not None else {}
        kwargs_without: Dict[str, Any] = {"headers": headers_without} if headers_without is not None else {}

        error = self.contains_error(
            url_with, self.session_clear_cookies_forgiving_http_get(session, url_with, **kwargs_with)
        )
        if (
            not self.contains_error(
                url_without, self.session_clear_cookies_forgiving_http_get(session, url_without, **kwargs_without)
            )
            and error
        ):
            return error
        return None

    def _is_time_vulnerable(
        self,
        url_with: str,
        url_without: str,
        session: requests.Session,
        headers_with: Optional[Dict[str, str]] = None,
        headers_without: Optional[Dict[str, str]] = None,
    ) -> bool:
        threshold = Config.Modules.SqlInjectionDetector.SQL_INJECTION_TIME_THRESHOLD
        kwargs_with: Dict[str, Any] = {"headers": headers_with} if headers_with is not None else {}
        kwargs_without: Dict[str, Any] = {"headers": headers_without} if headers_without is not None else {}

        return (
            self.measure_request_time(url_without, session, **kwargs_without) < threshold / 2
            and self.measure_request_time(url_with, session, **kwargs_with) >= threshold
        )

    def _confirm_time_based(
        self,
        url_with: str,
        url_without: str,
        session: requests.Session,
        headers_with: Optional[Dict[str, str]] = None,
        headers_without: Optional[Dict[str, str]] = None,
    ) -> bool:
        for _ in range(Config.Modules.SqlInjectionDetector.SQL_INJECTION_NUM_RETRIES_TIME_BASED):
            if not self._is_time_vulnerable(
                url_with=url_with,
                url_without=url_without,
                session=session,
                headers_with=headers_with,
                headers_without=headers_without,
            ):
                return False
        return True

    def _baseline_payload(
        self, payload: str, minimization_mode: Literal["error", "time"], baseline_payload: Optional[str]
    ) -> str:
        if minimization_mode == "error":
            if baseline_payload is None:
                raise ValueError("baseline_payload is required for error-based minimization")
            return baseline_payload
        return self.change_sleep_to_0(payload)

    def minimize_parameters(
        self,
        url: str,
        params: List[str],
        payload: str,
        use_change_url_params: bool,
        minimization_mode: Literal["error", "time"],
        session: requests.Session,
        baseline_payload: Optional[str] = None,
    ) -> List[str]:
        """
        Try to find the minimal set of parameters that still triggers SQLi. Currently minimizes to single parameters only.
        Falls back to original params if none work individually. When minimized parameters are found,
        the result is capped to SQL_INJECTION_MINIMAL_PARAMS_MAX_LEN.
        """
        payload_without_effect = self._baseline_payload(payload, minimization_mode, baseline_payload)

        def _triggers_param(param: str) -> bool:
            single_batch = (param,)
            url_with = self._create_injected_url(
                url=url, payload=payload, param_batch=single_batch, use_change_url_params=use_change_url_params
            )
            url_without = self._create_injected_url(
                url=url,
                payload=payload_without_effect,
                param_batch=single_batch,
                use_change_url_params=use_change_url_params,
            )
            if minimization_mode == "error":
                return bool(self._is_error_vulnerable(url_with, url_without, session))
            return self._is_time_vulnerable(url_with, url_without, session)

        mode_label = "error-based" if minimization_mode == "error" else "time-based"
        return self._minimize_candidates(
            candidates=params,
            is_vulnerable=_triggers_param,
            max_len=Config.Modules.SqlInjectionDetector.SQL_INJECTION_MINIMAL_PARAMS_MAX_LEN,
            log_prefix=f"SQLi {mode_label} parameter minimization",
        )

    @staticmethod
    def create_headers(payload: str) -> dict[str, str]:
        return {key: value + payload for key, value in HEADERS.items()}

    def minimize_headers(
        self,
        url: str,
        headers: Dict[str, str],
        payload: str,
        minimization_mode: Literal["error", "time"],
        session: requests.Session,
        baseline_payload: Optional[str] = None,
    ) -> Dict[str, str]:
        """
        Try to find the minimal set of headers that still triggers SQLi. Currently minimizes to single headers only.
        Falls back to original headers if none work individually. When minimized headers are found,
        the result is capped to SQL_INJECTION_MINIMAL_HEADERS_MAX_LEN.
        """
        payload_without_effect = self._baseline_payload(payload, minimization_mode, baseline_payload)

        def _triggers_header(header_name: str) -> bool:
            single_header = {header_name: headers[header_name]}
            no_effect_header = {header_name: HEADERS[header_name] + payload_without_effect}
            if minimization_mode == "error":
                return bool(
                    self._is_error_vulnerable(
                        url_with=url,
                        url_without=url,
                        session=session,
                        headers_with=single_header,
                        headers_without=no_effect_header,
                    )
                )
            return self._is_time_vulnerable(
                url_with=url,
                url_without=url,
                session=session,
                headers_with=single_header,
                headers_without=no_effect_header,
            )

        mode_label = "error-based" if minimization_mode == "error" else "time-based"
        minimal_names = self._minimize_candidates(
            candidates=list(headers.keys()),
            is_vulnerable=_triggers_header,
            max_len=Config.Modules.SqlInjectionDetector.SQL_INJECTION_MINIMAL_HEADERS_MAX_LEN,
            log_prefix=f"SQLi {mode_label} header minimization",
        )
        return {name: headers[name] for name in minimal_names}

    @staticmethod
    def create_status_reason(messages: List[Dict[str, Any]]) -> str:
        status_reason = []
        for injection_message in messages:
            base_reason = f"{injection_message.get('url')}: {injection_message.get('statement')}"

            headers_used = injection_message.get("headers")
            if headers_used:
                headers_text = ", ".join(f"{k}: {v}" for k, v in headers_used.items())
                base_reason += f" (Headers used: {headers_text})"

            status_reason.append(base_reason)
        return ", ".join(set(status_reason))

    def create_data(self, messages: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "result": self.deduplicate_messages(messages),
            "statements": {e.value: e.value for e in Statements},
        }

    def _scan_url_batch_error(
        self,
        url: str,
        param_batch: tuple[Any, ...],
        error_payloads: List[str],
        baseline_payload: str,
        use_change_url_params: bool,
        session: requests.Session,
        messages: List[Dict[str, Any]],
    ) -> tuple[int, bool]:
        max_url_length = 0
        for error_payload in error_payloads:
            url_with_payload = self._create_injected_url(
                url=url, payload=error_payload, param_batch=param_batch, use_change_url_params=use_change_url_params
            )
            max_url_length = max(max_url_length, len(url_with_payload))
            url_without_payload = self._create_injected_url(
                url=url, payload=baseline_payload, param_batch=param_batch, use_change_url_params=use_change_url_params
            )

            if error := self._is_error_vulnerable(url_with_payload, url_without_payload, session):
                minimal_params = self.minimize_parameters(
                    url=url,
                    params=list(param_batch),
                    payload=error_payload,
                    baseline_payload=baseline_payload,
                    use_change_url_params=use_change_url_params,
                    minimization_mode="error",
                    session=session,
                )
                minimal_url = self._create_injected_url(
                    url=url,
                    payload=error_payload,
                    param_batch=tuple(minimal_params),
                    use_change_url_params=use_change_url_params,
                )
                messages.append(
                    {
                        "url": minimal_url,
                        "headers": {},
                        "matched_error": error,
                        "statement": "It appears that this URL is vulnerable to SQL injection",
                        "code": Statements.sql_injection.value,
                    }
                )
                if Config.Modules.SqlInjectionDetector.SQL_INJECTION_STOP_ON_FIRST_MATCH:
                    return max_url_length, True
        return max_url_length, False

    def _scan_url_batch_time(
        self,
        url: str,
        param_batch: tuple[Any, ...],
        sleep_payloads: List[str],
        use_change_url_params: bool,
        session: requests.Session,
        messages: List[Dict[str, Any]],
    ) -> tuple[int, bool]:
        max_url_length = 0
        for sleep_payload in sleep_payloads:
            url_with_sleep = self._create_injected_url(
                url=url, payload=sleep_payload, param_batch=param_batch, use_change_url_params=use_change_url_params
            )
            max_url_length = max(max_url_length, len(url_with_sleep))
            url_without_sleep = self._create_injected_url(
                url=url,
                payload=self.change_sleep_to_0(sleep_payload),
                param_batch=param_batch,
                use_change_url_params=use_change_url_params,
            )

            if self._confirm_time_based(url_with_sleep, url_without_sleep, session):
                minimal_params = self.minimize_parameters(
                    url=url,
                    params=list(param_batch),
                    payload=sleep_payload,
                    use_change_url_params=use_change_url_params,
                    minimization_mode="time",
                    session=session,
                )
                minimal_url = self._create_injected_url(
                    url=url,
                    payload=sleep_payload,
                    param_batch=tuple(minimal_params),
                    use_change_url_params=use_change_url_params,
                )
                messages.append(
                    {
                        "url": minimal_url,
                        "headers": {},
                        "statement": "It appears that this URL is vulnerable to time-based SQL injection",
                        "code": Statements.sql_time_based_injection.value,
                    }
                )
                if Config.Modules.SqlInjectionDetector.SQL_INJECTION_STOP_ON_FIRST_MATCH:
                    return max_url_length, True
        return max_url_length, False

    def _scan_headers(
        self,
        url: str,
        error_payloads: List[str],
        baseline_payload: str,
        sleep_payloads: List[str],
        session: requests.Session,
        messages: List[Dict[str, Any]],
    ) -> bool:
        for error_payload in error_payloads:
            headers = self.create_headers(payload=error_payload)
            headers_no_payload = self.create_headers(payload=baseline_payload)

            if error := self._is_error_vulnerable(
                url_with=url,
                url_without=url,
                session=session,
                headers_with=headers,
                headers_without=headers_no_payload,
            ):
                minimal_headers = self.minimize_headers(
                    url=url,
                    headers=headers,
                    payload=error_payload,
                    baseline_payload=baseline_payload,
                    minimization_mode="error",
                    session=session,
                )
                messages.append(
                    {
                        "url": url,
                        "headers": minimal_headers,
                        "matched_error": error,
                        "statement": "It appears that this URL is vulnerable to SQL injection through HTTP Headers",
                        "code": Statements.headers_sql_injection.value,
                    }
                )
                if Config.Modules.SqlInjectionDetector.SQL_INJECTION_STOP_ON_FIRST_MATCH:
                    return True

        for sleep_payload in sleep_payloads:
            headers = self.create_headers(sleep_payload)
            headers_no_sleep = self.create_headers(self.change_sleep_to_0(sleep_payload))

            if self._confirm_time_based(
                url_with=url,
                url_without=url,
                session=session,
                headers_with=headers,
                headers_without=headers_no_sleep,
            ):
                minimal_headers = self.minimize_headers(
                    url=url,
                    headers=headers,
                    payload=sleep_payload,
                    minimization_mode="time",
                    session=session,
                )
                messages.append(
                    {
                        "url": url,
                        "headers": minimal_headers,
                        "statement": "It appears that this URL is vulnerable to time-based SQL injection through HTTP Headers",
                        "code": Statements.headers_time_based_sql_injection.value,
                    }
                )
                if Config.Modules.SqlInjectionDetector.SQL_INJECTION_STOP_ON_FIRST_MATCH:
                    return True

        return False

    def scan(self, urls: List[str], task: Task, session: requests.Session) -> List[Dict[str, Any]]:
        self.log.info("Scanning URLs: %s", urls)

        sleep_threshold = Config.Modules.SqlInjectionDetector.SQL_INJECTION_TIME_THRESHOLD
        sql_injection_sleep_payloads = [
            f"sleep({sleep_threshold})",
            f"pg_sleep({sleep_threshold})",
            f"'||sleep({sleep_threshold})||'",
            f"'||pg_sleep({sleep_threshold})||'",
        ]
        sql_injection_error_payloads = ["'\""]
        # Should be correct in all sql contexts: inside and outside strings, even after e.g. PHP addslashes()
        not_error_payload = "-1"
        message: List[Dict[str, Any]] = []

        for current_url in urls:
            parameters_to_scan = self.build_parameters_to_scan(task.priority, current_url)
            param_modes = [True, False] if self.is_url_with_parameters(current_url) else [False]

            for param_batch in more_itertools.batched(parameters_to_scan, 75):
                time_start = time.time()
                max_url_length = 0

                for use_change_url_params in param_modes:
                    err_len, stopped = self._scan_url_batch_error(
                        url=current_url,
                        param_batch=param_batch,
                        error_payloads=sql_injection_error_payloads,
                        baseline_payload=not_error_payload,
                        use_change_url_params=use_change_url_params,
                        session=session,
                        messages=message,
                    )
                    max_url_length = max(max_url_length, err_len)
                    if stopped:
                        return message

                    time_len, stopped = self._scan_url_batch_time(
                        url=current_url,
                        param_batch=param_batch,
                        sleep_payloads=sql_injection_sleep_payloads,
                        use_change_url_params=use_change_url_params,
                        session=session,
                        messages=message,
                    )
                    max_url_length = max(max_url_length, time_len)
                    if stopped:
                        return message

                self.log.info(
                    "Param batch of %d parameters took %f seconds, max_url_length=%d",
                    len(param_batch),
                    time.time() - time_start,
                    max_url_length,
                )

            if self._scan_headers(
                url=current_url,
                error_payloads=sql_injection_error_payloads,
                baseline_payload=not_error_payload,
                sleep_payloads=sql_injection_sleep_payloads,
                session=session,
                messages=message,
            ):
                return message

        return message


if __name__ == "__main__":
    SqlInjectionDetector.parallel_loop()
