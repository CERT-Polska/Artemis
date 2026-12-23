import json
from typing import Any

import requests

from artemis.json_utils import JSONEncoderAdditionalTypes


class DBProxy:
    CONNECT_TIMEOUT_SECONDS = 5
    READ_TIMEOUT_SECONDS = 120

    # Internal calls must stream complete responses and never use a scanner's HTTP proxy.
    def __init__(self, service: str) -> None:
        self.url = f"http://{service}:8000"
        self.session = requests.Session()
        self.session.trust_env = False

    def post(self, operation: str, **payload: Any) -> requests.Response:
        response = self.session.post(
            f"{self.url}/{operation}",
            data=json.dumps(payload, cls=JSONEncoderAdditionalTypes).encode(),
            headers={"Content-Type": "application/json"},
            timeout=(self.CONNECT_TIMEOUT_SECONDS, self.READ_TIMEOUT_SECONDS),
            allow_redirects=False,
            stream=True,
        )
        if response.status_code != 200:
            response.close()
            raise requests.HTTPError(f"{operation} returned HTTP {response.status_code}", response=response)
        return response

    def call(self, operation: str, **payload: Any) -> Any:
        with self.post(operation, **payload) as response:
            return response.json()

    def call_bool(self, operation: str, **payload: Any) -> bool:
        result = self.call(operation, **payload)
        if not isinstance(result, bool):
            raise ValueError(f"Expected a boolean from {operation}")
        return result
