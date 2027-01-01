import unittest
from unittest.mock import patch

import requests_mock

from artemis.config import Config
from artemis.fallback_api_cache import FallbackAPICache


class TestFallbackAPICache(unittest.TestCase):
    # Not one of FallbackAPICache.Urls, as these are already cached in the Docker image.
    URL = "https://api.github.com/artemis-unit-test"

    def test_response_cached_with_github_api_key_is_used_without_it(self) -> None:
        self.addCleanup(FallbackAPICache.CACHE.cache.delete, urls=[self.URL])

        with requests_mock.Mocker() as mocker:
            mocker.get(self.URL, json={}, headers={"Vary": "Accept, Authorization, Cookie, X-GitHub-OTP"})
            for github_api_key in ["key", ""]:
                with patch.object(Config.Miscellaneous, "GITHUB_API_KEY", github_api_key):
                    FallbackAPICache.get(self.URL, allow_unknown=True)

        self.assertEqual([request.headers.get("Authorization") for request in mocker.request_history], ["Bearer key"])
