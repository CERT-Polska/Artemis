import unittest
from unittest import mock

import requests

from artemis.config import Config
from artemis.reporting.utils import cached_get

PUBLIC_URL = "http://example.com/"


class CachedGetThroughEgressProxyTest(unittest.TestCase):
    """Run only in the network-isolated test-egress-isolated container (docker-compose.test.yaml),
    which has no route to the internet except through the egress proxy. cached_get proxies only
    when EGRESS_PROXY_URL is set (the autoreporter gets it from docker-compose.yaml), by passing
    the requests `proxies` argument explicitly (requests "Proxies" docs:
    https://requests.readthedocs.io/en/latest/user/advanced/#proxies) - with no other route,
    whether a request succeeds shows whether the proxy was used."""

    def test_cached_get_without_proxy_url_fails(self) -> None:
        with mock.patch.object(Config.Miscellaneous, "EGRESS_PROXY_URL", ""):
            with self.assertRaises(requests.exceptions.RequestException):
                cached_get(PUBLIC_URL)

    def test_cached_get_with_proxy_url_succeeds(self) -> None:
        response = cached_get(PUBLIC_URL)
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
