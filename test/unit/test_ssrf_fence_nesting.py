import socket
import unittest
from unittest.mock import patch

from artemis import ssrf
from artemis.config import Config
from artemis.ssrf import SSRFDetected, ssrf_fence

PRIVATE = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 80))]


class TestNestedSSRFFence(unittest.TestCase):
    def test_outer_fence_stays_active_after_inner_one(self) -> None:
        with (
            patch.object(Config.SSRF, "SSRF_PROTECTION_ENABLED", True),
            patch.object(ssrf, "_getaddrinfo", return_value=PRIVATE),
        ):
            with ssrf_fence():
                with ssrf_fence():
                    pass
                with self.assertRaises(SSRFDetected):
                    socket.getaddrinfo("example.com", 80)
            socket.getaddrinfo("example.com", 80)  # outside the fence: no exception
