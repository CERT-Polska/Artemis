from unittest import TestCase
from unittest.mock import MagicMock, patch

from artemis.config import Config
from artemis.modules.subdomain_enumeration import SubdomainEnumeration


class GauTest(TestCase):
    @patch.object(Config.Modules.SubdomainEnumeration, "GAU_ADDITIONAL_OPTIONS", ["--providers", "wayback"])
    @patch("artemis.modules.subdomain_enumeration.check_output_log_on_error")
    def test_gau_extracts_unique_hostnames(self, run_tool: MagicMock) -> None:
        scanner = object.__new__(SubdomainEnumeration)
        run_tool.return_value = b"https://a.example.com/one\nhttp://a.example.com/two\nhttps://b.example.com:8443/\n"

        assert scanner.get_subdomains_from_gau("example.com") == {"a.example.com", "b.example.com"}
        run_tool.assert_called_once_with(["gau", "--subs", "--providers", "wayback"], scanner.log, input=b"example.com")
