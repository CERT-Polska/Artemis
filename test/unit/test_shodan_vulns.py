import unittest
from unittest.mock import MagicMock, patch

import shodan  # type: ignore

from artemis.binds import TaskStatus
from artemis.modules.shodan_vulns import ShodanVulns


class TestShodanVulnsErrors(unittest.TestCase):
    def _scan(self, error: str) -> MagicMock:
        module = MagicMock()
        with patch("artemis.modules.shodan_vulns.shodan.Shodan") as client:
            client.return_value.host.side_effect = shodan.APIError(error)
            ShodanVulns.scan(module, MagicMock(), "192.0.2.1")
        return module

    def test_ip_unknown_to_shodan(self) -> None:
        module = self._scan("No information available for that IP.")
        module.save_task_result.assert_called_once()
        self.assertEqual(module.save_task_result.call_args.kwargs["status"], TaskStatus.OK)

    def test_other_errors_still_fail_the_task(self) -> None:
        with self.assertRaises(shodan.APIError):
            self._scan("Invalid API key")
