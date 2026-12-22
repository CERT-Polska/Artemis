import json
import logging
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from artemis.web_technology_identification import (
    TechDetectionFailedException,
    run_tech_detection,
    to_tag_strings,
)


class TestWebTechnologyIdentification(unittest.TestCase):
    def test_run_tech_detection(self) -> None:
        targets = [
            "http://test-old-wordpress",
            "http://test-old-joomla",
        ]

        logger = logging.Logger("test_logger")
        tech_results = run_tech_detection(targets, logger=logger)

        expected_results = {
            "http://test-old-wordpress": [
                "Apache HTTP Server:2.4.53",
                "WordPress Block Editor",
                "WordPress Site Editor",
                "WordPress:5.9.3",
                "MySQL",
                "PHP:7.4.29",
                "Debian",
            ],
            "http://test-old-joomla": [
                "Joomla",
                "Debian",
                "Apache HTTP Server:2.4.51",
                "PHP:8.0.15",
            ],
        }

        for target in targets:
            self.assertIn(target, tech_results)
            detected_tags = set(to_tag_strings(tech_results[target]))
            self.assertEqual(detected_tags, set(expected_results[target]))

            # to_tag_strings drops the CPE, so check it separately - it is what a CVE lookup
            # keys on. Apache is detected on both targets, and its version slot stays a
            # wildcard because Wappalyzer reports the version apart from the CPE template.
            (apache,) = [tech for tech in tech_results[target] if tech.name == "Apache HTTP Server"]
            self.assertEqual(apache.cpe, "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")

    @patch("artemis.web_technology_identification.subprocess.check_output")
    @patch("artemis.web_technology_identification.shutil.which", return_value="/usr/local/bin/wappalyzer")
    def test_skip_cart_functionality(self, _which: MagicMock, mock_check_output: MagicMock) -> None:
        url = "https://shop.example"
        items = [
            {"name": "Cart Functionality"},
            {"name": "cart functionality"},
            {"name": "CART FUNCTIONALITY"},
            {"name": "Shopify"},
        ]
        mock_check_output.return_value = json.dumps({url: items}).encode()

        results = run_tech_detection([url], logger=logging.Logger("test_logger"))

        self.assertEqual(to_tag_strings(results[url]), ["Shopify"])

    @patch("artemis.web_technology_identification.subprocess.check_output")
    @patch("artemis.web_technology_identification.shutil.which", return_value="/usr/local/bin/wappalyzer")
    def test_additional_technologies(self, _which: MagicMock, mock_check_output: MagicMock) -> None:
        targets = ["http://server", "http://server-with-dotnet"]
        mock_check_output.return_value = json.dumps(
            {
                targets[0]: [{"name": "Microsoft ASP.NET:4.8"}, {"name": "Windows Server"}],
                targets[1]: [{"name": "Microsoft ASP.NET"}, {"name": ".NET:8.0"}],
            }
        ).encode("utf-8")

        results = run_tech_detection(targets, logger=logging.Logger("test_logger"))

        self.assertCountEqual(
            to_tag_strings(results[targets[0]]), ["Microsoft ASP.NET:4.8", "Windows Server", ".NET", "Windows"]
        )
        self.assertCountEqual(to_tag_strings(results[targets[1]]), ["Microsoft ASP.NET", ".NET:8.0"])

    @patch("artemis.web_technology_identification.subprocess.check_output")
    @patch("artemis.web_technology_identification.subprocess.run")
    @patch("artemis.web_technology_identification.shutil.which", return_value="/usr/local/bin/wappalyzer")
    def test_no_go_toolchain_at_runtime(
        self, _which: MagicMock, mock_run: MagicMock, mock_check_output: MagicMock
    ) -> None:
        # The wappalyzergo version has to come from go.mod at image build time (docker/Dockerfile),
        # not from whatever is newest upstream - so at scan time no `go` command may run at all.
        mock_check_output.return_value = b"{}"

        run_tech_detection(["http://example.com"], logger=logging.Logger("test_logger"))

        self.assertEqual(mock_run.call_args_list, [])

        # Assert on what is being executed instead of on which function executes it, so a `go get`
        # smuggled through check_output would still fail this test.
        (call,) = mock_check_output.call_args_list
        self.assertEqual(call.args[0][0], "/usr/local/bin/wappalyzer")

    @patch("artemis.web_technology_identification.subprocess.check_output")
    @patch("artemis.web_technology_identification.shutil.which", return_value="/usr/local/bin/wappalyzer")
    def test_broken_detection_raises_instead_of_reporting_no_technologies(
        self, _which: MagicMock, mock_check_output: MagicMock
    ) -> None:
        # Both ways the detection itself can break: the wrapper failing to run (e.g. missing binary)
        # and it returning something that isn't the expected output. Neither may
        # be reported as "this target runs no technologies" - the callers have no way to tell the difference.
        mock_check_output.side_effect = subprocess.CalledProcessError(1, ["wappalyzer"])
        with self.assertRaises(TechDetectionFailedException):
            run_tech_detection(["http://example.com"], logger=logging.Logger("test_logger"))

        mock_check_output.side_effect = None
        mock_check_output.return_value = b"not json"
        with self.assertRaises(TechDetectionFailedException):
            run_tech_detection(["http://example.com"], logger=logging.Logger("test_logger"))

    @patch("artemis.web_technology_identification.shutil.which", return_value=None)
    def test_missing_wrapper_raises_the_same_exception(self, _which: MagicMock) -> None:
        # A missing binary is the same class of failure, so a caller catching the domain exception
        # must not have to also know about FileNotFoundError.
        with self.assertRaises(TechDetectionFailedException):
            run_tech_detection(["http://example.com"], logger=logging.Logger("test_logger"))

    @patch("artemis.web_technology_identification.subprocess.check_output")
    @patch("artemis.web_technology_identification.shutil.which", return_value="/usr/local/bin/wappalyzer")
    def test_url_absent_from_output_is_still_present(self, _which: MagicMock, mock_check_output: MagicMock) -> None:
        # Wappalyzer returns only one of the two requested URLs; the omitted one must
        # still be present in the result (with an empty list) per the url -> list contract.
        mock_check_output.return_value = json.dumps(
            {
                "http://has-tech": [
                    {
                        "name": "Apache HTTP Server:2.4.53",
                        "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                        "categories": ["Web servers"],
                    }
                ],
            }
        ).encode("utf-8")

        logger = logging.Logger("test_logger")
        results = run_tech_detection(["http://has-tech", "http://no-tech"], logger=logger)

        self.assertIn("http://no-tech", results)
        self.assertEqual(results["http://no-tech"], [])
        self.assertEqual([tech.name for tech in results["http://has-tech"]], ["Apache HTTP Server"])
