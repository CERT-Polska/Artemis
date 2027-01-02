import os
import tempfile
import unittest

from artemis.nuclei_template_paths import missing_template_paths


class NucleiTemplatePathsTest(unittest.TestCase):
    def test_reports_paths_that_are_not_in_the_template_tree(self) -> None:
        with tempfile.TemporaryDirectory() as templates_location:
            os.makedirs(os.path.join(templates_location, "http/misconfiguration"))
            with open(os.path.join(templates_location, "http/misconfiguration/present.yaml"), "w"):
                pass

            self.assertEqual(
                missing_template_paths(
                    [
                        "http/misconfiguration/present.yaml",
                        "http/misconfiguration/absent.yaml",
                        "http/vulnerabilities/generic/absent.yaml",
                    ],
                    templates_location,
                ),
                [
                    "http/misconfiguration/absent.yaml",
                    "http/vulnerabilities/generic/absent.yaml",
                ],
            )

    def test_template_ids_and_groups_are_not_checked_against_the_template_tree(self) -> None:
        with tempfile.TemporaryDirectory() as templates_location:
            self.assertEqual(
                missing_template_paths(["custom:CVE-2024-4836", "group:sql-injection"], templates_location), []
            )

    def test_absolute_paths_are_checked_as_they_are(self) -> None:
        with tempfile.TemporaryDirectory() as templates_location:
            template_path = os.path.join(
                templates_location, "nuclei_templates_custom", "error-based-sql-injection.yaml"
            )
            os.makedirs(os.path.dirname(template_path))
            with open(template_path, "w"):
                pass

            self.assertEqual(missing_template_paths([template_path], templates_location), [])
            self.assertEqual(
                missing_template_paths([template_path + ".renamed"], templates_location),
                [template_path + ".renamed"],
            )
