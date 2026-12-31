import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from jinja2 import Environment

from artemis.reporting.base.language import Language
from artemis.reporting.exceptions import TranslationNotFoundException
from artemis.reporting.export.translations import install_translations


class TranslationsTest(unittest.TestCase):
    def _environment(self, language: Language) -> Environment:
        environment = Environment(extensions=["jinja2.ext.i18n"])
        environment.globals["report_meta"] = lambda report: ""
        environment.globals["knowledge_base_link"] = lambda path, label: ""
        with tempfile.TemporaryDirectory() as tmp_dir:
            install_translations(
                language,
                environment,
                Path(tmp_dir) / "translations.po",
                Path(tmp_dir) / "compiled.mo",
            )
        return environment

    @staticmethod
    def _cve_report(technology_name: str, cve_count: int) -> Any:
        cves = [
            SimpleNamespace(id=f"CVE-2024-{index:04d}", cvss_score=None, description=None) for index in range(cve_count)
        ]
        return SimpleNamespace(
            report_type="technology_cve_found",
            target="https://example.test",
            additional_data=SimpleNamespace(
                technology_name=technology_name,
                technology_version=None,
                cves=cves,
                max_cvss=None,
            ),
        )

    def test_polish_plural_forms_are_rendered(self) -> None:
        environment = self._environment(Language("pl_PL"))
        template_path = (
            Path(__file__).parents[2] / "artemis/reporting/modules/cve_lookup/template_technology_cve_found.jinja2"
        )
        template = environment.from_string(template_path.read_text())
        output = template.render(
            {
                "data": {
                    "contains_type": {"technology_cve_found"},
                    "reports": [self._cve_report("one.example", 1), self._cve_report("five.example", 5)],
                }
            }
        )
        self.assertIn("ma 1 znaną podatność CVE.", output)
        self.assertIn("ma 5 znanych podatności CVE.", output)

    def test_missing_plural_translation_raises(self) -> None:
        environment = self._environment(Language("pl_PL"))
        template = environment.from_string(
            "{% trans count=count %}missing item{% pluralize %}missing %(count)s items{% endtrans %}"
        )
        with self.assertRaises(TranslationNotFoundException):
            template.render(count=1)
        with self.assertRaises(TranslationNotFoundException):
            template.render(count=2)

    def test_missing_singular_translation_raises(self) -> None:
        environment = self._environment(Language("pl_PL"))
        template = environment.from_string("{% trans %}missing singular message{% endtrans %}")
        with self.assertRaises(TranslationNotFoundException):
            template.render()

    def test_english_plural_still_renders(self) -> None:
        environment = self._environment(Language("en_US"))
        template = environment.from_string(
            "{% trans count=count %}has {{ count }} known CVE.{% pluralize %}has {{ count }} known CVEs.{% endtrans %}"
        )
        self.assertEqual(template.render(count=1), "has 1 known CVE.")
        self.assertEqual(template.render(count=2), "has 2 known CVEs.")
