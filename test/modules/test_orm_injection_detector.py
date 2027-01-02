# type: ignore
from test.base import ArtemisModuleTestCase
from unittest.mock import patch

from karton.core import Task
from karton.core.task import TaskPriority

from artemis.binds import Service, TaskStatus, TaskType
from artemis.modules.orm_injection_detector import OrmInjectionDetector


class OrmInjectionDetectorTestCase(ArtemisModuleTestCase):
    karton_class = OrmInjectionDetector

    def test_orm_injection_detector(self) -> None:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
            payload={"host": "test-django-with-orm-injection", "port": 8000},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list

        results = call.kwargs["data"]["result"]
        parameters = {result["parameter"] for result in results}

        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        for result in call.kwargs["data"]["result"]:
            self.assertIn("test-django-with-orm-injection:8000", result["url"])

        self.assertIn("category__name", parameters)
        self.assertIn("content", parameters)
        self.assertIn("id", parameters)
        self.assertIn("title", parameters)

    def test_lookup_suffix_with_existing_lookup_param_preserves_siblings_and_baseline(self) -> None:
        original_url = (
            "http://test-django-with-orm-injection:8000/?category__name=Technology&creation_date__year__gte=2024"
        )
        matched = self.karton._test_lookup_suffix(original_url, "category__name", "__exact", "Technology")
        self.assertTrue(matched)

    def test_scan_with_raw_parameter_and_sibling_params(self) -> None:
        url = "http://test-django-with-orm-injection:8000/?category__name=Technology&creation_date__year__gte=2024"
        findings = self.karton.scan(Task({}), [url])
        self.assertTrue(findings)
        self.assertTrue(any(finding["url"] == url for finding in findings))

    def test_scan_tests_params_with_blank_values(self) -> None:
        with patch("artemis.modules.orm_injection_detector.get_injectable_parameters", return_value=[]), patch.object(
            self.karton, "_test_django_style_lookups", return_value=[]
        ) as lookups, patch.object(self.karton, "_test_django_sensitive_field_probes", return_value=[]):
            self.karton.scan(TaskPriority.NORMAL, ["http://example.com/?searchword=&debug"])

        params_to_test = lookups.call_args.args[1]
        self.assertEqual(params_to_test["searchword"], [""])
        self.assertEqual(params_to_test["debug"], [""])

    def test_lookup_suffix_keeps_sibling_params_with_blank_values(self) -> None:
        with patch.object(self.karton, "forgiving_http_get", return_value=None) as http_get:
            self.karton._test_lookup_suffix("http://example.com/?q=&id=1", "id", "__exact", "1")

        self.assertTrue(http_get.call_args_list)
        for call in http_get.call_args_list:
            self.assertIn("q=", call.args[0])
