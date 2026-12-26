from unittest import TestCase

from artemis.reporting.base.language import Language
from artemis.reporting.modules.bruter.reporter import BruterReporter
from artemis.reporting.modules.directory_index.reporter import DirectoryIndexReporter
from artemis.utils import is_directory_index


class BruterClassifierTest(TestCase):
    def check_report(self, path: str, content: str, expected: str = "") -> None:
        url = "https://example.org:443" + path
        task = {
            "headers": {"receiver": "bruter"},
            "payload": {},
            "payload_persistent": {"original_domain": "example.org"},
            "created_at": None,
            "result": {
                "found_urls": [
                    {"url": url, "content_prefix": content, "has_directory_index": is_directory_index(content)}
                ]
            },
        }
        reports = BruterReporter.create_reports(task, Language.en_US)  # type: ignore
        reports.extend(DirectoryIndexReporter.create_reports(task, Language.en_US))  # type: ignore
        self.assertEqual([(r.target, r.report_type) for r in reports], [(url, expected)] if expected else [])

    def test_configuration(self) -> None:
        for path, body in {
            "/.env": "\ufeff# test\r\nexport DB_PASSWORD = 'test'\r\n",
            "/.env.production.local": "APP_KEY=base64:test",
            "/backend/.env": "APP_DEBUG=false",
            "/.env.bak": "lowercase_key=value",
            "/.aws/credentials": "[default]\naws_access_key_id = example",
            "/.env/aws/config": "[profile dev]\nregion = eu-west-1",
            "/actuator/env": '{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment",',
            "/api/v1/status/config": '{"status":"success","data":{"yaml":"global: ..."}}',
            "/api/v1/status/flags": '{"status":"success","data":{"web.listen-address":":9090"}}',
            "/wp-config.php.bak": "<?php define('DB_NAME', 'test');",
        }.items():
            with self.subTest(path=path):
                self.check_report(path, body, "exposed_configuration_file")

    def test_diagnostics(self) -> None:
        for path, body in {
            "/actuator/gateway/routes": '[{"route_id":"test","uri":"http://internal"}]',
            "/api/v1/targets": '{"status":"success","data":{"activeTargets":[{"labels":',
            "/debug/pprof/": "<html><title>/debug/pprof/</title>goroutine heap</html>",
        }.items():
            with self.subTest(path=path):
                self.check_report(path, body, "exposed_diagnostics")

    def test_cache(self) -> None:
        for path, body in {
            "/wp-content/uploads/wp-staging/cache/backup_database.cache": 'a:1:{s:3:"key";i:1;}',
            "/wp-content/uploads/wp-staging/cache/jobCache_backup_job.cache": '{"job":"backup"}',
        }.items():
            with self.subTest(path=path):
                self.check_report(path, body, "exposed_cache")

    def test_logs_and_indexes(self) -> None:
        self.check_report(
            "/storage/logs/laravel.log", "[2025-01-02 12:34:56] production.ERROR: test", "exposed_log_file"
        )
        self.check_report(
            "/wp-content/uploads/cepw/",
            '<title>Index of /wp-content/uploads/cepw/</title><a href="test.pdf">test.pdf</a>',
            "directory_index",
        )

    def test_fallbacks(self) -> None:
        for path, body in {
            "/.env": "<html><body>\nAPP_KEY=test\n</body></html>",
            "/.env.local": "# APP_KEY=test",
            "/.aws/config": "[default]\nerror = denied",
            "/api/v1/targets": '{"status":"success","data":[]}',
            "/wp-content/uploads/wp-staging/cache/backup_database.cache": "<html>Login</html>",
            "/wp-content/uploads/wp-staging/cache/jobCache_backup_job.cache": '{"error":"denied"}',
            "/actuator/env": '{"status":401,"error":"Unauthorized"}',
            "/debug/pprof/": "<html>Login</html>",
            "/media/": "<html>Gallery</html>",
            "/other": "APP_KEY=test",
        }.items():
            with self.subTest(path=path):
                self.check_report(path, body)
