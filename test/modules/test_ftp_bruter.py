from test.base import ArtemisModuleTestCase
from typing import Any

from karton.core import Task

from artemis.binds import Service, TaskStatus, TaskType
from artemis.modules.ftp_bruter import FTPBruter


class FTPBruterTest(ArtemisModuleTestCase):
    # The reason for ignoring mypy error is https://github.com/CERT-Polska/karton/issues/201
    karton_class = FTPBruter  # type: ignore

    def test_simple(self) -> None:
        self._check_weak_writable_server("test-ftp-server-with-easy-password")

    def test_forced_tls(self) -> None:
        # The server requires TLS on both the control and the data connection.
        self._check_weak_writable_server("test-ftp-server-with-forced-tls")

    def test_vsftpd_forced_ssl(self) -> None:
        # Besides requiring TLS on both connections, vsftpd requires data connections to reuse the TLS session.
        self._check_weak_writable_server("test-vsftpd-with-forced-ssl")

    def test_listing_disabled(self) -> None:
        # The account can upload files, but listing directories (NLST) fails.
        self._check_weak_writable_server("test-ftp-server-with-listing-disabled")

    def test_listing_and_writing_disabled(self) -> None:
        # Both NLST and STOR are denied: only a successful STOR may make the credentials count as writable.
        self._check_weak_non_writable_server("test-ftp-server-with-listing-and-writing-disabled")

    def test_nlst_closes_connection(self) -> None:
        # The server answers NLST with 421 and resets the connection, so STOR fails with a connection error. The
        # credentials found before that have to be kept.
        self._check_weak_non_writable_server("test-ftp-server-with-nlst-closing-connection")

    def _check_weak_writable_server(self, host: str) -> None:
        call = self._run_ftp_bruter(host)
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(
            call.kwargs["status_reason"],
            "Found working credentials for the FTP server: admin:12345, The credentials allow creating files.",
        )
        self.assertEqual(call.kwargs["data"].credentials, [("admin", "12345")])
        self.assertTrue(call.kwargs["data"].is_writable)

    def _check_weak_non_writable_server(self, host: str) -> None:
        call = self._run_ftp_bruter(host)
        self.assertEqual(call.kwargs["status"], TaskStatus.INTERESTING)
        self.assertEqual(call.kwargs["status_reason"], "Found working credentials for the FTP server: admin:12345")
        self.assertEqual(call.kwargs["data"].credentials, [("admin", "12345")])
        self.assertFalse(call.kwargs["data"].is_writable)

    def _run_ftp_bruter(self, host: str) -> Any:
        task = Task(
            {"type": TaskType.SERVICE.value, "service": Service.FTP},
            payload={"host": host, "port": 21},
        )
        self.run_task(task)
        (call,) = self.mock_db.save_task_result.call_args_list
        return call
