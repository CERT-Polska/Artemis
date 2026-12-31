#!/usr/bin/env python3
import binascii
import ftplib
import io
import itertools
import os
import socket
import ssl
from typing import List, Optional, Tuple, Union

from karton.core import Task
from pydantic import BaseModel

from artemis import load_risk_class, scanned_assets_api, task_utils
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.module_base import ArtemisBase
from artemis.task_utils import get_target_host

BRUTE_CREDENTIALS = [
    ("anonymous", ""),
    ("ftp", "ftp"),
    ("admin", "admin"),
    ("admin", "1234"),
    ("admin", "12345"),
    ("root", "12345"),
    ("root", "root"),
    ("root", "toor"),
]


class SessionReusingFTP_TLS(ftplib.FTP_TLS):
    """
    ftplib.FTP_TLS that resumes the TLS session of the control connection on data connections. Servers that
    require it (e.g. vsftpd by default) refuse data connections without it with "522 SSL connection failed:
    session reuse required".
    """

    def ntransfercmd(self, cmd: str, rest: Union[int, str, None] = None) -> Tuple[socket.socket, Optional[int]]:
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:  # type: ignore[attr-defined]
            session = self.sock.session if isinstance(self.sock, ssl.SSLSocket) else None
            conn = self.context.wrap_socket(conn, server_hostname=self.host, session=session)
        return conn, size


class FTPBruterResult(BaseModel):
    welcome: Optional[str] = None
    credentials: List[Tuple[str, str]] = []
    files: List[str] = []
    tls: bool = False
    is_writable: bool = False


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class FTPBruter(ArtemisBase):
    """
    Performs a brute force attack on FTP servers to guess login and password.
    """

    identity = "ftp_bruter"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.FTP.value},
    ]

    def run(self, current_task: Task) -> None:
        host = get_target_host(current_task)
        port = current_task.get_payload("port")

        result = FTPBruterResult()

        usernames = scanned_assets_api.get_assets(
            current_task.priority, "get_usernames", task_utils.get_target_url(current_task, require_http=False)
        )
        passwords = [password for _, password in BRUTE_CREDENTIALS]
        try:
            for username, password in set(BRUTE_CREDENTIALS + list(itertools.product(usernames, passwords))):
                # We reconnect for each credential pair as some servers
                # (e.g. delfer/alpine-ftp-server:latest) don't work well
                # with multiple failed login attempts followed by a successful
                # one.

                # We want to check both FTP servers that require TLS and don't allow
                # cleartext connections and servers that don't support TLS.
                for tls in [False, True]:
                    if tls:
                        ssl_context = ssl.create_default_context()
                        ssl_context.check_hostname = False
                        ssl_context.verify_mode = ssl.VerifyMode.CERT_NONE
                        ftp = SessionReusingFTP_TLS(context=ssl_context)
                    else:
                        ftp = ftplib.FTP()  # type: ignore

                    ftp.connect(host=host, port=port, timeout=10)

                    result.welcome = ftp.welcome
                    result.tls = tls

                    try:
                        self.throttle_request(lambda: ftp.login(username, password))

                        result.credentials.append((username, password))

                        # Whatever goes wrong while checking whether the credentials allow writing (e.g. the server
                        # closes the connection or it times out), the credentials found above have to be kept.
                        try:
                            if tls:
                                # FTP_TLS sends AUTH TLS in login(), so PBSZ and PROT P have to come after it. Sent
                                # earlier, they go over the cleartext control connection and get rejected, which
                                # leaves the data channel unencrypted on servers that require it to be encrypted.
                                try:
                                    ftp.prot_p()
                                except ftplib.error_temp:
                                    pass
                                except ftplib.error_perm:
                                    pass

                            # Listing a directory may fail even when writing to it works (e.g. in an upload-only
                            # directory), so that shouldn't stop us from checking STOR.
                            try:
                                result.files.extend(ftp.nlst())
                            except ftplib.error_temp:
                                pass
                            except ftplib.error_perm:
                                pass

                            data = io.BytesIO(b"")
                            ftp.storbinary(
                                f"STOR {Config.Modules.FTPBruter.FTP_BRUTER_TEST_FILE_NAME_PREFIX}-{binascii.hexlify(os.urandom(10)).decode('ascii')}.txt",
                                data,
                            )
                            result.is_writable = True
                        except ftplib.all_errors:
                            pass
                    except ftplib.error_temp:
                        pass
                    except ftplib.error_perm:
                        pass
                    except EOFError:
                        pass
                    finally:
                        ftp.close()
        except ConnectionRefusedError:
            pass
        except TimeoutError:
            pass

        messages = []
        if result.credentials:
            messages.append(
                "Found working credentials for the FTP server: "
                + ", ".join(sorted([username + ":" + password for username, password in result.credentials]))
            )
        if result.is_writable:
            messages.append("The credentials allow creating files.")

        if messages:
            status = TaskStatus.INTERESTING
            status_reason = ", ".join(messages)
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=result)


if __name__ == "__main__":
    FTPBruter.parallel_loop()
