"""
FTP servers for the ftp_bruter tests, each with a weak, writable account (admin:12345):

- forced-tls: requires TLS on both the control and the data connection,
- listing-disabled: plain FTP where the account can upload files but not list directories, like an upload-only
  directory (e.g. vsftpd with dirlist_enable=NO).
"""

import sys
import tempfile

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
from pyftpdlib.servers import FTPServer


class ForcedTLSHandler(TLS_FTPHandler):  # type: ignore
    certfile = "/app/cert.pem"
    tls_control_required = True
    tls_data_required = True


# Handler and account permissions: all of them, or all but "l" (listing directories).
SERVERS: dict[str, tuple[type[FTPHandler], str]] = {
    "forced-tls": (ForcedTLSHandler, "elradfmwMT"),
    "listing-disabled": (FTPHandler, "eradfmwMT"),
}


def main() -> None:
    handler, permissions = SERVERS[sys.argv[1]]
    # The failed-login delay isn't what these tests check, and it slows down every wrong guess.
    handler.auth_failed_timeout = 0
    handler.authorizer = DummyAuthorizer()
    handler.authorizer.add_user("admin", "12345", tempfile.mkdtemp(), perm=permissions)
    FTPServer(("0.0.0.0", 21), handler).serve_forever()


if __name__ == "__main__":
    main()
