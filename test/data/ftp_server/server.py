"""
FTP servers for the ftp_bruter tests, each with a weak account (admin:12345):

- forced-tls: requires TLS on both the control and the data connection,
- listing-disabled: plain FTP where the account can upload files but not list directories, like an upload-only
  directory (e.g. vsftpd with dirlist_enable=NO),
- listing-and-writing-disabled: plain FTP where the account can change directories, but neither list them nor
  upload files,
- nlst-closing-connection: plain FTP that answers NLST with "421 Service closing control connection." and then
  resets the connection, so that the next command fails with a connection error rather than end of file.
"""

import socket
import struct
import sys
import tempfile

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
from pyftpdlib.servers import FTPServer


class ForcedTLSHandler(TLS_FTPHandler):  # type: ignore
    certfile = "/app/cert.pem"
    tls_control_required = True
    tls_data_required = True


class NlstClosingConnectionHandler(FTPHandler):  # type: ignore
    def ftp_NLST(self, path: str) -> None:
        self.respond("421 Service closing control connection.")
        # Stop reading commands, so that the client's next one waits for a reply, and reset the connection a
        # moment later: the client has read the 421 by then, and its wait ends with the reset, not with EOF.
        self.del_channel()
        self.ioloop.call_later(0.5, self._reset_connection, _errback=self.handle_error)

    def _reset_connection(self) -> None:
        # SO_LINGER with a zero timeout makes close() send RST instead of FIN.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.close()


# Handler and account permissions, as in pyftpdlib's DummyAuthorizer ("e": change directory, "l": list files,
# "w": upload files, "elradfmwMT": all permissions).
SERVERS: dict[str, tuple[type[FTPHandler], str]] = {
    "forced-tls": (ForcedTLSHandler, "elradfmwMT"),
    "listing-disabled": (FTPHandler, "eradfmwMT"),
    "listing-and-writing-disabled": (FTPHandler, "e"),
    "nlst-closing-connection": (NlstClosingConnectionHandler, "elradfmwMT"),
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
