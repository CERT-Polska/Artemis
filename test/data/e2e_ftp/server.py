import os

from pyftpdlib.authorizers import DummyAuthorizer  # type: ignore
from pyftpdlib.handlers import FTPHandler  # type: ignore
from pyftpdlib.servers import FTPServer  # type: ignore

authorizer = DummyAuthorizer()
authorizer.add_user(os.environ["FTP_USER_NAME"], os.environ["FTP_USER_PASS"], os.environ["FTP_USER_HOME"], perm="elrw")
FTPHandler.authorizer = authorizer
FTPHandler.auth_failed_timeout = 0
FTPServer(("0.0.0.0", 21), FTPHandler).serve_forever()
