import os

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

authorizer = DummyAuthorizer()
authorizer.add_user(os.environ["FTP_USER_NAME"], os.environ["FTP_USER_PASS"], os.environ["FTP_USER_HOME"], perm="elrw")
FTPHandler.authorizer = authorizer
FTPHandler.auth_failed_timeout = 0
FTPServer(("0.0.0.0", 21), FTPHandler).serve_forever()
