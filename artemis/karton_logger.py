import datetime
import fcntl
import os
import subprocess
from pathlib import Path
from typing import Any, Dict

from karton.core.karton import LogConsumer

from artemis.config import Config

LOGS_PATH = Path("/artemis-logs")
LOG_PREFIX = "karton-"
LEGACY_DATE_FORMAT = "%Y-%m-%d"
LOG_DATE_FORMAT = "%Y-%m-%d-%H"


class FileLogger(LogConsumer):
    identity = "file-logger"
    opened_file = None
    opened_file_hour = None

    def process_log(self, event: Dict[str, Any]) -> None:
        if event.get("type") == "log":

            hour = datetime.datetime.now().replace(minute=0, second=0, microsecond=0)
            if not self.opened_file or self.opened_file_hour != hour:
                if self.opened_file:
                    self.opened_file.close()
                self._rotate_logs(hour)
                self.opened_file_hour = hour
                self.opened_file = open(LOGS_PATH / f"{LOG_PREFIX}{hour.strftime(LOG_DATE_FORMAT)}.log", "a")
                # There should be one instance of the consumer, but for extra safety let's lock the file.
                # From the documentation (https://docs.python.org/3/library/fcntl.html):
                # "If LOCK_NB is used and the lock cannot be acquired, an OSError will be raised"
                # From https://www.gnu.org/software/libc/manual/html_node/File-Locks.html: "locks are released
                # when a process exits".
                fcntl.lockf(self.opened_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.opened_file.write(f"{event['name']}: {event['message']}\n")
            self.opened_file.flush()

    def _rotate_logs(self, hour: datetime.datetime) -> None:
        cutoff = hour.date() - datetime.timedelta(days=Config.Miscellaneous.REMOVE_KARTON_LOGS_AFTER_DAYS)
        active_timestamp = hour.strftime(LOG_DATE_FORMAT)
        for file_name in os.listdir(LOGS_PATH):
            if not file_name.endswith((".log", ".log.gz")):
                continue
            timestamp = file_name.removeprefix(LOG_PREFIX).split(".", 1)[0]
            if timestamp == active_timestamp:
                continue
            try:
                log_date = datetime.datetime.strptime(timestamp, LOG_DATE_FORMAT).date()
            except ValueError:
                # Keep rotating daily files created before hourly rotation was introduced.
                try:
                    log_date = datetime.datetime.strptime(timestamp, LEGACY_DATE_FORMAT).date()
                except ValueError:
                    continue

            if log_date < cutoff:
                try:
                    os.unlink(LOGS_PATH / file_name)
                except OSError:
                    pass
                continue

            if not file_name.endswith(".gz"):
                with open(LOGS_PATH / file_name, "a") as f:
                    try:
                        fcntl.lockf(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        # Do nothing if failed to acquire the lock
                        continue
                    subprocess.call(["gzip", "-9", LOGS_PATH / file_name])


if __name__ == "__main__":
    FileLogger().loop()
