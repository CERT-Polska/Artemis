import os
import socket
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

LOGS = Path("/artemis-logs")
REMOVE_LOGS_AFTER_DAYS = int(os.environ.get("REMOVE_LOGS_AFTER_DAYS", "30"))


def remove_old_logs(today: date) -> None:
    for path in LOGS.glob("docker-????-??-??.log"):
        try:
            day = datetime.strptime(path.name, "docker-%Y-%m-%d.log").date()
        except ValueError:
            continue
        if day <= today - timedelta(days=REMOVE_LOGS_AFTER_DAYS):
            path.unlink(missing_ok=True)


def collect() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("", 5514))
        listener.settimeout(60)
        day = None
        output = None
        message = b""
        while True:
            today = datetime.now(timezone.utc).date()
            if output is None or today != day:
                if output is not None:
                    output.close()
                day = today
                output = (LOGS / f"docker-{day}.log").open("ab", buffering=0)
                remove_old_logs(day)
                Path("/tmp/ready").touch()

            if message:
                output.write(message.rstrip(b"\n") + b"\n")
            try:
                message = listener.recv(65535)
            except TimeoutError:
                message = b""


if __name__ == "__main__":
    collect()
