#!/usr/bin/env python3
import dataclasses
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from karton.core import Task

from artemis import load_risk_class
from artemis.binds import Service, TaskStatus, TaskType
from artemis.config import Config
from artemis.module_base import ArtemisBase
from artemis.task_utils import get_target_url


@dataclasses.dataclass
class Message:
    category: str
    problems: List[str]

    @property
    def message(self) -> str:
        return f"{self.category}: {', '.join(self.problems)}"


def process_json_data(result: Dict[str, Any]) -> List[Message]:
    for key, value in result.items():
        # The keys look like "[2. Missing HTTP Security Headers]". The numbers change when humble adds a section, so
        # let's compare only the name. The other sections don't list headers that need to be added.
        if not key.endswith(". Missing HTTP Security Headers]"):
            continue

        problems = [item for item in value if item != "Nothing to report, all seems OK!"]
        if problems:
            return [Message(category="Missing http security headers", problems=problems)]

    return []


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.LOW)
class Humble(ArtemisBase):
    """
    Runs humble - A HTTP Headers Analyzer.
    """

    identity = "humble"
    filters = [
        {"type": TaskType.SERVICE.value, "service": Service.HTTP.value},
    ]

    def run(self, current_task: Task) -> None:
        base_url = get_target_url(current_task)

        with tempfile.TemporaryDirectory() as output_directory:
            command = ["python3", "humble.py", "-u", base_url, "-b", "-o", "json", "-op", output_directory]
            if Config.Miscellaneous.CUSTOM_USER_AGENT:
                command.extend(["-H", f"User-Agent: {Config.Miscellaneous.CUSTOM_USER_AGENT}"])

            subprocess.check_output(command, cwd="/humble", stderr=subprocess.DEVNULL)
            (output_path,) = Path(output_directory).iterdir()
            data_str = output_path.read_text(encoding="utf-8")

        # Check if the input string is empty
        if data_str.strip():
            result = json.loads(data_str)
        else:
            result = []

        # Parse the JSON data
        messages = process_json_data(result)

        if messages:
            status = TaskStatus.INTERESTING
            status_reason = ", ".join([message.message for message in messages])
        else:
            status = TaskStatus.OK
            status_reason = None

        self.save_task_result(
            task=current_task,
            status=status,
            status_reason=status_reason,
            data={
                "original_result": result,
                "message_data": [dataclasses.asdict(message) for message in messages],
                "messages": [message.message for message in messages],
            },
        )


if __name__ == "__main__":
    Humble.parallel_loop()
