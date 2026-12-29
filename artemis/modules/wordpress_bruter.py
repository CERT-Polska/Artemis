#!/usr/bin/env python3

from karton.core import Task

from artemis import load_risk_class, scanned_assets_api, task_utils
from artemis.binds import TaskStatus, TaskType, WebApplication
from artemis.config import Config
from artemis.module_base import ArtemisBase
from artemis.password_utils import get_passwords, username_passwords

MAX_USERNAMES_TO_CHECK = 3


@load_risk_class.load_risk_class(load_risk_class.LoadRiskClass.MEDIUM)
class WordPressBruter(ArtemisBase):
    """
    Performs a brute-force attack on WordPress credentials.
    """

    num_retries = Config.Miscellaneous.SLOW_MODULE_NUM_RETRIES
    identity = "wordpress_bruter"
    filters = [
        {"type": TaskType.WEBAPP.value, "webapp": WebApplication.WORDPRESS.value},
    ]

    def run(self, current_task: Task) -> None:
        url = current_task.get_payload("url")

        usernames = []

        try:
            users = self.http_get(url + "?rest_route=/wp/v2/users").json()
            for user_entry in users:
                usernames.append(user_entry["name"])
        except Exception:
            self.log.exception("Failed to enumerate WordPress users from %s", url)
        usernames += ["admin", "administrator", "wordpress"]
        usernames = usernames[:MAX_USERNAMES_TO_CHECK]
        usernames += scanned_assets_api.get_assets(
            current_task.priority, "get_usernames", task_utils.get_target_url(current_task)
        )
        usernames = list(set(usernames))

        passwords = get_passwords(current_task)

        self.log.info("Brute-forcing %s with usernames=%s passwords=%s", url, usernames, passwords)

        credentials = []
        for username in usernames:
            num_working_passwords_for_user = 0
            for password in dict.fromkeys(passwords + username_passwords(username)):
                content = self.http_post(
                    url + "/wp-login.php",
                    data={
                        "log": username,
                        "pwd": password,
                        "wp-submit": "Log In",
                        "redirect_to": "http://127.0.0.1:8080/wp-admin/",
                        "testcookie": "1",
                    },
                    cookies={"wordpress_test_cookie": "WP%20Cookie%20check"},
                ).content
                if "<title>Dashboard" in content or '<form class="admin-email-confirm-form"' in content:
                    num_working_passwords_for_user += 1
                    credentials.append((username, password))

            if num_working_passwords_for_user > 1:
                # It's not possible for multiple passwords for a single user to work - a sign of FP
                credentials = []
                break

        if credentials:
            status = TaskStatus.INTERESTING
            status_reason = "Found working credentials for the WordPress admin: " + ", ".join(
                sorted([username + ":" + password for username, password in credentials])
            )
        else:
            status = TaskStatus.OK
            status_reason = None
        self.save_task_result(task=current_task, status=status, status_reason=status_reason, data=credentials)


if __name__ == "__main__":
    WordPressBruter.parallel_loop()
