import datetime
from typing import List, Optional

from karton.core import Task

from artemis import ip_utils, scanned_assets_api, task_utils, utils
from artemis.config import Config

PASSWORDS = {
    "admin",
    "administrator",
    "admin1",
    "wordpress",
    "password",
    "haslo",
    "1234",
    "12345",
    "123456",
    "123456789",
    "qwerty",
    "zaq12wsx",
} | set(Config.Miscellaneous.PASSWORD_BRUTER_ADDITIONAL_PASSWORDS)


def get_website_name(host: str) -> Optional[str]:
    if ip_utils.is_ip_address(host):
        return None

    domain_items = host.split(".")
    while domain_items and domain_items[0] in Config.Miscellaneous.STRIPPED_PREFIXES:
        domain_items = domain_items[1:]

    return domain_items[0] if domain_items else None


def username_passwords(username: str) -> List[str]:
    # First 20 matches for ^admin[0-9]{0,5}$ in SecLists
    # Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt
    suffixes = [""] + "1 123 2 12 1234 99 98 12345 5 3 11 97 8 2000 01 777 22 2012 9".split()
    suffixes.extend(["!", "1!", "123!", "@123"])
    suffixes.extend(["123456", "1234!", "01!", "007"])
    year = datetime.datetime.now().year
    years = [str(year - offset) for offset in range(4)]
    passwords = [username + suffix for suffix in suffixes + years]
    local_part, _, domain = username.partition("@")
    if local_part and domain and "@" not in domain:
        passwords.extend([local_part, local_part + "1", local_part + "123", local_part + "!"])
        passwords.extend(local_part + suffix for suffix in years)
    return list(dict.fromkeys(passwords))


def get_service_credentials(task: Task, defaults: list[tuple[str, str]]) -> set[tuple[str, str]]:
    target = task_utils.get_target_url(task, require_http=False)
    usernames = scanned_assets_api.get_assets(task.priority, "get_usernames", target)
    passwords = {password for _, password in defaults}
    credentials = set(defaults)
    credentials.update((user, password) for user in usernames for password in passwords)
    for user in set(usernames) | {user for user, _ in defaults}:
        credentials.update((user, password) for password in username_passwords(user))
    return credentials


def get_passwords(current_task: Task) -> List[str]:
    passwords = list(PASSWORDS)
    host = utils.get_host_from_url(task_utils.get_target_url(current_task))
    site_name = get_website_name(host)
    if site_name is not None:
        passwords.append(site_name)
        passwords.append(site_name + "123")
        passwords.append(site_name + "1")
        for year_relative in [0, -1, -2, -3]:
            passwords.append(site_name + str(datetime.datetime.now().year + year_relative))
    passwords.extend(
        scanned_assets_api.get_assets(current_task.priority, "get_passwords", task_utils.get_target_url(current_task))
    )
    return list(dict.fromkeys(passwords))
