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
    return passwords
