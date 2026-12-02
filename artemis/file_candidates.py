from datetime import date

from artemis.password_utils import get_website_name


BACKUP_EXTENSIONS = frozenset({"7z", "bak", "sql", "sql.gz", "tar", "tar.bz2", "tar.gz", "tar.xz", "tgz", "zip"})


def get_backup_filenames(host: str) -> list[str]:
    """Return five years of backup filenames, newest first, followed by undated filenames."""
    domain = host.removesuffix(".")
    if domain.lower().startswith("www."):
        domain = domain[4:]
    site_name = get_website_name(domain)

    current_year = date.today().year
    site_names = dict.fromkeys((site_name, domain, domain.removeprefix("www."), domain.removeprefix("www.").split('.')[0]))
    filenames = []
    for extension in BACKUP_EXTENSIONS:
        for year in range(current_year, current_year - 5, -1):
            for name in site_names:
                filenames.append(f"{name}-{year:04d}.{extension}")
                filenames.append(f"{name}{year:04d}.{extension}")
        for name in site_names:
            filenames.append(f"{name}.{extension}")
    return filenames


def _is_valid_site_name(name: str) -> bool:
    return name.replace("-", "").replace("_", "").isalnum()
