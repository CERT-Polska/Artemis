import logging
from typing import Any

import requests

from artemis import http_requests
from artemis.config import Config

PLACEHOLDER_PAGE_CONTENT_FILENAME = Config.Modules.PlaceholderPageContent.PLACEHOLDER_PAGE_CONTENT_FILENAME


PLACEHOLDER_PAGE_CONTENT = []
with open(PLACEHOLDER_PAGE_CONTENT_FILENAME, "r", encoding="utf-8") as file:
    for keyword in file:
        if keyword.strip():
            PLACEHOLDER_PAGE_CONTENT.append(keyword)


class PlaceholderPageDetector:
    def __init__(self) -> None:
        self.placeholder_content = PLACEHOLDER_PAGE_CONTENT

    @staticmethod
    def check_response(domain: str, *, logger: logging.Logger | None = None) -> Any:
        url = "http://" + domain
        try:
            response = http_requests.get(url, logger=logger)
        except requests.RequestException:
            url = "https://" + domain
            try:
                response = http_requests.get(url, logger=logger)
            except requests.RequestException:
                return False
        return response

    def is_placeholder(self, domain: str, *, logger: logging.Logger | None = None) -> bool:
        response = self.check_response(domain, logger=logger)
        if response:
            html_content = response.content
            for keywords in self.placeholder_content:
                if keywords.strip() in html_content:
                    return True
        return False
