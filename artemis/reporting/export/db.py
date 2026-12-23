import datetime
from collections import defaultdict
from typing import Any, DefaultDict, Dict, List, Optional, Set, Tuple

from karton.core import Task
from tqdm import tqdm

from artemis.autoreporter_db import AutoreporterDB
from artemis.blocklist import BlocklistItem, blocklist_reports
from artemis.config import Config
from artemis.reporting.base.asset import Asset
from artemis.reporting.base.asset_type import AssetType
from artemis.reporting.base.language import Language
from artemis.reporting.base.report import Report
from artemis.reporting.base.reporters import (
    assets_from_task_result,
    reports_from_task_result,
)
from artemis.reporting.severity import get_severity
from artemis.reporting.utils import get_top_level_target
from artemis.task_utils import get_target_host

MERGEABLE_ASSET_FIELDS = ("version", "cpe")


def _fill_missing_data(asset: Asset, duplicate: Asset) -> None:
    """Copies the data `duplicate` has and `asset` lacks.

    Modules detect overlapping sets of facts about the same asset - e.g. both webapp_identifier and
    wp_scanner report a WordPress CMS on the same URL, but only the former knows a CPE, and either of them
    may fail to determine the version. Keeping only the description that happened to be loaded first would
    therefore drop data depending on the order the database returned the rows in.

    A value that is already there is never overwritten: when both descriptions know a fact and disagree
    (two versions detected by two different methods), choosing between them is a separate problem and
    both answers are equally true as far as this function is concerned.

    `asset` is modified in place, which the whole mechanism depends on - it works because Asset is a plain,
    non-frozen dataclass, and because the object modified here is the one already collected for the export.
    """
    for field_name in MERGEABLE_ASSET_FIELDS:
        if getattr(asset, field_name) is None:
            setattr(asset, field_name, getattr(duplicate, field_name))


class DataLoader:
    """
    A wrapper around DB that loads data and converts them to Reports.
    """

    def __init__(
        self,
        db: AutoreporterDB,
        blocklist: List[BlocklistItem],
        language: Language,
        tag: Optional[str],
        silent: bool = False,
        include_only_results_since: Optional[datetime.datetime] = None,
    ):
        self._db = db
        self._blocklist = blocklist
        self._language = language
        self._tag = tag
        self._data_initialized = False
        self._silent = silent
        self._include_only_results_since = include_only_results_since

    def _initialize_data_if_needed(self) -> None:
        """
        Because going through the data takes a long time, we want to do at most one pass and
        save the results in instance variables.

        This happens transparently - data initialization will happen on the first access of any
        property.
        """
        if self._data_initialized:
            return

        self._reports = []
        self._assets = []
        self._ips = {}
        self._hosts_with_waf_detected: Set[str] = set()
        self._scanned_top_level_targets = set()
        self._scanned_targets = set()
        self._tag_stats: DefaultDict[str, int] = defaultdict(lambda: 0)

        results = self._db.get_task_results_since(
            self._include_only_results_since
            or datetime.datetime.now() - datetime.timedelta(days=Config.Reporting.REPORTING_MAX_VULN_AGE_DAYS),
            tag=self._tag,
        )
        if not self._silent:
            results = tqdm(results)  # type: ignore

        seen_assets: Dict[Tuple[AssetType, Optional[str], str, Optional[str]], Asset] = {}

        for result in results:
            result_tag = result["task"].get("payload_persistent", {}).get("tag", None)
            self._tag_stats[result_tag] += 1

            try:
                top_level_target = get_top_level_target(result["task"])
            except ValueError:
                top_level_target = None

            if top_level_target:
                self._scanned_top_level_targets.add(top_level_target)

            if isinstance(result["result"], dict) and result["result"].get("waf_detected", False):
                self._hosts_with_waf_detected.add(DataLoader._get_target_host(result["task"]))

            if result["task"]["headers"]["receiver"] == "IPLookup":
                if isinstance(result.get("result", {}), dict):
                    self._ips[result["target_string"]] = list(result["result"].get("ips", []))

            self._scanned_targets.add(DataLoader._get_target_host(result["task"]))

            # The underlying data format changed, let's not require the reporters to change
            data_for_reporters = result["task"]
            data_for_reporters.update(result)

            reports_to_add = reports_from_task_result(data_for_reporters, self._language)
            for report_to_add in reports_to_add:
                if not report_to_add.top_level_target:
                    raise RuntimeError(
                        f'Reports should have top_level_targets, one from {result["task"]["headers"]["receiver"]} (id {result["id"]}) doesn\'t'
                    )

                report_to_add.tag = result_tag
                report_to_add.target_is_ip_address__as_property = report_to_add.target_is_ip_address()
                if "original_ip" in result["task"].get("payload_persistent", {}):
                    report_to_add.target_ip = result["task"]["payload_persistent"]["original_ip"]
                    report_to_add.target_ip_checked = True
                report_to_add.original_karton_name = result["task"]["headers"]["receiver"]
                report_to_add.original_task_result_id = result["id"]
                report_to_add.original_task_result_root_uid = result["analysis_id"]
                report_to_add.original_task_target_string = result["target_string"]
                report_to_add.severity = get_severity(report_to_add)
                report_to_add.normal_form = report_to_add.get_normal_form()
                report_to_add.last_domain = result["task"]["payload"].get("last_domain", None)

            if reports_to_add and not result["status"] == "INTERESTING":
                raise RuntimeError("We expect all task results that lead to reports to have status = INTERESTING")

            assets_to_add = assets_from_task_result(data_for_reporters)

            for asset_to_add in assets_to_add:
                asset_to_add.original_karton_name = result["task"]["headers"]["receiver"]
                asset_to_add.original_task_result_id = result["id"]
                domain = asset_to_add.name if asset_to_add.asset_type == AssetType.DOMAIN else None
                asset_to_add.last_domain = domain or result["task"]["payload"].get("last_domain", None)
                asset_to_add.top_level_target = top_level_target
                if not asset_to_add.top_level_target and result["task"]["headers"]["receiver"] == "classifier":
                    asset_to_add.top_level_target = asset_to_add.name
                if not asset_to_add.top_level_target:
                    raise RuntimeError(
                        f'Assets should have top_level_targets, one from {result["task"]["headers"]["receiver"]} (id {result["id"]}) doesn\'t'
                    )

            assets_filtered: List[Asset] = []
            for item in assets_to_add:
                # We save last domain so that even if an IP occurs multiple times on multiple domains, we'll still
                # save it for each domain.
                key = (item.asset_type, item.additional_type, item.name, item.last_domain)
                if key in seen_assets:
                    # The asset is already there, but this description of it may know something the stored
                    # one doesn't. Mutating in place is what makes it visible - the object we modify is the
                    # one already appended to self._assets. `dataclasses.replace()` would be the tidier-looking
                    # alternative, but it re-runs `__post_init__`, resolving the asset's domain again on every
                    # merge, and wouldn't carry `domain_ips` over anyway, as that one is an `init=False` field.
                    _fill_missing_data(seen_assets[key], item)
                    continue
                seen_assets[key] = item
                assets_filtered.append(item)
            self._assets.extend(assets_filtered)

            self._reports.extend(blocklist_reports(reports_to_add, self._blocklist))
        self._data_initialized = True

    @property
    def reports(self) -> List[Report]:
        self._initialize_data_if_needed()
        return self._reports

    @property
    def assets(self) -> List[Asset]:
        self._initialize_data_if_needed()
        return self._assets

    @property
    def ips(self) -> dict[str, List[str]]:
        self._initialize_data_if_needed()
        return self._ips

    @property
    def scanned_top_level_targets(self) -> Set[str]:
        self._initialize_data_if_needed()
        return self._scanned_top_level_targets

    @property
    def hosts_with_waf_detected(self) -> Set[str]:
        self._initialize_data_if_needed()
        return self._hosts_with_waf_detected

    @property
    def scanned_targets(self) -> Set[str]:
        self._initialize_data_if_needed()
        return self._scanned_targets

    @property
    def tag_stats(self) -> Dict[str, int]:
        self._initialize_data_if_needed()
        return self._tag_stats

    @staticmethod
    def _get_target_host(data: Dict[str, Any]) -> str:
        """Extracts domain/ip from task."""
        return get_target_host(Task(headers=data["headers"], payload=data["payload"]))
