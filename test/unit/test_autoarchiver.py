import datetime
import gzip
import json
import os
import shutil
import tempfile
import unittest
import uuid
from contextlib import contextmanager
from typing import Any, Generator, Iterator
from unittest.mock import call, patch

from artemis.autoarchiver.autoarchiver import (
    _save_and_delete_items,
    archive_old_results,
    archive_tag,
    main,
)
from artemis.db import DB, TaskResult


def _read_gz(path: str) -> list[Any]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return list(json.load(f))


class TestAutoArchiver(unittest.TestCase):
    def _make_result(self, id: str, created_at: datetime.datetime, body: str = "x") -> dict[str, Any]:
        return {"id": id, "created_at": created_at, "result": {"body": body}}

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_delete_without_archiving(self) -> None:
        module = "artemis.autoarchiver.autoarchiver"
        with (
            patch(f"{module}.db") as mock_db,
            patch(f"{module}.Config.Data.Autoarchiver.AUTOARCHIVER_DELETE_INSTEAD_OF_ARCHIVING", True),
            patch(f"{module}.gzip.open") as open_archive,
        ):
            mock_db.iter_oldest_task_results_with_tag.side_effect = [iter([{"id": "a"}, {"id": "b"}]), iter([])]
            self.assertEqual(archive_tag("tag"), 2)
            self.assertEqual(archive_tag("tag"), 0)
            mock_db.delete_task_results_by_ids.assert_called_once_with(["a", "b"])
            open_archive.assert_not_called()

    def test_simple(self) -> None:
        items = [
            self._make_result("a", datetime.datetime(2024, 1, 1)),
            self._make_result("b", datetime.datetime(2024, 1, 2)),
            self._make_result("c", datetime.datetime(2024, 1, 3)),
        ]
        with (
            patch("artemis.autoarchiver.autoarchiver.db"),
            patch("artemis.autoarchiver.autoarchiver.Config") as mock_cfg,
        ):
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_DELETE_INSTEAD_OF_ARCHIVING = False
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH = self.tmpdir
            result = _save_and_delete_items(iter(items), "_test")

        self.assertEqual(result, 3)

        # file_verification
        gz_files = [f for f in os.listdir(self.tmpdir) if f.endswith(".json.gz")]
        self.assertEqual(len(gz_files), 1)
        data = _read_gz(os.path.join(self.tmpdir, gz_files[0]))
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 3)
        self.assertEqual(data[0]["id"], "a")
        self.assertEqual(data[1]["id"], "b")
        self.assertEqual(data[2]["id"], "c")

        # tempfile deletion
        leftover = [f for f in os.listdir(self.tmpdir) if f.startswith("tmp_")]
        self.assertEqual(leftover, [])

    def test_output_filename_date_range(self) -> None:
        items = [
            self._make_result("a", datetime.datetime(2024, 1, 2)),
            self._make_result("c", datetime.datetime(2025, 2, 3)),
            self._make_result("b", datetime.datetime(2024, 1, 1)),
        ]
        with (
            patch("artemis.autoarchiver.autoarchiver.db"),
            patch("artemis.autoarchiver.autoarchiver.Config") as mock_cfg,
        ):
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_DELETE_INSTEAD_OF_ARCHIVING = False
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH = self.tmpdir
            _save_and_delete_items(iter(items), "_test")

        gz_files = [f for f in os.listdir(self.tmpdir) if f.endswith(".json.gz")]
        self.assertEqual(len(gz_files), 1)
        filename = gz_files[0]

        self.assertEqual(filename, "2024-01-02_00_00_00-2025-02-03_00_00_00_test.json.gz")

    def test_cleanup_on_write_error(self) -> None:
        def bad_iterator() -> Iterator[dict[str, Any]]:
            yield self._make_result("a", datetime.datetime(2024, 1, 1))
            raise RuntimeError("simulated DB failure mid-stream")

        with (
            patch("artemis.autoarchiver.autoarchiver.db") as mock_db,
            patch("artemis.autoarchiver.autoarchiver.Config") as mock_cfg,
        ):
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_DELETE_INSTEAD_OF_ARCHIVING = False
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH = self.tmpdir
            with self.assertRaises(RuntimeError):
                _save_and_delete_items(bad_iterator(), "_test")

        self.assertEqual(os.listdir(self.tmpdir), [])
        mock_db.delete_task_results_by_ids.assert_not_called()

    def test_archive_tag_keeps_original_filter_and_uses_a_bounded_filename(self) -> None:
        tag = "division/" + "ą" * 250
        item = self._make_result("a", datetime.datetime(2024, 1, 1))
        with (
            patch("artemis.autoarchiver.autoarchiver.db") as mock_db,
            patch("artemis.autoarchiver.autoarchiver.Config.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH", self.tmpdir),
        ):
            mock_db.iter_oldest_task_results_with_tag.return_value = iter([item])
            self.assertEqual(archive_tag(tag), 1)

        self.assertEqual(mock_db.iter_oldest_task_results_with_tag.call_args.kwargs["tag"], tag)
        mock_db.delete_task_results_by_ids.assert_called_once_with(["a"])
        (filename,) = os.listdir(self.tmpdir)
        self.assertLessEqual(len(os.fsencode(filename)), 255)
        self.assertEqual(_read_gz(os.path.join(self.tmpdir, filename))[0]["id"], "a")

    def test_failed_tag_does_not_block_other_archiving(self) -> None:
        module = "artemis.autoarchiver.autoarchiver"
        with (
            patch(f"{module}.db") as mock_db,
            patch(f"{module}.archive_tag", side_effect=[OSError("archive write failed"), 0]) as mock_archive_tag,
            patch(f"{module}.archive_old_results") as mock_archive_old_results,
            patch(f"{module}.time.sleep"),
            self.assertLogs(module, level="ERROR"),
        ):
            cutoff = datetime.datetime(2025, 1, 1)
            mock_db.list_tag_archive_requests.return_value = [
                {"id": 1, "tag": "scan", "time_to": None},
                {"id": 2, "tag": "scan", "time_to": cutoff},
            ]
            main()

        self.assertEqual(mock_archive_tag.call_args_list, [call("scan", None), call("scan", cutoff)])
        mock_db.delete_tag_archive_request.assert_called_once_with(2)
        self.assertEqual(mock_archive_old_results.call_args_list, [call(True), call(False)])


def _insert_task_result(db: DB, *, tag: str, status: str, age_days: int = 60) -> str:
    row_id = str(uuid.uuid4())
    created_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=age_days)
    with db.session() as session:
        session.add(
            TaskResult(
                id=row_id,
                analysis_id=str(uuid.uuid4()),
                created_at=created_at,
                status=status,
                tag=tag,
                receiver="test_receiver",
                target_string="target.example.com",
                headers_string="receiver test_receiver",
                task={
                    "uid": row_id,
                    "root_uid": str(uuid.uuid4()),
                    "headers": {},
                    "payload": {},
                    "payload_persistent": {},
                },
                result={"body": "test-body"},
                additional_info={},
            )
        )
        session.commit()
    return row_id


def _ids_in_db_with_tag(db: DB, tag: str) -> set[str]:
    with db.session() as session:
        return {row.id for row in session.query(TaskResult).filter(TaskResult.tag == tag).all()}


class TestAutoArchiverWithDB(unittest.TestCase):
    def setUp(self) -> None:
        self.db = DB()
        self.tmpdir = tempfile.mkdtemp()
        self.tag = f"autoarchiver_test_{uuid.uuid4().hex}"

    def tearDown(self) -> None:
        with self.db.session() as session:
            session.query(TaskResult).filter(TaskResult.tag.like("autoarchiver_test_%")).delete(
                synchronize_session=False
            )
            session.commit()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    @contextmanager
    def _patch_config(self, pack_size: int, min_age_seconds: int = 1) -> Generator[None, None, None]:
        with patch("artemis.autoarchiver.autoarchiver.Config") as mock_cfg:
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_DELETE_INSTEAD_OF_ARCHIVING = False
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_OUTPUT_PATH = self.tmpdir
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_PACK_SIZE = pack_size
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_MIN_AGE_SECONDS_INTERESTING = min_age_seconds
            mock_cfg.Data.Autoarchiver.AUTOARCHIVER_MIN_AGE_SECONDS_NOT_INTERESTING = min_age_seconds
            yield

    def test_archive_old_results_only_archives_matching_interesting_flag(self) -> None:
        interesting_id_1 = _insert_task_result(self.db, tag=self.tag, status="INTERESTING", age_days=60)
        interesting_id_2 = _insert_task_result(self.db, tag=self.tag, status="INTERESTING", age_days=60)
        ok_id_1 = _insert_task_result(self.db, tag=self.tag, status="OK", age_days=60)

        with self._patch_config(pack_size=2, min_age_seconds=1):
            archive_old_results(interesting=True)

        remaining = _ids_in_db_with_tag(self.db, self.tag)
        self.assertNotIn(interesting_id_1, remaining)
        self.assertNotIn(interesting_id_2, remaining)
        self.assertIn(ok_id_1, remaining)

        gz_files = [f for f in os.listdir(self.tmpdir) if f.endswith(".json.gz")]
        self.assertEqual(len(gz_files), 1)
        data = _read_gz(os.path.join(self.tmpdir, gz_files[0]))
        archived_ids = {item["id"] for item in data}
        self.assertEqual(archived_ids, {interesting_id_1, interesting_id_2})
        for item in data:
            self.assertEqual(item["result"]["body"], "test-body")

    def test_archive_old_results_only_archives_matching_not_interesting_flag(self) -> None:
        ok_id_1 = _insert_task_result(self.db, tag=self.tag, status="OK", age_days=60)
        ok_id_2 = _insert_task_result(self.db, tag=self.tag, status="OK", age_days=60)
        interesting_id_1 = _insert_task_result(self.db, tag=self.tag, status="INTERESTING", age_days=60)

        with self._patch_config(pack_size=2, min_age_seconds=1):
            archive_old_results(interesting=False)

        remaining = _ids_in_db_with_tag(self.db, self.tag)
        self.assertNotIn(ok_id_1, remaining)
        self.assertNotIn(ok_id_2, remaining)
        self.assertIn(interesting_id_1, remaining)

        gz_files = [f for f in os.listdir(self.tmpdir) if f.endswith(".json.gz")]
        self.assertEqual(len(gz_files), 1)
        data = _read_gz(os.path.join(self.tmpdir, gz_files[0]))
        archived_ids = {item["id"] for item in data}
        self.assertEqual(archived_ids, {ok_id_1, ok_id_2})
        for item in data:
            self.assertEqual(item["result"]["body"], "test-body")

    def test_archive_old_results_does_not_archive_when_min_count_not_reached(self) -> None:
        inserted_ids = {_insert_task_result(self.db, tag=self.tag, status="OK", age_days=60) for _ in range(3)}

        with self._patch_config(pack_size=5, min_age_seconds=1):
            archive_old_results(interesting=False)

        self.assertEqual(_ids_in_db_with_tag(self.db, self.tag), inserted_ids)
        self.assertEqual([f for f in os.listdir(self.tmpdir) if f.endswith(".json.gz")], [])

    def test_archive_tag_time_to_is_exclusive(self) -> None:
        _insert_task_result(self.db, tag=self.tag, status="OK", age_days=60)
        boundary = _insert_task_result(self.db, tag=self.tag, status="OK", age_days=30)
        newer = _insert_task_result(self.db, tag=self.tag, status="OK", age_days=10)
        with self.db.session() as session:
            cutoff = session.query(TaskResult.created_at).filter(TaskResult.id == boundary).one()[0]

        with self._patch_config(pack_size=100):
            self.assertEqual(archive_tag(self.tag, time_to=cutoff), 1)
            self.assertEqual(archive_tag(self.tag, time_to=cutoff), 0)

        self.assertEqual(_ids_in_db_with_tag(self.db, self.tag), {boundary, newer})
        self.assertEqual(len(os.listdir(self.tmpdir)), 1)

    def test_archive_tag_only_archives_rows_with_matching_tag(self) -> None:
        {_insert_task_result(self.db, tag=self.tag, status="OK") for _ in range(3)}

        other_tag = self.tag + "_other"
        other_ids = {_insert_task_result(self.db, tag=other_tag, status="OK") for _ in range(3)}

        with self._patch_config(pack_size=100):
            archive_tag(self.tag)

        self.assertEqual(_ids_in_db_with_tag(self.db, self.tag), set())
        self.assertEqual(_ids_in_db_with_tag(self.db, other_tag), other_ids)


if __name__ == "__main__":
    unittest.main()
