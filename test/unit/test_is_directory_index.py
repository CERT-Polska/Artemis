import unittest

from artemis.utils import is_directory_index


class IsDirectoryIndexTest(unittest.TestCase):
    def test_serve_index(self) -> None:
        self.assertTrue(is_directory_index("<title>listing directory /ftp</title>"))

    def test_normal_page(self) -> None:
        self.assertFalse(is_directory_index("<title>My website</title>"))
