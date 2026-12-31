import unittest

from artemis.reporting.modules.vcs.reporter import VCSReporter
from artemis.reporting.utils import cached_get


class VCSRemoteAccessTest(unittest.TestCase):
    def test_public_git(self) -> None:
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                self.assertTrue(VCSReporter._is_public_repository(f"{scheme}://vcs.test/git/public.git", "git"))

    def test_private_git(self) -> None:
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                url = f"{scheme}://vcs.test/git/private.git"
                self.assertEqual(
                    cached_get(f"{url}/info/refs?service=git-upload-pack", allow_redirects=False).status_code, 403
                )
                self.assertFalse(VCSReporter._is_public_repository(url, "git"))

    def test_public_svn(self) -> None:
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                self.assertTrue(VCSReporter._is_public_repository(f"{scheme}://vcs.test/svn/public/", "svn"))

    def test_private_svn(self) -> None:
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                url = f"{scheme}://vcs.test/svn/private/"
                self.assertEqual(cached_get(url, allow_redirects=False).status_code, 403)
                self.assertFalse(VCSReporter._is_public_repository(url, "svn"))

    def test_redirect_to_public_repository_is_not_followed(self) -> None:
        for scheme in ("http", "https"):
            for vcs, path, probe in (
                ("git", "git/public.git", "/info/refs?service=git-upload-pack"),
                ("svn", "svn/public/", ""),
            ):
                with self.subTest(scheme=scheme, vcs=vcs):
                    url = f"{scheme}://vcs.test/redirect/{path}"
                    self.assertEqual(cached_get(url + probe, allow_redirects=False).status_code, 302)
                    self.assertEqual(cached_get(url + probe, allow_redirects=True).status_code, 200)
                    self.assertFalse(VCSReporter._is_public_repository(url, vcs))
