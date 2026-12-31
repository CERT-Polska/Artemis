import ast
from pathlib import Path
from unittest import TestCase


class TestDiscovery(TestCase):
    def test_no_tests_outside_ci_suites(self) -> None:
        # CI starts discovery in individual suites, skipping files directly under test/.
        for path in Path(__file__).parents[1].glob("test*.py"):
            with self.subTest(file=path.name):
                self.fail("Move this file into a test suite such as test/unit")

    def test_no_module_level_tests(self) -> None:
        for path in Path(__file__).parents[1].rglob("test*.py"):
            for node in ast.parse(path.read_bytes(), filename=str(path)).body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                    with self.subTest(file=str(path), line=node.lineno, function=node.name):
                        self.fail("unittest skips module-level tests. Move this function into a TestCase")
