import unittest
from types import SimpleNamespace

from artemis.templating import TEMPLATE_TASK_TABLE_ROW_TASK_LINK, templates

PAYLOAD = '<script>alert("x")</script>'


class TemplatingAutoescapeTest(unittest.TestCase):
    """Frontend templates render data coming from scanned targets, so they must be autoescaped.

    Starlette >= 1.0 creates its Jinja2 environment with select_autoescape(), which does not
    escape .jinja2 files - make sure our own environment keeps autoescaping enabled.
    """

    def test_jinja2_templates_are_autoescaped(self) -> None:
        autoescape = templates.env.autoescape
        for name in ("index.jinja2", "task.jinja2", "table_row/task/task_link.jinja2"):
            with self.subTest(template=name):
                enabled = autoescape(name) if callable(autoescape) else autoescape
                self.assertTrue(enabled)

    def test_scanned_target_is_escaped_in_task_link(self) -> None:
        request = SimpleNamespace(app=SimpleNamespace(url_path_for=lambda name, **params: f"/task/{params['task_id']}"))
        rendered = TEMPLATE_TASK_TABLE_ROW_TASK_LINK.render(
            {"task_result": {"id": "1", "target_string": PAYLOAD}, "request": request}
        )

        self.assertNotIn(PAYLOAD, rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_url_for_is_still_available(self) -> None:
        self.assertIn("url_for", templates.env.globals)
