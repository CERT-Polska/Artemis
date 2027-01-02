from types import SimpleNamespace
from unittest import TestCase

from artemis.templating import templates


def _url_path_for(name: str, **params: str) -> str:
    if name == "get_task":
        return f"/task/{params['task_id']}"
    return f"/{name}"


def _render_task_page(parent_uid: str | None) -> str:
    task_payload = {
        "headers": {"receiver": "HttpRequests", "origin": "HttpRequests", "type": "DOMAIN"},
        "priority": "normal",
    }
    if parent_uid is not None:
        task_payload["parent_uid"] = parent_uid

    task = SimpleNamespace(
        id="child-uid",
        task=task_payload,
        target_string="example.com",
        status="OK",
        status_reason=None,
        result=None,
        analysis_id="analysis-uid",
        logs="",
    )
    request = SimpleNamespace(
        app=SimpleNamespace(url_path_for=_url_path_for),
        session={},
        url=SimpleNamespace(path="/task/child-uid"),
    )
    return templates.env.get_template("task.jinja2").render({"task": task, "request": request, "pretty_printed": ""})


class TaskDetailParentLinkTest(TestCase):
    def test_parent_uid_link_is_rendered_for_a_child_task(self) -> None:
        # The Karton parent uid lives inside task.task, not on the task result row, so the template
        # has to read it from there for both the condition and the link target.
        rendered = _render_task_page("parent-uid")

        assert "Parent UID" in rendered
        assert 'href="/task/parent-uid"' in rendered
        assert ">parent-uid</a>" in rendered

    def test_parent_uid_row_is_absent_without_a_parent(self) -> None:
        rendered = _render_task_page(None)

        assert "Parent UID" not in rendered
