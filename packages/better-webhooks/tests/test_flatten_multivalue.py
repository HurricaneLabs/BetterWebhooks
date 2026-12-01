"""End-to-end tests of the opt-in multivalue flattening in $full_result$ (BWH-V2-19)."""

from __future__ import annotations

import json
from typing import Callable

import pytest
import responses

WEBHOOK_URL = "https://hooks.example.com/webhook"
MV_RESULT = {"host": "web01", "f": ["a", "b"]}


def alert_settings(result: object, flatten_mv: str | None = None) -> dict:
    """Build the JSON payload Splunk passes an alert action, with ``result`` as its result.

    ``flatten_mv`` is the alert's setting as Splunk passes it; ``None`` leaves it
    out, as for an alert saved before 2.0.0.
    """
    configuration = {
        "url": WEBHOOK_URL,
        "body_format": '{"result": $full_result$}',
        "credential": "None",
        "user_agent": "Splunk/guid-1",
        "body_failure_regex": "",
    }
    if flatten_mv is not None:
        configuration["flatten_mv"] = flatten_mv
    return {
        "session_key": "session-key",
        "sid": "sid-1",
        "search_name": "test search",
        "app": "search",
        "owner": "admin",
        "results_link": "https://splunk.example/results",
        "result": result,
        "configuration": configuration,
    }


def sent_result(run_alert: Callable, settings: dict) -> object:
    """Run the alert and return the ``result`` the receiver got."""
    responses.post(WEBHOOK_URL, body="ok")
    run = run_alert(settings)
    assert run.exit_code == 0, run.log
    return json.loads(responses.calls[0].request.body)["result"]


@responses.activate
@pytest.mark.parametrize("on", ["1", "true", "True", "yes", " 1 ", "t", "y", "on"])
def test_flattening_on_joins_a_multivalue_field(run_alert: Callable, on: str) -> None:
    """Any Splunk true value turns it on, and a list becomes one comma-separated string."""
    assert sent_result(run_alert, alert_settings(MV_RESULT, on)) == {
        "host": "web01",
        "f": "a, b",
    }


@responses.activate
@pytest.mark.parametrize("off", ["0", "false", "no", "", " ", "garbage"])
def test_flattening_off_keeps_a_multivalue_field_a_list(
    run_alert: Callable, off: str
) -> None:
    """A Splunk false value, an empty one or an unknown one leaves the list alone."""
    assert sent_result(run_alert, alert_settings(MV_RESULT, off)) == MV_RESULT


@responses.activate
def test_an_alert_without_the_setting_keeps_a_multivalue_field_a_list(
    run_alert: Callable,
) -> None:
    """An alert saved before 2.0.0 has no flatten_mv at all, and sends what it sent."""
    assert sent_result(run_alert, alert_settings(MV_RESULT)) == MV_RESULT


@responses.activate
def test_a_one_element_list_is_joined_too(run_alert: Callable) -> None:
    """Splunk sends a single value as a list sometimes; it becomes a plain string."""
    assert sent_result(run_alert, alert_settings({"f": ["a"]}, "1")) == {"f": "a"}


@responses.activate
def test_non_string_items_are_joined_as_text(run_alert: Callable) -> None:
    """A list with a number in it still joins."""
    assert sent_result(run_alert, alert_settings({"f": ["1", 2]}, "1")) == {"f": "1, 2"}


@responses.activate
def test_flattening_on_with_no_result_sends_null(run_alert: Callable) -> None:
    """A payload without a result still sends ``null``, as it did before."""
    assert sent_result(run_alert, alert_settings(None, "1")) is None
