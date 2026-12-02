"""Tests for an OAuth credential's extra token parameters (BWH-V2-20)."""

from __future__ import annotations

from typing import Callable

import pytest
import responses
from oauth_helper import get_oauth_headers

TOKEN_URL = "https://idp.example/token"
WEBHOOK_URL = "https://hooks.example.com/webhook"

# Someone may paste a secret into the field, so its values must never reach the log
VALUE_SECRET = "SEKRET-extra-param-6f1b"


def token_body(extra_params: str = "", scope: str = "") -> str:
    """Request a token with ``extra_params`` and return the body the endpoint got."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})
    get_oauth_headers(
        "client", "client-secret", TOKEN_URL, scope=scope, extra_params=extra_params
    )
    return responses.calls[0].request.body


@responses.activate
def test_extra_parameters_follow_grant_type_and_scope() -> None:
    """Auth0's audience and Azure AD v1's resource reach the token endpoint."""
    body = token_body("audience=https://api.example.com&resource=xyz", scope="read")

    assert body == (
        "grant_type=client_credentials&scope=read"
        "&audience=https%3A%2F%2Fapi.example.com&resource=xyz"
    )


@responses.activate
def test_a_percent_encoded_value_is_sent_as_its_characters() -> None:
    """A & or = inside a value is written %26 or %3D, and sent as that character."""
    body = token_body("audience=a%26b%3Dc")

    assert body == "grant_type=client_credentials&audience=a%26b%3Dc"


@responses.activate
def test_a_repeated_parameter_is_sent_each_time() -> None:
    """Some endpoints take more than one resource."""
    body = token_body("resource=a&resource=b")

    assert body == "grant_type=client_credentials&resource=a&resource=b"


@responses.activate
@pytest.mark.parametrize("empty", ["", "   ", "\n"])
@pytest.mark.parametrize("scope", ["", "read"])
def test_no_extra_parameters_leaves_the_request_as_it_was(
    empty: str, scope: str
) -> None:
    """An empty field sends exactly what was sent before the field existed."""
    expected = "grant_type=client_credentials" + (f"&scope={scope}" if scope else "")

    assert token_body(empty, scope=scope) == expected


@responses.activate
@pytest.mark.parametrize(
    "name", ["grant_type", "scope", "client_id", "client_secret", "Client_Secret"]
)
def test_a_parameter_with_its_own_handling_is_refused_before_any_request(
    name: str, log_lines: list[str]
) -> None:
    """grant_type and scope are set already; the client secret never goes in the body."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})

    with pytest.raises(ValueError, match="extra token parameters") as raised:
        get_oauth_headers(
            "client",
            "client-secret",
            TOKEN_URL,
            extra_params=f"audience=x&{name}={VALUE_SECRET}",
        )

    assert len(responses.calls) == 0
    assert name.lower() in str(raised.value)
    assert VALUE_SECRET not in str(raised.value)
    assert not any(VALUE_SECRET in line for line in log_lines)


@responses.activate
@pytest.mark.parametrize(
    "malformed",
    [
        pytest.param(f"audience{VALUE_SECRET}", id="no-equals"),
        pytest.param(f"audience={VALUE_SECRET}&resource", id="second-no-equals"),
        pytest.param(f"audience={VALUE_SECRET}&", id="trailing-ampersand"),
        pytest.param(f"audience={VALUE_SECRET}&&resource=x", id="empty-field"),
        pytest.param(f"={VALUE_SECRET}", id="no-name"),
        pytest.param(f"audience=&resource={VALUE_SECRET}", id="blank-value"),
        pytest.param(f"audience=x& scope={VALUE_SECRET}", id="space-before-name"),
        pytest.param(f"scope ={VALUE_SECRET}", id="space-after-name"),
        pytest.param(f"audience=x&\tscope={VALUE_SECRET}", id="tab-before-name"),
        pytest.param(f"audience={VALUE_SECRET}%FF", id="invalid-utf8-escape"),
    ],
)
def test_a_malformed_value_is_refused_without_quoting_it(
    malformed: str, log_lines: list[str]
) -> None:
    """Python's own parse error quotes the field, so it must not ride along on ours."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})

    with pytest.raises(ValueError, match="extra token parameters") as raised:
        get_oauth_headers("client", "client-secret", TOKEN_URL, extra_params=malformed)

    assert len(responses.calls) == 0
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None
    assert VALUE_SECRET not in str(raised.value)
    assert not any(VALUE_SECRET in line for line in log_lines)


@responses.activate
def test_the_values_stay_out_of_the_log(log_lines: list[str]) -> None:
    """A delivered token request logs no extra parameter value, even at DEBUG."""
    token_body(f"audience={VALUE_SECRET}")

    assert any("OAuth" in line for line in log_lines)
    assert not any(VALUE_SECRET in line for line in log_lines)


def alert_settings() -> dict:
    """Build the payload Splunk passes an alert that uses the credential ``my_oauth``."""
    return {
        "session_key": "session-key",
        "sid": "sid-1",
        "search_name": "test search",
        "app": "search",
        "owner": "admin",
        "results_link": "https://splunk.example/results",
        "result": {"host": "web01"},
        "configuration": {
            "url": WEBHOOK_URL,
            "body_format": '{"result": $full_result$}',
            "credential": "better_webhooks:my_oauth:",
            "user_agent": "Splunk",
            "body_failure_regex": "",
        },
    }


def oauth_credential(extra_params: str) -> dict:
    """Build a stored OAuth credential with ``extra_params`` in its new field."""
    return {
        "type": "oauth",
        "oauth_client_id": "client",
        "oauth_client_secret": "client-secret",
        "oauth_token_url": TOKEN_URL,
        "oauth_scope": "",
        "oauth_extra_params": extra_params,
    }


@responses.activate
def test_an_alert_sends_the_credentials_extra_parameters(run_alert: Callable) -> None:
    """The stored field reaches the token request, and the webhook goes out."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(alert_settings(), oauth_credential("audience=api"))

    assert run.exit_code == 0, run.log
    assert responses.calls[0].request.body == (
        "grant_type=client_credentials&audience=api"
    )
    assert responses.calls[1].request.headers["Authorization"] == "Bearer tok"


@responses.activate
def test_an_alert_with_malformed_extra_parameters_fails_unsent(
    run_alert: Callable,
) -> None:
    """Nothing is sent, the log names the credential, and the value stays out of it."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(alert_settings(), oauth_credential(f"audience{VALUE_SECRET}"))

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert "extra token parameters" in run.log
    assert "my_oauth" in run.log
    assert VALUE_SECRET not in run.log


@responses.activate
def test_a_refused_extra_parameter_logs_one_plain_line(run_alert: Callable) -> None:
    """Splunk logs each stderr line as its own event, so the reason shares the credential's line."""
    responses.post(TOKEN_URL, json={"access_token": "tok"})

    run = run_alert(alert_settings(), oauth_credential("scope=admin"))

    assert run.exit_code == 2
    assert "Traceback" not in run.log
    assert any(
        "my_oauth" in line and "can't set scope" in line
        for line in run.log.splitlines()
    ), run.log
