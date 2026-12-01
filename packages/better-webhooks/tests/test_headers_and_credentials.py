"""End-to-end tests of the alert's own headers and its second credential (BWH-V2-7)."""

from __future__ import annotations

from typing import Callable
from urllib.parse import parse_qs

import pytest
import responses

WEBHOOK_URL = "https://hooks.example.com/webhook"
TOKEN_URL = "https://idp.example/token"
CLIENT_SECRET = "SEKRET-client-secret-6d0b"
INJECTED = "X-Original-URL: /admin"

CREDENTIALS = {
    "basic": {"type": "basic", "username": "user", "password": "pass"},
    "header": {"type": "header", "header_name": "X-Api-Key", "header_value": "key-1"},
    "hmac": {
        "type": "hmac",
        "hmac_secret": "hmac-secret",
        "hmac_hash_function": "sha256",
        "hmac_digest_type": "hex",
        "hmac_sig_header": "X-Sig",
        "hmac_time_header": "X-Time",
    },
    "oauth": {
        "type": "oauth",
        "oauth_client_id": "client",
        "oauth_client_secret": CLIENT_SECRET,
        "oauth_token_url": TOKEN_URL,
    },
}


def alert_settings(
    *rows: tuple[str, str],
    url: str = WEBHOOK_URL,
    credential: str = "None",
    credential_2: str | None = None,
    body_format: str = '{"search": $search_name$}',
) -> dict:
    """Build the JSON payload Splunk passes an alert action, with ``rows`` as its header rows.

    ``body_format`` is the alert's body template; ``"$none$"`` sends no body.
    """
    configuration = {
        "url": url,
        "body_format": body_format,
        "credential": credential,
        "user_agent": "Splunk/guid-1",
        "body_failure_regex": "",
    }
    for number, (name, value) in enumerate(rows, start=1):
        configuration[f"header_{number}_name"] = name
        configuration[f"header_{number}_value"] = value
    if credential_2 is not None:
        configuration["credential_2"] = credential_2
    return {
        "session_key": "session-key",
        "sid": "sid-1",
        "search_name": "test search",
        "app": "search",
        "owner": "admin",
        "results_link": "https://splunk.example/results",
        "result": {"host": "web01"},
        "configuration": configuration,
    }


@responses.activate
def test_the_alerts_own_headers_reach_the_receiver_beside_the_credentials(
    run_alert: Callable,
) -> None:
    """Rows add to what the credential sends."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(
            ("X-Source", "splunk"),
            ("X-Alert-Host", "web01"),
            credential="better_webhooks:key:",
        ),
        CREDENTIALS["header"],
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[0].request.headers
    assert (sent["X-Source"], sent["X-Alert-Host"], sent["X-Api-Key"]) == (
        "splunk",
        "web01",
        "key-1",
    )


@responses.activate
def test_a_row_replaces_the_automatic_content_type_and_user_agent(
    run_alert: Callable,
) -> None:
    """The row's spelling and value win over the automatic Content-Type."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(
            ("content-type", "application/json; charset=utf-8"),
            ("User-Agent", "my-agent"),
        )
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[0].request.headers
    # requests' headers ignore case, so only the row's lowercase spelling
    # surviving proves the row went on last
    assert [name for name in sent if name.lower() == "content-type"] == ["content-type"]
    assert sent["Content-Type"] == "application/json; charset=utf-8"
    assert sent["User-Agent"] == "my-agent"


@responses.activate
def test_a_row_replaces_the_oauth_credentials_accept(run_alert: Callable) -> None:
    """The OAuth credential's Accept and Content-Type are defaults, like the automatic headers."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(
            ("Accept", "text/plain"), credential="better_webhooks:my_oauth:"
        ),
        CREDENTIALS["oauth"],
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request
    assert sent.url == WEBHOOK_URL
    assert (sent.headers["Accept"], sent.headers["Authorization"]) == (
        "text/plain",
        "Bearer tok-1",
    )


@responses.activate
@pytest.mark.parametrize(
    ("kind", "header"),
    [
        ("basic", "Authorization"),
        ("oauth", "authorization"),
        ("header", "X-API-KEY"),
        ("hmac", "X-Sig"),
        ("hmac", "x-time"),
    ],
)
def test_a_row_naming_a_header_the_credential_sets_refuses_the_alert_unsent(
    run_alert: Callable, kind: str, header: str
) -> None:
    """Checked before the credential builds anything: no token request, no signature, no webhook."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(
            (header, "from-the-alert"), credential=f"better_webhooks:my_{kind}:"
        ),
        CREDENTIALS[kind],
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        f"Header {header} is set by both credential my_{kind} and the alert's header 1, "
        "so the webhook isn't sent"
    ) in run.log
    assert "from-the-alert" not in run.log
    assert CLIENT_SECRET not in run.log
    assert [line for line in run.log.splitlines() if line.startswith("ERROR")] == [
        f"ERROR Header {header} is set by both credential my_{kind} and the alert's "
        "header 1, so the webhook isn't sent"
    ]


@responses.activate
def test_a_row_setting_authorization_beside_url_user_info_refuses_the_alert_unsent(
    run_alert: Callable,
) -> None:
    """requests would otherwise swap the row's Authorization for the URL's, silently."""
    url = "https://svc:url-pass@hooks.example.com/webhook"
    responses.post(url, body="ok")

    run = run_alert(alert_settings(("Authorization", "Bearer from-the-alert"), url=url))

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header Authorization is set by both the URL's user info and the alert's header 1"
        in run.log
    )


@responses.activate
def test_a_search_result_putting_a_line_break_in_a_row_refuses_the_alert_unsent(
    run_alert: Callable,
) -> None:
    """Splunk fills $result.host$ before the script runs, so this is what the script sees."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(alert_settings(("X-Alert-Host", f"web01\n{INJECTED}")))

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header 1 (X-Alert-Host) has a line break or another character a header "
        "can't carry in its value, so the webhook isn't sent: check the token it uses"
    ) in run.log
    assert INJECTED not in run.log
    assert len([line for line in run.log.splitlines() if line.startswith("ERROR")]) == 1


@responses.activate
def test_a_value_outside_latin_1_refuses_the_alert_before_the_token_request(
    run_alert: Callable,
) -> None:
    """requests can't send it, so the alert stops before the OAuth credential fetches a token."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(
            ("X-Role", "José→Admin"), credential="better_webhooks:my_oauth:"
        ),
        CREDENTIALS["oauth"],
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header 1 (X-Role) has a line break or another character a header "
        "can't carry in its value, so the webhook isn't sent: check the token it uses"
    ) in run.log
    assert "José→Admin" not in run.log


@responses.activate
def test_two_rows_with_one_name_refuse_the_alert_unsent(run_alert: Callable) -> None:
    """Neither row wins quietly."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(alert_settings(("X-Source", "a"), ("x-source", "b")))

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header x-source is set by both the alert's header 1 and the alert's header 2"
        in run.log
    )


@responses.activate
@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("oauth", "header"),
        ("basic", "header"),
        ("header", "hmac"),
        ("hmac", "oauth"),
        ("header", "basic"),
    ],
)
def test_both_credentials_headers_reach_the_receiver(
    run_alert: Callable, first: str, second: str
) -> None:
    """Credentials that set different headers combine."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS[first], "two": CREDENTIALS[second]},
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request.headers
    expected = {
        "basic": ("Authorization", "Basic dXNlcjpwYXNz"),
        "oauth": ("Authorization", "Bearer tok-1"),
        "header": ("X-Api-Key", "key-1"),
    }
    for kind in (first, second):
        if kind == "hmac":
            assert "X-Sig" in sent and "X-Time" in sent
        else:
            name, value = expected[kind]
            assert sent[name] == value


@responses.activate
@pytest.mark.parametrize("second", ["two", "better_webhooks:two:"])
def test_a_second_credential_alone_works(run_alert: Callable, second: str) -> None:
    """No first credential is needed, whether the alert passes the bare name or the storage key."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(credential_2=second), credentials={"two": CREDENTIALS["header"]}
    )

    assert run.exit_code == 0, run.log
    assert responses.calls[0].request.headers["X-Api-Key"] == "key-1"


@responses.activate
@pytest.mark.parametrize("none", ["", "None"])
def test_an_empty_second_credential_means_none(run_alert: Callable, none: str) -> None:
    """The conf default is "", and the dropdown's entry is "None"."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(alert_settings(credential_2=none), credentials={})

    assert run.exit_code == 0, run.log
    assert "Authorization" not in responses.calls[0].request.headers


@responses.activate
@pytest.mark.parametrize(
    ("first", "second", "header"),
    [
        ("oauth", "basic", "Authorization"),
        ("basic", "basic", "Authorization"),
        ("header", "header", "X-Api-Key"),
    ],
)
def test_two_credentials_setting_one_header_refuse_the_alert_unsent(
    run_alert: Callable, first: str, second: str, header: str
) -> None:
    """Refused before either builds anything: no token request either."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS[first], "two": CREDENTIALS[second]},
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        f"Header {header} is set by both credential one and credential two" in run.log
    )
    assert CLIENT_SECRET not in run.log


@responses.activate
@pytest.mark.parametrize(
    ("broken", "message"),
    [
        (
            {**CREDENTIALS["hmac"], "hmac_hash_function": "md5"},
            "Failed to compute HMAC signature for credential two",
        ),
        ({"type": "bogus"}, "Unknown credential type bogus for credential two"),
    ],
)
def test_a_second_credential_that_cannot_be_used_is_named_in_the_log(
    run_alert: Callable, broken: dict, message: str
) -> None:
    """With two credentials, the log says which one to fix."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS["header"], "two": broken},
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert message in run.log


@responses.activate
def test_a_second_credential_setting_authorization_beside_url_user_info_is_refused(
    run_alert: Callable,
) -> None:
    """The URL's user info is a source too."""
    url = "https://svc:url-pass@hooks.example.com/webhook"
    responses.post(url, body="ok")

    run = run_alert(
        alert_settings(url=url, credential_2="two"),
        credentials={"two": CREDENTIALS["basic"]},
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header Authorization is set by both the URL's user info and credential two"
        in run.log
    )


@responses.activate
def test_a_row_setting_a_header_the_second_credential_sets_is_refused(
    run_alert: Callable,
) -> None:
    """Rows and the second credential are both new: neither wins quietly."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(("X-Api-Key", "from-the-alert"), credential_2="two"),
        credentials={"two": CREDENTIALS["header"]},
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Header X-Api-Key is set by both the alert's header 1 and credential two"
        in run.log
    )


@responses.activate
@pytest.mark.parametrize("first", ["better_webhooks:same:", "same"])
def test_the_same_credential_picked_twice_is_refused(
    run_alert: Callable, first: str
) -> None:
    """Whether the alert passes the storage key or the bare name."""
    responses.post(WEBHOOK_URL, body="ok")

    run = run_alert(
        alert_settings(credential=first, credential_2="same"),
        credentials={"same": CREDENTIALS["header"]},
    )

    assert run.exit_code == 2
    assert len(responses.calls) == 0
    assert (
        "Credential same is picked as both the first and second credential, "
        "so the webhook isn't sent"
    ) in run.log


@responses.activate
def test_a_secret_from_the_second_credential_inside_an_exception_is_redacted(
    run_alert: Callable,
) -> None:
    """requests quotes a bad header value in its error; the second credential's secrets are registered too."""
    responses.post(WEBHOOK_URL, body="ok")
    second = {
        "type": "header",
        "header_name": "X-Api-Key",
        "header_value": f"{CLIENT_SECRET}\nsecond-line",
    }

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS["basic"], "two": second},
    )

    assert run.exit_code == 2
    assert "InvalidHeader" in run.log
    assert "[REDACTED]" in run.log
    assert CLIENT_SECRET not in run.log


@responses.activate
@pytest.mark.parametrize("spelling", ["Accept", "accept"])
def test_a_header_credentials_accept_beats_a_second_oauth_credentials_default(
    run_alert: Callable, spelling: str
) -> None:
    """OAuth's Accept is a default: an explicit one from the first credential wins, in any case."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")
    accept = {"type": "header", "header_name": spelling, "header_value": "text/plain"}

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": accept, "two": CREDENTIALS["oauth"]},
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request.headers
    assert (sent["Accept"], sent["Authorization"]) == ("text/plain", "Bearer tok-1")


@responses.activate
def test_a_second_header_credentials_accept_beats_a_first_oauth_credentials_default(
    run_alert: Callable,
) -> None:
    """The reverse order: the header credential comes later, so it wins anyway."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")
    accept = {"type": "header", "header_name": "Accept", "header_value": "text/plain"}

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS["oauth"], "two": accept},
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request.headers
    assert (sent["Accept"], sent["Authorization"]) == ("text/plain", "Bearer tok-1")


@responses.activate
@pytest.mark.parametrize("spelling", ["Content-Type", "content-type"])
def test_the_automatic_content_type_beats_a_second_credentials_one_beside_oauth(
    run_alert: Callable, spelling: str
) -> None:
    """A JSON body's Content-Type wins over a credential's, in any case, with OAuth first."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")
    content_type = {
        "type": "header",
        "header_name": spelling,
        "header_value": "text/plain",
    }

    run = run_alert(
        alert_settings(credential="better_webhooks:one:", credential_2="two"),
        credentials={"one": CREDENTIALS["oauth"], "two": content_type},
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request.headers
    assert (sent["Content-Type"], sent["Authorization"]) == (
        "application/json",
        "Bearer tok-1",
    )


@responses.activate
def test_a_header_credentials_content_type_beats_a_second_oauth_credentials_default(
    run_alert: Callable,
) -> None:
    """With no body nothing sets Content-Type at send time, so OAuth's default would show."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")
    content_type = {
        "type": "header",
        "header_name": "Content-Type",
        "header_value": "text/plain",
    }

    run = run_alert(
        alert_settings(
            credential="better_webhooks:one:", credential_2="two", body_format="$none$"
        ),
        credentials={"one": content_type, "two": CREDENTIALS["oauth"]},
    )

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request.headers
    assert (sent["Content-Type"], sent["Authorization"]) == (
        "text/plain",
        "Bearer tok-1",
    )


@responses.activate
@pytest.mark.parametrize(
    ("kind", "field"),
    [
        ("header", "header_name"),
        ("header", "header_value"),
        ("hmac", "hmac_sig_header"),
        ("hmac", "hmac_time_header"),
        ("oauth", "oauth_token_url"),
        ("oauth", "oauth_scope"),
    ],
)
def test_whitespace_around_a_stored_credential_field_is_trimmed(
    run_alert: Callable, kind: str, field: str
) -> None:
    """A stray space or newline pasted into the credential form doesn't reach the request."""
    responses.post(TOKEN_URL, json={"access_token": "tok-1"})
    responses.post(WEBHOOK_URL, body="ok")
    stored = {**CREDENTIALS[kind], "oauth_scope": "read"}
    stored[field] = f"  {stored[field]} \n"

    run = run_alert(alert_settings(credential="better_webhooks:padded:"), stored)

    assert run.exit_code == 0, run.log
    sent = responses.calls[-1].request
    assert sent.url == WEBHOOK_URL
    if kind == "header":
        assert sent.headers["X-Api-Key"] == "key-1"
    elif kind == "hmac":
        assert {"X-Sig", "X-Time"} <= set(sent.headers)
    else:
        token_request = responses.calls[0].request
        assert token_request.url == TOKEN_URL
        assert parse_qs(token_request.body)["scope"] == ["read"]
        assert sent.headers["Authorization"] == "Bearer tok-1"
