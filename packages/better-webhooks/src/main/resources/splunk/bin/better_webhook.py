"""
Lovingly adapted from the original "alert_webhook" app which ships with Splunk.
"""

from __future__ import annotations

import csv
import gzip
import json
import os
import re
import sys
import traceback
import zlib
from collections.abc import Sequence
from urllib.parse import quote, urlparse

import requests
import splunk.rest  # type: ignore
from alert_headers import (
    HeaderError,
    HeaderRow,
    Source,
    check_clashes,
    credential_claims,
    read_header_rows,
    stored_name,
    url_claims,
)
from hmac_helper import get_hmac_headers
from log_redaction import register_secret, register_url, url_host, url_parses
from oauth_helper import REQUEST_TIMEOUT, OAuthTokenError, get_oauth_headers
from splunk.clilib import cli_common as cli  # type: ignore
from urllib3.exceptions import ReadTimeoutError

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))

from loguru import logger

logger.remove()  # Remove default formatter
logger.add(sys.stderr, format="{level} {message}", level="DEBUG")

# Credential fields that hold a secret, across every credential type. A new
# secret field must be added here, or it can reach the log in an exception.
SECRET_FIELDS = ("password", "header_value", "hmac_secret", "oauth_client_secret")


class CredentialError(Exception):
    """splunkd wouldn't hand back the stored credential."""


def get_credential(name: str, session_key: str):
    """
    Grab a specific credential from Splunk's credential store and JSON-decode it
    """
    # When invoked via | sendalert, users pass just the credential name (e.g. "my_cred").
    # When invoked via a saved alert, Splunk passes the full storage/passwords key
    # (e.g. "better_webhooks:my_cred:"). Normalize to the full key format either way.
    if not name.startswith("better_webhooks:"):
        name = f"better_webhooks:{name}:"
    url = f"/servicesNS/nobody/BetterWebhooks/storage/passwords/{quote(name, safe=':')}"

    server_response, server_content = splunk.rest.simpleRequest(
        url, getargs={"output_mode": "json"}, sessionKey=session_key
    )

    if server_response["status"] != "200":
        logger.error(
            "Error grabbing credential {}. Response from splunkd was {}",
            name,
            str(server_response),
        )
        raise CredentialError("Error grabbing credential from splunkd")

    # The server response is JSON-encoded
    credential = json.loads(server_content)["entry"][0]["content"]["clear_password"]

    # And so is the credential itself
    return json.loads(credential)


def flag_on(value: object) -> bool:
    """Read an alert setting as a Splunk boolean: a true word is on, anything else off.

    Not splunk.util.normalizeBoolean: it hands back a word it doesn't know as is,
    and any non-empty string, "0" included, then counts as on.
    """
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y", "on")


def flatten_multivalue(result: object) -> object:
    """Join every list in a search result into one ", "-separated string.

    One-element lists too, so a field's type doesn't depend on how many values it
    had. Anything that isn't a dict (a missing result) comes back unchanged.
    """
    if not isinstance(result, dict):
        return result
    return {
        key: ", ".join(str(item) for item in value)
        if isinstance(value, list)
        else value
        for key, value in result.items()
    }


# The cap on rows $all_results$ sends when the alert sets none. Splunk caps
# nothing: on 10.4.1 a 12,000-row alert got every row in results_file, whatever
# maxresults said (probed 2026-12-21).
DEFAULT_ALL_RESULTS_MAX_ROWS = 1000

# One pass over the body format for every token, so a value this script fills
# in is never searched again: a $full_result$ row reading "$all_results$" stays
# that text. Splunk fills $result.<field>$ before the script runs, so text from
# there is still read as a token (1k5fzqb52za).
BODY_TOKEN = re.compile(
    r"\$(sid|search_name|app|owner|results_link|full_result|all_results)\$"
)


class ResultsFileError(Exception):
    """The results file Splunk passed can't be used, so $all_results$ can't be sent.

    It's missing, unreadable, malformed or holds more rows than the alert's cap.
    """


def read_max_rows(value: object) -> int:
    """Read the alert's $all_results$ row cap: a positive whole number.

    Unset or blank is the default. Anything else that isn't a positive whole
    number raises ValueError, never a fallback to the default.
    """
    text = "" if value is None else str(value).strip()
    if not text:
        return DEFAULT_ALL_RESULTS_MAX_ROWS
    if not text.isdecimal() or int(text) < 1:
        # Not the value itself: a token in it could have filled in result data
        raise ValueError(
            "Max rows for $all_results$ must be a whole number of at least 1, "
            "so the webhook isn't sent"
        )
    return int(text)


def decode_multivalue(encoded: str) -> list[str]:
    """Decode a results file's __mv_ column: $a$;$b$, a literal $ written as $$.

    Raises ValueError for anything Splunk couldn't have written.
    """
    values = []
    i = 0
    while True:
        if i >= len(encoded) or encoded[i] != "$":
            raise ValueError("a multivalue column holds a value outside $...$")
        i += 1
        value = []
        while True:
            if i >= len(encoded):
                raise ValueError("a multivalue column ends inside a value")
            if encoded[i] != "$":
                value.append(encoded[i])
                i += 1
            elif encoded.startswith("$$", i):
                value.append("$")
                i += 2
            else:
                i += 1
                break
        values.append("".join(value))
        if i == len(encoded):
            return values
        if encoded[i] != ";":
            raise ValueError("a multivalue column holds text between two values")
        i += 1


def read_all_results(path: str, max_rows: int) -> list[dict]:
    """Read every row of the gzipped CSV results file Splunk passes an alert action.

    A field with a non-empty __mv_<field> column is a list of its values;
    otherwise it's its own column's text, as in settings["result"]. Reads at most
    max_rows + 1 rows.

    Raises:
        ResultsFileError: The file is missing, unreadable or malformed, or holds
            more than max_rows rows. The message never quotes a value from it.
    """
    # Python refuses a field over 131072 characters by default, and a _raw or a
    # stats values() field can be bigger
    csv.field_size_limit(2**31 - 1)
    rows = []
    try:
        # newline="": a multivalue field's own column holds its values on separate lines
        with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
            # strict: without it, a quote never closed reads as a row, not an error
            reader = csv.DictReader(handle, strict=True)
            # A repeated column keeps only its last cell, and the row check can't see it
            header = reader.fieldnames or []
            if len(set(header)) != len(header):
                raise ResultsFileError(
                    "The results file's header repeats a column, so the webhook "
                    "isn't sent"
                )
            for record in reader:
                if len(rows) == max_rows:
                    raise ResultsFileError(
                        f"The search returned more than {max_rows} rows, the alert's "
                        "Max rows for $all_results$, so the webhook isn't sent: "
                        "raise Max rows or narrow the search"
                    )
                # DictReader files extra cells under None and fills missing ones with None
                if None in record or None in record.values():
                    raise ResultsFileError(
                        # Not reader.line_num: a multivalue field spans several lines
                        f"Row {len(rows) + 1} of the results file doesn't match its "
                        "header, so the webhook isn't sent"
                    )
                rows.append(
                    {
                        field: decode_multivalue(record[f"__mv_{field}"])
                        if record.get(f"__mv_{field}")
                        else value
                        for field, value in record.items()
                        if not field.startswith("__mv_")
                    }
                )
    # No exception text from the decoder or csv: either could one day quote a value.
    # UnicodeDecodeError first: it's a ValueError too
    except UnicodeDecodeError:
        raise ResultsFileError(
            "The results file isn't UTF-8 text, so the webhook isn't sent"
        ) from None
    except ValueError:
        raise ResultsFileError(
            "A multivalue column in the results file isn't in Splunk's format, so the "
            "webhook isn't sent"
        ) from None
    except csv.Error:
        raise ResultsFileError(
            "The results file isn't a CSV file Splunk wrote, so the webhook isn't sent"
        ) from None
    # OSError covers a missing file and gzip.BadGzipFile; EOFError a cut-short
    # one; zlib.error one damaged partway through
    except (OSError, EOFError, zlib.error) as exc:
        raise ResultsFileError(
            f"Can't read the results file ({type(exc).__name__}), so the webhook isn't sent"
        ) from None
    return rows


def send_webhook_request(
    url: str,
    body: bytes,
    headers: dict,
    auth: tuple | None,
    user_agent: str,
    proxy: str,
    body_failure_regex: str = "",
    header_rows: Sequence[HeaderRow] = (),
):
    """
    Send the webhook and log why it failed, if it does. Never logs the request or
    response body: they can carry search results, tokens or ticket data. Nor any
    part of the URL but its host: for some receivers (Slack, for one) the path is
    the secret. The alert's own header rows go out last, so they may replace the
    automatic Content-Type and User-Agent, and the OAuth credential's Accept and
    Content-Type.
    """
    if url is None:
        logger.error("No URL provided")
        return False
    if not url_parses(url, "webhook") or (proxy and not url_parses(proxy, "proxy")):
        return False
    register_url(url)

    if proxy:
        # requests quotes the whole proxy URL, password and all, when it won't parse
        register_url(proxy)
        proxies = {
            "http": proxy,
            "https": proxy,
        }
    else:
        proxies = None

    if len(body) > 0:
        headers["Content-Type"] = "application/json"

    headers["User-Agent"] = user_agent
    # requests merges header names case-insensitively and keeps the later
    # value, so a row replaces a header of any spelling set before it: the
    # automatic Content-Type and User-Agent, and the OAuth credential's Accept
    # and Content-Type. A row can't replace a header a credential claims:
    # check_clashes refused that.
    headers.update((row.name, row.value) for row in header_rows)
    logger.info(
        "Sending POST request to host={} with size={} bytes payload",
        url_host(url),
        len(body),
    )

    try:
        # Never follow a redirect. requests strips only Authorization on the way,
        # so a custom header credential would go wherever the receiver points,
        # http:// included, and a 307/308 resends the body too.
        r = requests.post(
            url,
            data=body,
            headers=headers,
            auth=auth,
            proxies=proxies,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )

        # Not the Location: it can carry a secret in its path or query
        if r.is_redirect:
            logger.error(
                "Webhook receiver answered with a redirect (HTTP status={}), which is not followed: set the alert's URL to the address it redirects to",
                r.status_code,
            )
            return False

        if 200 <= r.status_code < 300:
            logger.info(
                "Webhook receiver responded with HTTP status={}, response size={} bytes",
                r.status_code,
                len(r.content),
            )

            # Some receivers report failures in the body of an otherwise
            # successful HTTP response (e.g. the Slack Web API answers HTTP 200
            # with {"ok": false, "error": "..."}). An optional user-supplied
            # pattern matched against the body of a 2xx response covers any such
            # convention, JSON or not. A match fails the delivery; an invalid
            # pattern is logged but never fails an otherwise good one.
            if body_failure_regex:
                try:
                    if re.search(body_failure_regex, r.text):
                        logger.error(
                            "Webhook receiver responded with HTTP status={} but the response body matched the failure pattern {}",
                            r.status_code,
                            body_failure_regex,
                        )
                        return False
                except re.error as exc:
                    logger.error(
                        "Invalid failure pattern {} configured on the alert action, ignoring it: {}",
                        body_failure_regex,
                        exc,
                    )

            return True
        else:
            logger.error(
                "Webhook receiver responded with HTTP status={}, response size={} bytes",
                r.status_code,
                len(r.content),
            )
            return False

    # A failed delivery: network, TLS, proxy and HTTP errors, plus a header value
    # http.client can't encode (not latin-1), which isn't a RequestException.
    # Anything else is a bug and goes to the top-level handler.
    except (requests.RequestException, UnicodeEncodeError) as exc:
        # A timeout gets its own line, so it reads as a timeout, not a crash.
        # requests raises a stall partway through the body as a ConnectionError
        # wrapping urllib3's ReadTimeoutError, not as a Timeout.
        if isinstance(exc, requests.Timeout) or (
            exc.args and isinstance(exc.args[0], ReadTimeoutError)
        ):
            logger.error(
                "Webhook request to host={} timed out, giving up: {}",
                url_host(url),
                exc,
            )
            return False
        logger.error(
            "Unhandled exception when attempting to execute alert action. {}",
            traceback.format_exc(),
        )
    return False


def credential_auth(
    credential: dict, credential_name: str, body: bytes, proxy: str
) -> tuple[dict, tuple | None]:
    """Build the headers, and the requests auth, that one stored credential sends.

    Exits the alert (status 2) when the credential can't be used: an unknown
    type, an HMAC setting it can't sign with, or an OAuth token it can't get.

    Args:
        credential: The decoded credential from the credential store.
        credential_name: Its name, as the alert passed it, for the log.
        body: The request body, which an HMAC credential signs.
        proxy: The conf proxy, which the OAuth token request goes through.

    Returns:
        The credential's headers, and a (username, password) tuple for basic
        auth or None.
    """
    if credential["type"] == "basic":
        auth = (credential.get("username"), credential.get("password"))
        headers = {}
        return headers, auth
    elif credential["type"] == "header":
        auth = None
        headers = {
            credential.get("header_name").strip(): credential.get(
                "header_value"
            ).strip()
        }
        return headers, auth
    elif credential["type"] == "hmac":
        auth = None
        hmac_secret = credential.get("hmac_secret")
        hmac_hash_function = credential.get("hmac_hash_function")
        hmac_digest_type = credential.get("hmac_digest_type")
        hmac_sig_header = credential.get("hmac_sig_header", "").strip()
        hmac_time_header = credential.get("hmac_time_header", "").strip()

        try:
            headers = get_hmac_headers(
                body=body,
                hmac_secret=hmac_secret,
                hmac_hash_function=hmac_hash_function,
                hmac_digest_type=hmac_digest_type,
                hmac_sig_header=hmac_sig_header,
                hmac_time_header=hmac_time_header,
            )
        # An unknown hash function or digest type
        except ValueError:
            logger.error(
                "Failed to compute HMAC signature for credential {}, cannot send webhook. {}",
                credential_name,
                traceback.format_exc(),
            )
            sys.exit(2)
        return headers, auth
    elif credential["type"] == "oauth":
        auth = None
        oauth_client_id = credential.get("oauth_client_id")
        oauth_client_secret = credential.get("oauth_client_secret")
        oauth_token_url = credential.get("oauth_token_url", "").strip()
        oauth_scope = credential.get("oauth_scope", "").strip()
        # A credential saved before this field existed has no such key
        oauth_extra_params = credential.get("oauth_extra_params") or ""

        try:
            headers = get_oauth_headers(
                client_id=oauth_client_id,
                client_secret=oauth_client_secret,
                token_url=oauth_token_url,
                scope=oauth_scope,
                proxy=proxy,
                extra_params=oauth_extra_params,
            )
        # ValueError: the token or proxy URL won't parse, the token URL isn't HTTPS,
        # or the extra token parameters won't parse or set a reserved name; also a
        # UnicodeEncodeError from requests when the client ID or secret isn't Latin-1.
        # The message alone, no traceback: get_oauth_headers logs any network error's
        # detail itself, and Splunk logs each stderr line as its own event, so a
        # traceback would bury the reason several lines down
        except (OAuthTokenError, ValueError) as exc:
            logger.error(
                "Failed to obtain OAuth token for credential {}, cannot send webhook: {}",
                credential_name,
                exc,
            )
            sys.exit(2)
        return headers, auth
    else:
        logger.error(
            "Unknown credential type {} for credential {}",
            credential["type"],
            credential_name,
        )
        sys.exit(2)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] != "--execute":
        logger.error("Unsupported execution mode (expected --execute flag)")
        sys.exit(1)
    try:
        settings = json.loads(sys.stdin.read())
        global_settings = cli.getConfStanza("better_webhooks", "settings")
        proxy = global_settings.get("proxy").strip()

        session_key = settings["session_key"]

        url = settings["configuration"].get("url")
        if url:
            parsed_url = urlparse(url)
            if parsed_url.scheme != "https":
                logger.error("URL scheme must be HTTPS")
                sys.exit(1)
        body_format = settings["configuration"].get("body_format")
        credential_name = settings["configuration"].get("credential")
        if credential_name == "None":
            credential_name = None
        credential_2_name = settings["configuration"].get("credential_2")
        if credential_2_name == "None":
            credential_2_name = None
        if (
            credential_name
            and credential_2_name
            and stored_name(credential_name) == stored_name(credential_2_name)
        ):
            logger.error(
                "Credential {} is picked as both the first and second credential, "
                "so the webhook isn't sent",
                stored_name(credential_name),
            )
            sys.exit(2)

        if credential_name:
            credential = get_credential(credential_name, session_key=session_key)
            for field in SECRET_FIELDS:
                register_secret(credential.get(field))
        else:
            credential = None
        if credential_2_name:
            credential_2 = get_credential(credential_2_name, session_key=session_key)
            for field in SECRET_FIELDS:
                register_secret(credential_2.get(field))
        else:
            credential_2 = None

        # Before any credential builds its headers, so a refused alert sends
        # nothing anywhere, not even an OAuth token request
        try:
            header_rows = read_header_rows(settings["configuration"])
            sources = []
            if credential_name and credential:
                sources.append(
                    Source(
                        f"credential {stored_name(credential_name)}",
                        credential_claims(credential),
                        new=False,
                    )
                )
            sources.append(
                Source("the URL's user info", url_claims(url or ""), new=False)
            )
            sources += [
                Source(f"the alert's header {row.number}", (row.name,), new=True)
                for row in header_rows
            ]
            if credential_2_name and credential_2:
                sources.append(
                    Source(
                        f"credential {stored_name(credential_2_name)}",
                        credential_claims(credential_2),
                        new=True,
                    )
                )
            check_clashes(sources)
        except HeaderError as exc:
            logger.error("{}", exc)
            sys.exit(2)

        sid = settings.get("sid")
        search_name = settings.get("search_name")
        app = settings.get("app")
        owner = settings.get("owner")
        results_link = settings.get("results_link")
        result = settings.get("result")
        # Opt-in: off, a multivalue field stays a JSON list, as before 2.0.0
        flatten = flag_on(settings["configuration"].get("flatten_mv"))
        if flatten:
            result = flatten_multivalue(result)

        if body_format.strip() == "$none$":
            body = ""
        else:
            values = {
                "sid": sid,
                "search_name": search_name,
                "app": app,
                "owner": owner,
                "results_link": results_link,
                "full_result": result,
            }
            # Only an alert that uses the token reads the file or its cap, so
            # every other alert sends what it did before
            if "$all_results$" in body_format:
                try:
                    max_rows = read_max_rows(
                        settings["configuration"].get("all_results_max_rows")
                    )
                    results_file = settings.get("results_file")
                    if not results_file:
                        raise ResultsFileError(
                            "Splunk passed no results file for $all_results$, so the webhook isn't sent"
                        )
                    rows = read_all_results(results_file, max_rows)
                except (ValueError, ResultsFileError) as exc:
                    logger.error("{}", exc)
                    sys.exit(2)
                values["all_results"] = (
                    [flatten_multivalue(row) for row in rows] if flatten else rows
                )
                logger.info("Sending {} result rows in $all_results$", len(rows))
            body = BODY_TOKEN.sub(
                lambda match: json.dumps(values[match[1]]), body_format
            )

        body = body.encode()

        headers: dict = {}
        auth = None
        for stored, name in (
            (credential, credential_name),
            (credential_2, credential_2_name),
        ):
            if name and stored:
                stored_headers, stored_auth = credential_auth(stored, name, body, proxy)
                for key, value in stored_headers.items():
                    # OAuth's Accept and Content-Type are defaults (Tim, PR 1 triage K8):
                    # an explicit header the other credential set wins
                    if (
                        stored["type"] == "oauth"
                        and key in ("Accept", "Content-Type")
                        and any(k.lower() == key.lower() for k in headers)
                    ):
                        continue
                    # One spelling per header, so the automatic headers set at
                    # send time replace this one whatever its case
                    for existing in [k for k in headers if k.lower() == key.lower()]:
                        del headers[existing]
                    headers[key] = value
                # Two credentials can't both set Authorization: check_clashes refused that
                auth = auth or stored_auth

        user_agent = settings["configuration"].get("user_agent", "Splunk")
        # Keep the pattern verbatim — stripping would break regexes with
        # significant leading/trailing whitespace. Only whitespace-only
        # input is treated as unset.
        body_failure_regex = settings["configuration"].get("body_failure_regex") or ""
        if not body_failure_regex.strip():
            body_failure_regex = ""
        if not send_webhook_request(
            url,
            body,
            headers,
            auth,
            user_agent=user_agent,
            proxy=proxy,
            body_failure_regex=body_failure_regex,
            header_rows=header_rows,
        ):
            sys.exit(2)
    # Blind on purpose: past this point Python's own handler prints the traceback,
    # unredacted. Keep format_exc() in the message, too: logger.exception() puts
    # the traceback outside the message, where log_redaction can't scrub it.
    except Exception:  # noqa: BLE001
        logger.error(
            "Unhandled exception when attempting to execute alert action. {}",
            traceback.format_exc(),
        )
        sys.exit(3)
