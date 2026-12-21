"""Tests of the $all_results$ body token, which sends every result row (1k5fzqb51kj).

Splunk hands an alert action its first row as settings["result"] and every row
in results_file, a gzipped CSV. The fixtures under fixtures/splunk_results/ are
real results files that Splunk 10.4.1 wrote for makeresults searches, saved next
to the result Splunk passed with each, so the decoding is checked against what
Splunk does, not against our reading of it.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
from pathlib import Path
from typing import Callable

import pytest
import responses
from hypothesis import example, given
from hypothesis import strategies as st

WEBHOOK_URL = "https://hooks.example.com/webhook"
FIXTURES = Path(__file__).parent / "fixtures" / "splunk_results"
SPLUNK_FIXTURES = ["default", "nulls"]


def corrupted_gzip() -> bytes:
    """A gzip file with bytes flipped mid-stream, which zlib, not gzip, rejects."""
    data = bytearray(
        gzip.compress(("n\n" + "".join(f"{i}\n" for i in range(5000))).encode())
    )
    middle = len(data) // 2
    for offset in range(20):
        data[middle + offset] ^= 0xFF
    return bytes(data)


def splunk_mv(values: list[str]) -> str:
    """Encode values the way Splunk writes a __mv_ column: $a$;$b$, a $ doubled."""
    return ";".join("$" + value.replace("$", "$$") + "$" for value in values)


def write_results(path: Path, rows: list[dict]) -> str:
    """Write rows as a Splunk results file and return its path.

    A list value is a multivalue field: newline-joined in its own column, encoded
    in its __mv_ column. A string leaves the __mv_ column empty, as Splunk does.
    """
    fields = list(dict.fromkeys(key for row in rows for key in row))
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(fields + [f"__mv_{field}" for field in fields])
    for row in rows:
        plain, encoded = [], []
        for field in fields:
            value = row.get(field, "")
            if isinstance(value, list):
                plain.append("\n".join(value))
                encoded.append(splunk_mv(value))
            else:
                plain.append(value)
                encoded.append("")
        writer.writerow(plain + encoded)
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write(buffer.getvalue())
    return str(path)


def alert_settings(
    results_file: str | None,
    body_format: str = "$all_results$",
    result: object = None,
    **configuration: str,
) -> dict:
    """Build the payload Splunk passes an alert action; ``None`` leaves results_file out."""
    settings = {
        "session_key": "session-key",
        "sid": "sid-1",
        "search_name": "test search",
        "app": "search",
        "owner": "admin",
        "results_link": "https://splunk.example/results",
        "result": result,
        "configuration": {
            "url": WEBHOOK_URL,
            "body_format": body_format,
            "credential": "None",
            "user_agent": "Splunk/guid-1",
            "body_failure_regex": "",
            **configuration,
        },
    }
    if results_file is not None:
        settings["results_file"] = results_file
    return settings


def sent_body(run_alert: Callable, settings: dict) -> object:
    """Run the alert, expect it to succeed, and return the JSON the receiver got."""
    responses.post(WEBHOOK_URL, body="ok")
    run = run_alert(settings)
    assert run.exit_code == 0, run.log
    assert len(responses.calls) == 1
    return json.loads(responses.calls[0].request.body)


def assert_refused(run_alert: Callable, settings: dict, *expected: str) -> str:
    """Run the alert, expect exit 2 with nothing sent, and return the log."""
    responses.post(WEBHOOK_URL, body="ok")
    run = run_alert(settings)
    assert run.exit_code == 2, run.log
    assert len(responses.calls) == 0
    for text in expected:
        assert text in run.log
    return run.log


# The format, against Splunk's own files


@pytest.mark.parametrize("name", SPLUNK_FIXTURES)
def test_the_first_row_read_from_splunks_file_is_the_result_splunk_passed(
    name: str,
) -> None:
    """Decoding Splunk's results file gives back Splunk's own first-row dict, exactly."""
    from better_webhook import read_all_results

    rows = read_all_results(str(FIXTURES / f"{name}.csv.gz"), max_rows=1000)
    expected = json.loads((FIXTURES / f"{name}.result.json").read_text())

    assert rows[0] == expected
    assert list(rows[0]) == list(expected)


def test_every_row_of_splunks_file_is_read() -> None:
    """25 rows in, 25 rows out, in order, with no __mv_ columns among the fields."""
    from better_webhook import read_all_results

    rows = read_all_results(str(FIXTURES / "default.csv.gz"), max_rows=1000)

    assert [row["n"] for row in rows] == [str(n) for n in range(1, 26)]
    assert all(row["mv"] == ["a", "b$c", "d;e", ""] for row in rows)
    assert not any(key.startswith("__mv_") for row in rows for key in row)


# At least one value: an empty __mv_ column means the field isn't multivalue,
# and the decoder never sees it
@given(st.lists(st.text(), min_size=1))
@example(["a", "b$c", "d;e", ""])
@example(["$"])
@example(["$$", ";", ""])
@example([""])
def test_a_multivalue_field_decodes_to_the_values_splunk_encoded(
    values: list[str],
) -> None:
    """Any list of values survives Splunk's encoding and our decoding unchanged."""
    from better_webhook import decode_multivalue

    assert decode_multivalue(splunk_mv(values)) == values


@pytest.mark.parametrize("encoded", ["a", "$a", "$a$b$", "$a$;", "$a$$", "$a$,$b$"])
def test_a_multivalue_column_splunk_could_not_have_written_is_refused(
    encoded: str,
) -> None:
    """A malformed __mv_ value is an error, never a guess."""
    from better_webhook import decode_multivalue

    with pytest.raises(ValueError):
        decode_multivalue(encoded)


# Through the alert action


@responses.activate
def test_the_body_carries_every_row_as_a_json_array(run_alert: Callable) -> None:
    """The token becomes a JSON array of every row, multivalue fields as lists."""
    body = sent_body(
        run_alert,
        alert_settings(
            str(FIXTURES / "default.csv.gz"),
            body_format='{"search": $search_name$, "rows": $all_results$}',
        ),
    )

    assert body["search"] == "test search"
    assert len(body["rows"]) == 25
    assert body["rows"][24] == {
        "mv": ["a", "b$c", "d;e", ""],
        "n": "25",
        "one": "solo",
        "q": 'say "hi", ok',
    }


@responses.activate
def test_full_result_is_unchanged_beside_the_new_token(run_alert: Callable) -> None:
    """$full_result$ still sends the result Splunk passed, the first row only."""
    first = {"host": "web01", "f": ["a", "b"]}
    body = sent_body(
        run_alert,
        alert_settings(
            str(FIXTURES / "default.csv.gz"),
            body_format='{"first": $full_result$, "count": 1}',
            result=first,
        ),
    )

    assert body == {"first": first, "count": 1}


@responses.activate
def test_flattening_joins_multivalue_fields_in_every_row(
    run_alert: Callable, tmp_path: Path
) -> None:
    """flatten_mv applies to every row, not just the first."""
    path = write_results(
        tmp_path / "r.csv.gz",
        [{"f": ["a", "b"], "n": "1"}, {"f": ["c", "d", "e"], "n": "2"}],
    )

    body = sent_body(run_alert, alert_settings(path, flatten_mv="1"))

    assert body == [{"f": "a, b", "n": "1"}, {"f": "c, d, e", "n": "2"}]


@responses.activate
def test_a_search_with_no_rows_sends_an_empty_array(
    run_alert: Callable, tmp_path: Path
) -> None:
    """A results file holding only its header row is no rows, not an error."""
    path = tmp_path / "r.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write('host,"__mv_host"\n')

    assert sent_body(run_alert, alert_settings(str(path))) == []


@responses.activate
def test_a_field_larger_than_pythons_csv_default_limit_is_read(
    run_alert: Callable, tmp_path: Path
) -> None:
    """A big _raw is read whole: Python's csv refuses fields over 131072 characters by default."""
    raw = "x" * 300_000
    path = write_results(tmp_path / "r.csv.gz", [{"_raw": raw}])

    assert sent_body(run_alert, alert_settings(path)) == [{"_raw": raw}]


@responses.activate
def test_a_token_inside_a_result_value_is_sent_as_text(
    run_alert: Callable, tmp_path: Path
) -> None:
    """A value that reads like a token is never filled in, whichever token sent it."""
    rows = [{"msg": "$full_result$ $sid$"}, {"msg": "$all_results$"}]
    path = write_results(tmp_path / "r.csv.gz", rows)

    body = sent_body(
        run_alert,
        alert_settings(
            path,
            body_format='{"first": $full_result$, "all": $all_results$, "sid": $sid$}',
            result={"msg": "$all_results$ $search_name$"},
        ),
    )

    assert body == {
        "first": {"msg": "$all_results$ $search_name$"},
        "all": rows,
        "sid": "sid-1",
    }


@responses.activate
def test_a_body_without_the_token_never_reads_the_results_file(
    run_alert: Callable, tmp_path: Path
) -> None:
    """An alert that doesn't use the token sends as before, even if the file can't be read."""
    body = sent_body(
        run_alert,
        alert_settings(
            str(tmp_path / "missing.csv.gz"),
            body_format='{"result": $full_result$}',
            result={"host": "web01"},
            all_results_max_rows="not a number",
        ),
    )

    assert body == {"result": {"host": "web01"}}


# The row cap


@responses.activate
@pytest.mark.parametrize("rows", [1, 3])
def test_a_search_at_or_under_the_cap_is_sent(
    run_alert: Callable, tmp_path: Path, rows: int
) -> None:
    """Rows up to the cap are all sent."""
    path = write_results(tmp_path / "r.csv.gz", [{"n": str(n)} for n in range(rows)])

    body = sent_body(run_alert, alert_settings(path, all_results_max_rows="3"))

    assert len(body) == rows


@responses.activate
def test_a_search_over_the_cap_sends_nothing(
    run_alert: Callable, tmp_path: Path
) -> None:
    """One row over the cap refuses the whole alert: no partial set is ever sent."""
    path = write_results(tmp_path / "r.csv.gz", [{"n": str(n)} for n in range(4)])

    assert_refused(
        run_alert,
        alert_settings(path, all_results_max_rows="3"),
        "more than 3 rows",
    )


@responses.activate
@pytest.mark.parametrize("cap", [None, "", "  "], ids=["absent", "empty", "blank"])
def test_an_unset_cap_is_1000(
    run_alert: Callable, tmp_path: Path, cap: str | None
) -> None:
    """With no cap set, 1000 rows are sent and 1001 are refused."""
    extra = {} if cap is None else {"all_results_max_rows": cap}
    rows = [{"n": str(n)} for n in range(1001)]
    at_cap = write_results(tmp_path / "at.csv.gz", rows[:1000])
    over_cap = write_results(tmp_path / "over.csv.gz", rows)

    assert len(sent_body(run_alert, alert_settings(at_cap, **extra))) == 1000
    responses.calls.reset()
    assert_refused(run_alert, alert_settings(over_cap, **extra), "more than 1000 rows")


@responses.activate
@pytest.mark.parametrize("cap", ["0", "-1", "abc", "1.5", "1e3", "10 rows"])
def test_a_cap_that_is_not_a_positive_whole_number_fails_the_alert(
    run_alert: Callable, tmp_path: Path, cap: str
) -> None:
    """A broken cap is an error, never a fallback to the default."""
    path = write_results(tmp_path / "r.csv.gz", [{"n": "1"}])

    assert_refused(
        run_alert,
        alert_settings(path, all_results_max_rows=cap),
        "Max rows for $all_results$ must be a whole number of at least 1",
    )


# A results file that can't be used


@responses.activate
def test_a_payload_with_no_results_file_fails_the_alert(run_alert: Callable) -> None:
    """No results_file in the payload: nothing to send, so nothing is sent."""
    assert_refused(run_alert, alert_settings(None), "results file")


@responses.activate
@pytest.mark.parametrize(
    "content",
    [None, b"not gzip at all", gzip.compress(b"n\n1\n2\n")[:-6], corrupted_gzip()],
    ids=["missing", "not-gzip", "truncated", "corrupted"],
)
def test_a_results_file_that_cannot_be_read_fails_the_alert(
    run_alert: Callable, tmp_path: Path, content: bytes | None
) -> None:
    """A missing, non-gzip, cut-short or damaged file fails the alert, never sends [] or one row."""
    path = tmp_path / "r.csv.gz"
    if content is not None:
        path.write_bytes(content)

    # A cap above the corrupted file's 5000 rows, so the read gets to the damage
    settings = alert_settings(str(path), all_results_max_rows="10000")
    assert_refused(run_alert, settings, "results file")


@responses.activate
def test_a_malformed_multivalue_column_fails_the_alert(
    run_alert: Callable, tmp_path: Path
) -> None:
    """A __mv_ value Splunk couldn't have written fails the alert."""
    path = tmp_path / "r.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write('f,"__mv_f"\n"a\nb",$a$b$\n')

    assert_refused(run_alert, alert_settings(str(path)), "results file")


@responses.activate
@pytest.mark.parametrize(
    "content",
    ["n,m\n1,2,3\n", "n,m\n1\n"],
    ids=["extra-cell", "missing-cell"],
)
def test_a_row_that_does_not_match_the_header_fails_the_alert(
    run_alert: Callable, tmp_path: Path, content: str
) -> None:
    """A row with more or fewer cells than the header is an error, not a guess."""
    path = tmp_path / "r.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write(content)

    assert_refused(run_alert, alert_settings(str(path)), "results file")


@responses.activate
@pytest.mark.parametrize(
    "content",
    ["host,host\nweb01,web02\n", "host,n,host\n"],
    ids=["with-rows", "header-only"],
)
def test_a_header_that_repeats_a_column_fails_the_alert(
    run_alert: Callable, tmp_path: Path, content: str
) -> None:
    """A repeated column would keep only its last cell, so the file is refused."""
    path = tmp_path / "r.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write(content)

    assert_refused(run_alert, alert_settings(str(path)), "repeats a column")


@responses.activate
@pytest.mark.parametrize(
    "content",
    ['_raw\n"first\nsecond\n', 'n,m\n"1"x,2\n'],
    ids=["quote-never-closed", "text-after-closing-quote"],
)
def test_a_results_file_with_broken_quoting_fails_the_alert(
    run_alert: Callable, tmp_path: Path, content: str
) -> None:
    """Quoting Splunk couldn't have written is an error, not a row read as best it can."""
    path = tmp_path / "r.csv.gz"
    with gzip.open(path, "wt", encoding="utf-8", newline="") as handle:
        handle.write(content)

    assert_refused(
        run_alert, alert_settings(str(path)), "isn't a CSV file Splunk wrote"
    )


@responses.activate
def test_result_values_never_reach_the_log(run_alert: Callable, tmp_path: Path) -> None:
    """Neither a sent row nor a broken one is logged."""
    secret = "row-secret-4f1c"
    sent = write_results(tmp_path / "ok.csv.gz", [{"msg": secret}])
    broken = tmp_path / "bad.csv.gz"
    with gzip.open(broken, "wt", encoding="utf-8", newline="") as handle:
        handle.write(f'msg,"__mv_msg"\n{secret},${secret}\n')

    responses.post(WEBHOOK_URL, body="ok")
    ok_run = run_alert(alert_settings(sent))
    bad_run = run_alert(alert_settings(str(broken)))

    assert ok_run.exit_code == 0, ok_run.log
    assert bad_run.exit_code == 2, bad_run.log
    assert secret not in ok_run.log
    assert secret not in bad_run.log
