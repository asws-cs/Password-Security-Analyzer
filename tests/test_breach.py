"""Breach-check tests. ALL external calls are mocked; no real network hits.

Uses the `responses` library to simulate the Pwned Passwords range API.
Synthetic passwords only.
"""

import hashlib

import pytest
import responses

from app.services.breach_checker import (
    BreachChecker,
    STATUS_FOUND,
    STATUS_NOT_FOUND,
    STATUS_UNAVAILABLE,
)

API = "https://api.pwnedpasswords.com/range/"


def _hash_parts(password: str):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def _checker():
    return BreachChecker(
        api_base=API,
        user_agent="test-agent/1.0",
        connect_timeout=1.0,
        read_timeout=1.0,
        add_padding=True,
        max_retries=1,
        cache_size=16,
        cache_ttl=300,
    )


@responses.activate
def test_match_found():
    pw = "synthetic-known-leaked"
    prefix, suffix = _hash_parts(pw)
    body = f"{suffix}:4321\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:7\n"
    responses.add(responses.GET, API + prefix, body=body, status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_FOUND
    assert res.count == 4321


@responses.activate
def test_no_match():
    pw = "synthetic-not-in-corpus"
    prefix, _ = _hash_parts(pw)
    # Response lacks our suffix -> not found
    body = "1111111111111111111111111111111111A:3\n2222222222222222222222222222222222B:9\n"
    responses.add(responses.GET, API + prefix, body=body, status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_NOT_FOUND
    assert res.count == 0


@responses.activate
def test_padding_entries_discarded():
    pw = "synthetic-padding-case"
    prefix, suffix = _hash_parts(pw)
    # Our suffix present with real count; several padding entries with :0.
    body = (
        f"{suffix}:12\n"
        "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDE:0\n"
        "FEDCBAFEDCBAFEDCBAFEDCBAFEDCBAFEDCB:0\n"
    )
    responses.add(responses.GET, API + prefix, body=body, status=200)
    chk = _checker()
    res = chk.check(pw)
    assert res.status == STATUS_FOUND
    assert res.count == 12
    # A different password whose (hypothetical) suffix equals a padding entry
    # must not be reported as found — padding is discarded during parse.
    parsed = chk._parse_range(body)
    assert "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDE" not in parsed


@responses.activate
def test_prefix_only_request_constructed():
    pw = "synthetic-prefix-check"
    prefix, suffix = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body=f"{suffix}:1\n", status=200)
    _checker().check(pw)
    assert len(responses.calls) == 1
    called_url = responses.calls[0].request.url
    # Only the 5-char prefix is in the URL; no full hash/suffix is sent.
    assert called_url.endswith("/range/" + prefix)
    assert suffix not in called_url
    # A descriptive User-Agent header is present.
    assert responses.calls[0].request.headers.get("User-Agent") == "test-agent/1.0"
    # Padding header requested.
    assert responses.calls[0].request.headers.get("Add-Padding") == "true"


@responses.activate
def test_timeout_is_unavailable():
    import requests
    pw = "synthetic-timeout"
    prefix, _ = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body=requests.exceptions.ConnectTimeout())
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_service_error_is_unavailable():
    pw = "synthetic-500"
    prefix, _ = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, status=503)
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_malformed_response_is_unavailable():
    # A 200 with an unparseable body must NOT be reported as "not found" (that
    # would wrongly imply the password is absent from the corpus). It is treated
    # as the service being unavailable.
    pw = "synthetic-garbage"
    prefix, _ = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body="not::valid\n\n@@@@\nX:notanumber\n", status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_empty_body_is_unavailable():
    # A real range query always returns entries (plus padding); an empty 200 body
    # is malformed, not evidence of absence.
    pw = "synthetic-empty-body"
    prefix, _ = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body="   \n\n", status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_invalid_suffix_length_is_unavailable():
    pw = "synthetic-bad-suffix"
    prefix, _ = _hash_parts(pw)
    # 34-char suffix (one short) with an otherwise valid count -> malformed line.
    responses.add(responses.GET, API + prefix, body="A" * 34 + ":5\n", status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_invalid_count_is_unavailable():
    pw = "synthetic-bad-count"
    prefix, _ = _hash_parts(pw)
    # Valid 35-char suffix but a non-integer count -> malformed line.
    responses.add(responses.GET, API + prefix, body="A" * 35 + ":NaN\n", status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_UNAVAILABLE


@responses.activate
def test_all_padding_is_not_found_not_unavailable():
    # A WELL-FORMED body whose only entries are :0 padding is a legitimate
    # "not found" (valid response, our suffix absent), not "unavailable".
    pw = "synthetic-all-padding"
    prefix, _ = _hash_parts(pw)
    body = "A" * 35 + ":0\n" + "B" * 35 + ":0\n"
    responses.add(responses.GET, API + prefix, body=body, status=200)
    res = _checker().check(pw)
    assert res.status == STATUS_NOT_FOUND
    assert res.count == 0


@responses.activate
def test_malformed_response_not_cached_then_valid_succeeds():
    # A malformed response must not be cached; a subsequent valid response for the
    # same prefix must therefore reach the network and succeed.
    pw = "synthetic-recover"
    prefix, suffix = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body="@@@garbage@@@\n", status=200)
    responses.add(responses.GET, API + prefix, body=f"{suffix}:9\n", status=200)
    chk = _checker()
    first = chk.check(pw)
    assert first.status == STATUS_UNAVAILABLE
    second = chk.check(pw)  # not served from cache; hits the second response
    assert second.status == STATUS_FOUND
    assert second.count == 9
    assert len(responses.calls) == 2


@responses.activate
def test_range_response_cached():
    pw = "synthetic-cache"
    prefix, suffix = _hash_parts(pw)
    responses.add(responses.GET, API + prefix, body=f"{suffix}:2\n", status=200)
    chk = _checker()
    chk.check(pw)
    chk.check(pw)  # second call should hit the cache, not the network
    assert len(responses.calls) == 1


def test_breach_endpoint_requires_confirmation(client):
    r = client.post("/api/breach-check", json={"password": "x"})
    assert r.status_code == 422
    assert r.get_json()["error"] == "confirmation_required"
