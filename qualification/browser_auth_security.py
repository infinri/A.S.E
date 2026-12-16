#!/usr/bin/env python3
"""Exercise native browser authentication against a disposable loopback instance."""

import argparse
import hashlib
import http.client
import json
import os
import re
import sqlite3
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit


class Fixture:
    def __init__(self, url, origin):
        parts = urlsplit(url)
        if (parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost")
                or parts.port is None or parts.path not in ("", "/") or parts.query or parts.fragment
                or parts.username is not None or parts.password is not None):
            raise ValueError("use a disposable HTTP loopback fixture with an explicit port")
        self.host, self.port = parts.hostname, parts.port
        self.origin = origin or url.rstrip("/")

    def call(self, method, path, body=None, headers=()):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=15)
        payload = json.dumps(body).encode() if body is not None else None
        try:
            connection.putrequest(method, path)
            if payload is not None:
                connection.putheader("Content-Type", "application/json")
                connection.putheader("Content-Length", str(len(payload)))
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders(payload)
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()


def expect(response, statuses, operation):
    if isinstance(statuses, int):
        statuses = (statuses,)
    if response[0] not in statuses:
        raise AssertionError(f"{operation}: expected HTTP {statuses}, got {response[0]}")
    return response


def cookie(response, remember):
    cookies = SimpleCookie()
    for header in response[1].get_all("Set-Cookie", []):
        cookies.load(header)
    assert len(cookies) == 1, "login must issue one session cookie"
    name, entry = next(iter(cookies.items()))
    assert name.startswith("__Host-"), "session cookie must use a host-only prefix"
    assert entry["secure"] and entry["httponly"], "session cookie must be Secure and HttpOnly"
    assert entry["samesite"].lower() == "strict", "session cookie must be SameSite=Strict"
    assert entry["path"] == "/" and not entry["domain"], "session cookie must be host-only"
    if remember:
        assert int(entry["max-age"]) > 0, "Remember Me cookie needs a bounded Max-Age"
    else:
        assert not entry["max-age"] and not entry["expires"], "ordinary cookie must be session-only"
    assert re.fullmatch(r"[A-Za-z0-9_-]{32,}", entry.value), "expected an opaque session ID"
    return f"{name}={entry.value}"


def acceptance(fixture, username, password, operator, auditor=None, project=None, rate_limit=False,
               local_proof=None, auth_db=None):
    origin = ("Origin", fixture.origin)
    other = ("Origin", "https://other-origin.invalid")
    credentials = {"username": username, "password": password, "remember_me": False}
    session_path = "/api/session"
    login = "/api/auth/login"
    logout = "/api/auth/logout"

    expect(fixture.call("GET", session_path), 401, "anonymous API")
    for headers in [(), (other,), (origin, other)]:
        response = expect(fixture.call("POST", login, credentials, headers), (400, 403), "login origin protection")
        assert "Set-Cookie" not in response[1], "rejected login issued a cookie"

    wrong = dict(credentials, password=password + "invalid")
    wrong_result = expect(fixture.call("POST", login, wrong, (origin,)), 401, "incorrect password")
    unknown = dict(credentials, username="unknown-fixture-identity")
    unknown_result = expect(fixture.call("POST", login, unknown, (origin,)), 401, "unknown user")
    assert wrong_result[2] == unknown_result[2], "login errors reveal whether an account exists"

    ordinary = expect(fixture.call("POST", login, credentials, (origin,)), (200, 204), "native sign-in")
    assert ordinary[1].get("Cache-Control") == "no-store", "authentication responses must not be cached"
    ordinary_cookie = cookie(ordinary, remember=False)
    remembered = expect(fixture.call("POST", login, dict(credentials, remember_me=True),
                                     (origin, ("Cookie", ordinary_cookie))), (200, 204), "Remember Me sign-in")
    persistent_cookie = cookie(remembered, remember=True)
    assert persistent_cookie != ordinary_cookie, "login reused the previous session ID"
    expect(fixture.call("GET", session_path, headers=(("Cookie", ordinary_cookie),)), 401,
           "rotated session replay")
    native = ("Cookie", persistent_cookie)
    expect(fixture.call("GET", session_path, headers=(native, native)), 401, "duplicate session cookie")
    response = expect(fixture.call("GET", session_path, headers=(native,)), 200, "restore native session")
    session = json.loads(response[2])
    assert session["role"] == "operator" and session["auth_method"] == "password", "wrong native identity"
    csrf = ("X-ASE-CSRF", session["csrf_token"])
    assert len(csrf[1]) >= 32, "missing CSRF token"
    assert persistent_cookie.split("=", 1)[1] not in response[2].decode(), "session response exposed the cookie"

    # Mutations with a browser cookie require both an exact origin and the session's CSRF token.
    for headers in [(native,), (native, origin), (native, other, csrf),
                    (native, origin, ("X-ASE-CSRF", "invalid")), (native, origin, other, csrf)]:
        expect(fixture.call("POST", logout, headers=headers), (400, 403), "logout CSRF protection")
    expect(fixture.call("GET", session_path, headers=(native,)), 200, "failed CSRF did not discard session")

    bearer = ("Authorization", "Bearer " + operator)
    restored = expect(fixture.call("GET", session_path, headers=(bearer, native)), 200, "existing operator bearer")
    assert json.loads(restored[2]) == {"role": "operator", "targets": []}, "operator bearer response contract changed"
    expect(fixture.call("GET", session_path, headers=(("Authorization", "Bearer invalid"), native)), 401,
           "invalid explicit bearer cannot fall back to cookie")
    for token, role in [(auditor, "auditor"), (project, "project_auditor")]:
        if token is None:
            continue
        subject = ("Authorization", "Bearer " + token)
        response = expect(fixture.call("GET", session_path, headers=(subject, native)), 200, role + " bearer")
        assert json.loads(response[2])["role"] == role, "operator cookie overrode bearer role"
        expect(fixture.call("POST", "/api/profile", {}, (subject, native, origin, csrf)), 403,
               role + " bearer cannot borrow operator cookie")
    if project:
        expect(fixture.call("GET", "/api/profile", headers=(("Authorization", "Bearer " + project), native)),
               403, "project bearer cannot read profile")

    fetch_site = ("Sec-Fetch-Site", "same-origin")
    for headers in [(origin,), (origin, ("Forwarded", "for=127.0.0.1")),
                    (origin, ("X-Forwarded-For", "127.0.0.1"))]:
        rejected = fixture.call("POST", "/api/auth/local", {"proof": "invalid"}, (*headers, fetch_site))
        assert rejected[0] in (400, 401, 403, 404, 422) and "Set-Cookie" not in rejected[1], (
            "an invalid activation proof authorized local access")

    expect(fixture.call("POST", logout, headers=(native, origin, csrf)), (200, 204), "native logout")
    expect(fixture.call("GET", session_path, headers=(native,)), 401, "logged-out session replay")
    if local_proof:
        local_body = {"proof": local_proof}
        referer = ("Referer", fixture.origin + "/")
        hosted_referrer = ("Referer", "https://other-origin.invalid/")
        for headers in [(other,), (origin, ("Forwarded", "for=127.0.0.1")),
                        (origin, ("X-Forwarded-For", "127.0.0.1")), (origin, bearer)]:
            denied = expect(fixture.call("POST", "/api/auth/local", local_body, (*headers, fetch_site)), (400, 401, 403),
                            "local proof through a browser origin or gateway outside the allowed boundary")
            assert "Set-Cookie" not in denied[1], "forwarded local proof issued a cookie"
        activated = expect(fixture.call("POST", "/api/auth/local", local_body, (origin, fetch_site)),
                           (200, 204), "one-time local activation")
        local_cookie = ("Cookie", cookie(activated, remember=False))
        local_session = expect(fixture.call("GET", session_path, headers=(local_cookie, fetch_site, referer)),
                               200, "local session")
        local_identity = json.loads(local_session[2])
        assert local_identity["role"] == "operator" and local_identity["auth_method"] == "trusted_local"
        for headers in [(local_cookie, fetch_site), (local_cookie, fetch_site, hosted_referrer),
                        (local_cookie, fetch_site, referer, ("Via", "1.1 proxy"))]:
            expect(fixture.call("GET", session_path, headers=headers), 403,
                   "trusted local cookie outside the direct browser boundary")
        replay = expect(fixture.call("POST", "/api/auth/local", local_body, (origin, fetch_site)),
                        (400, 401, 403, 409),
                        "one-time local activation replay")
        assert "Set-Cookie" not in replay[1], "replayed proof issued a cookie"
        expect(fixture.call("POST", logout, headers=(local_cookie, origin, fetch_site, referer,
                                                    ("X-ASE-CSRF", local_identity["csrf_token"]))),
               (200, 204), "local session logout")
    if auth_db:
        untouched = expect(fixture.call("POST", login, dict(credentials, remember_me=True), (origin,)),
                           (200, 204), "server-side expiry setup")
        issued = cookie(untouched, remember=True)
        value = issued.split("=", 1)[1]
        digest = hashlib.sha256(bytes.fromhex(value)).digest()
        with sqlite3.connect(auth_db.resolve().as_uri() + "?mode=rw", uri=True) as db:
            expired = db.execute("UPDATE browser_sessions SET expires=0 WHERE digest=?", (digest,))
            assert expired.rowcount == 1, "stored session digest not found"
        expect(fixture.call("GET", session_path, headers=(("Cookie", issued),)), 401, "server-side expiry")
        for file in (auth_db, auth_db.with_name(auth_db.name + "-wal"), auth_db.with_name(auth_db.name + "-journal")):
            if file.exists():
                assert value.encode() not in file.read_bytes(), "plaintext session cookie reached disk"
    if rate_limit:
        for _ in range(64):
            response = fixture.call("POST", login, wrong, (origin,))
            if response[0] == 429:
                break
            expect(response, 401, "failed rate-limited login")
        else:
            raise AssertionError("failed login attempt allowance exceeded 64 requests")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--origin", help="exact configured browser origin, defaults to the fixture URL")
    parser.add_argument("--auth-db", type=Path, help="expire a new session in this disposable auth database")
    parser.add_argument("--rate-limit", action="store_true", help="consume failed login quota after other checks")
    args = parser.parse_args()
    acceptance(Fixture(args.url, args.origin), os.environ["ASE_AUTH_TEST_USERNAME"],
               os.environ["ASE_AUTH_TEST_PASSWORD"], os.environ["ASE_API_TOKEN"],
               os.getenv("ASE_AUDITOR_TOKEN"), os.getenv("ASE_AUTH_TEST_PROJECT_TOKEN"), args.rate_limit,
               os.getenv("ASE_AUTH_TEST_LOCAL_PROOF"), args.auth_db)
    print("Browser auth origin, cookies, CSRF, logout replay, and existing bearer boundaries passed.")


if __name__ == "__main__":
    main()
