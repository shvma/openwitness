#!/usr/bin/env python3
"""Read the state and labels of one configured GitHub issue."""

import argparse
from contextlib import closing
import http.client
import json
import os
import re
import sys


API_HOST = "api.github.com"
API_VERSION = "2026-03-10"
TIMEOUT_SECONDS = 7
MAX_RESPONSE_BYTES = 1_048_576
RESOURCE = re.compile(
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/([A-Za-z0-9._-]{1,100})"
    r"#([1-9][0-9]{0,18})(?:@([1-9][0-9]{0,18}))?"
)
RESOURCE_FORMAT = "OWNER/REPO#NUMBER[@ISSUE_ID]"
BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


class ObservationError(Exception):
    """An error that can be reported without exposing credentials or API bodies."""


def request_target(resource):
    match = RESOURCE.fullmatch(resource)
    if match is None:
        raise ObservationError(f"invalid resource, expected {RESOURCE_FORMAT}")
    owner, repo, number, issue_id = match.groups()
    if repo in {".", ".."} or repo.lower().endswith(".git"):
        raise ObservationError("invalid repository name")
    return f"/repos/{owner}/{repo}", int(number), int(issue_id) if issue_id is not None else None


def request_headers(token):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "OpenWitness-GitHub-Issue-Observer",
        "X-GitHub-Api-Version": API_VERSION,
    }
    if token is not None:
        if len(token) > 4096 or BEARER_TOKEN.fullmatch(token) is None:
            raise ObservationError("invalid GITHUB_TOKEN format")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError("invalid JSON constant")


def issue_state(body, repository_path, number, issue_id=None):
    try:
        document = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=invalid_constant,
        )
    except (ValueError, RecursionError):
        raise ObservationError("invalid GitHub response JSON") from None

    if not isinstance(document, dict) or "pull_request" in document:
        raise ObservationError("GitHub response is not an issue")
    repository = document.get("repository_url")
    if (not isinstance(repository, str) or not repository.isascii()
        or repository.lower() != f"https://{API_HOST}{repository_path}".lower()
        or type(document.get("number")) is not int or document["number"] != number):
        raise ObservationError("GitHub response identifies another resource")
    if issue_id is not None and (type(document.get("id")) is not int or document["id"] != issue_id):
        raise ObservationError("GitHub response lacks the pinned issue ID")

    state = document.get("state")
    labels = document.get("labels")
    if state not in ("open", "closed") or not isinstance(labels, list):
        raise ObservationError("GitHub response lacks issue state or labels")

    names = set()
    for label in labels:
        name = label.get("name") if isinstance(label, dict) else label
        if not isinstance(name, str) or not name or name in names:
            raise ObservationError("GitHub response contains invalid issue labels")
        try:
            name.encode("utf-8")
        except UnicodeError:
            raise ObservationError("GitHub response contains invalid issue labels") from None
        names.add(name)
    return {"exists": True, "state": state, "labels": sorted(names)}


def read_response_body(response):
    transfer_encoding = response.getheader("Transfer-Encoding", "").strip().lower()
    content_encoding = response.getheader("Content-Encoding", "").strip().lower()
    length = response.getheader("Content-Length")
    if transfer_encoding and (transfer_encoding != "chunked" or length is not None):
        raise ObservationError("invalid GitHub response framing")
    if content_encoding not in ("", "identity"):
        raise ObservationError("unsupported GitHub response encoding")

    expected = None
    if length is not None:
        length = length.strip()
        if re.fullmatch(r"[0-9]{1,20}", length) is None:
            raise ObservationError("invalid GitHub response length")
        expected = int(length)
        if expected > MAX_RESPONSE_BYTES:
            raise ObservationError("GitHub issue response exceeds the size limit")

    body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ObservationError("GitHub issue response exceeds the size limit")
    if expected is not None and len(body) != expected:
        # A bounded http.client read can return a valid JSON prefix at premature EOF.
        raise ObservationError("incomplete GitHub issue response")
    return body


def observe(resource, token=None, connection_factory=None):
    repository_path, number, issue_id = request_target(resource)
    headers = request_headers(token)
    if connection_factory is None:
        connection_factory = http.client.HTTPSConnection
    try:
        with closing(connection_factory(API_HOST, timeout=TIMEOUT_SECONDS)) as connection:
            connection.request("GET", f"{repository_path}/issues/{number}", headers=headers)
            with closing(connection.getresponse()) as response:
                if response.status != 200:
                    raise ObservationError(f"GitHub issue unavailable (HTTP {response.status})")
                body = read_response_body(response)
    except (OSError, http.client.HTTPException):
        raise ObservationError("GitHub issue request failed") from None
    return issue_state(body, repository_path, number, issue_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource", required=True, metavar=RESOURCE_FORMAT)
    args = parser.parse_args()
    try:
        state = observe(args.resource, os.environ.get("GITHUB_TOKEN"))
    except ObservationError as error:
        print(f"github-issue observer: {error}", file=sys.stderr)
        return 1
    print(json.dumps(state, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
