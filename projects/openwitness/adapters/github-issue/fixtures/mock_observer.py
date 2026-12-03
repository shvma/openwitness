#!/usr/bin/env python3
"""Run the production observer CLI with an in-process fake HTTPS transport."""

import http.client
import json
import os
from pathlib import Path
import runpy
import socket


DOCUMENT = {
    "repository_url": "https://api.github.com/repos/example/tracker",
    "number": 12,
    "id": 6879012345,
    "state": "closed",
    "labels": [{"name": "reviewed"}],
}
BODY = json.dumps(DOCUMENT).encode()
DIFFERENT_ISSUE = json.dumps(DOCUMENT | {"id": 6879012346}).encode()


class Response:
    def __init__(self, status, body, expected_length):
        self.status = status
        self.body = body
        self.expected_length = expected_length

    def getheader(self, name, default=None):
        return str(self.expected_length) if name == "Content-Length" else default

    def read(self, limit):
        return self.body[:limit]

    def close(self):
        pass


class FakeHttpsConnection:
    def __init__(self, host, timeout):
        if host != "api.github.com" or timeout <= 0:
            raise ValueError("unexpected fixture host or timeout")

    def request(self, method, route, headers):
        if (method, route) != ("GET", "/repos/Example/Tracker/issues/12"):
            raise ValueError("unexpected fixture request")
        if "Authorization" in headers:
            raise ValueError("fixture credentials must be absent")

    def getresponse(self):
        status, body, expected_length = {
            "available": (200, BODY, len(BODY)),
            "missing": (404, BODY, len(BODY)),
            "truncated": (200, BODY, len(BODY) + 3),
            "different-issue": (200, DIFFERENT_ISSUE, len(DIFFERENT_ISSUE)),
        }[os.environ["OPENWITNESS_MOCK_GITHUB"]]
        return Response(status, body, expected_length)

    def close(self):
        pass


def deny_socket(*args, **kwargs):
    raise RuntimeError("network prohibited in the mock observer")


if __name__ == "__main__":
    socket.socket = deny_socket
    socket.create_connection = deny_socket
    http.client.HTTPSConnection = FakeHttpsConnection
    runpy.run_path(str(Path(__file__).resolve().parents[1] / "read_issue.py"), run_name="__main__")
