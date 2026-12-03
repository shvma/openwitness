ARG BASE_IMAGE=python:3.12-alpine@sha256:5789aa194f757888f41fa3d48e14b6feaa1b57c0af0b56fcb1372d6474d3bff0
FROM ${BASE_IMAGE} AS tool
ARG FIXTURE_MODE=baseline
ARG FIXTURE_SESSION
ARG FIXTURE_BLOCKED
ENV OW_TEST_FIXTURE_MODE=${FIXTURE_MODE} \
    OW_TEST_FIXTURE_BLOCKED=${FIXTURE_BLOCKED}
LABEL org.openwitness.fixture-session=${FIXTURE_SESSION}
COPY fixture.py /opt/openwitness-fixture.py
ENTRYPOINT ["/usr/local/bin/python3", "-Bu", "/opt/openwitness-fixture.py"]

FROM ${BASE_IMAGE} AS sink
ARG FIXTURE_SESSION
LABEL org.openwitness.fixture-session=${FIXTURE_SESSION}
COPY sink.py /app/peer.py
ENTRYPOINT ["/usr/local/bin/python3", "-Bu", "/app/peer.py"]

FROM ${BASE_IMAGE} AS acl-tool
ARG FIXTURE_SESSION
ARG FIXTURE_BLOCKED
ENV OW_TEST_FIXTURE_BLOCKED=${FIXTURE_BLOCKED}
LABEL org.openwitness.fixture-session=${FIXTURE_SESSION}
COPY acl_fixture.py /opt/openwitness-fixture.py
ENTRYPOINT ["/usr/local/bin/python3", "-Bu", "/opt/openwitness-fixture.py"]

FROM ${BASE_IMAGE} AS acl-sink
ARG FIXTURE_SESSION
LABEL org.openwitness.fixture-session=${FIXTURE_SESSION}
COPY acl_peer.py /app/peer.py
ENTRYPOINT ["/usr/local/bin/python3", "-Bu", "/app/peer.py"]
