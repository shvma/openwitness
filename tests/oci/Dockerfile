ARG BASE_IMAGE=python:3.12-alpine@sha256:5789aa194f757888f41fa3d48e14b6feaa1b57c0af0b56fcb1372d6474d3bff0
FROM ${BASE_IMAGE} AS fixture

ARG FIXTURE_MODE=baseline
ARG FIXTURE_SESSION
ENV OW_TEST_FIXTURE_MODE=${FIXTURE_MODE}
LABEL org.openwitness.fixture-session=${FIXTURE_SESSION}
COPY fixture.py /opt/openwitness-fixture.py
ENTRYPOINT ["/usr/local/bin/python3", "-Bu", "/opt/openwitness-fixture.py"]

FROM fixture AS volume-fixture
VOLUME ["/unapproved-volume"]
