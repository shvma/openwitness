"""Read operator-pinned archive references and independently replay one decision."""

import datetime
from collections import Counter
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import unicodedata


ARCHIVE_SCHEMA = "openwitness.keel-archive/v1"
SECTION_SCHEMA = "openwitness.keel-evidence-refs/v1"
REPLAY_SCHEMA = "openwitness.release-policy-replay/v1"
MAX_REFERENCES = 64
MAX_INDEX_BYTES = 64 * 1024
MAX_JSON_BYTES = 1024 * 1024

SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,95}")
FINDING = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
ROOT_CAUSE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
SHA256 = re.compile(r"[0-9a-f]{64}")
FILES = ("contract", "policy", "requirements", "attestation", "recorded_decision")
DIGESTS = ("artifact_sha256", "scenario_sha256", "historical_policy_sha256", "attestation_sha256")
REF_FIELDS = {"finding_id", "finding_root_cause", *DIGESTS, "evaluated_at"}
ENTRY_FIELDS = {"system_id", "date", "subject", *REF_FIELDS, *FILES}


class Refused(ValueError):
    """A safe, fixed error message for the operator or report validator."""


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def assessment_date(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is None:
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def valid_subject(value):
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    try:
        return len(value.encode("utf-8")) <= 512 and all(
            unicodedata.category(character) != "Cc" for character in value
        )
    except UnicodeEncodeError:
        return False


def exact_fields(document, fields):
    return isinstance(document, dict) and document.keys() == fields


def unique_mapping(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def no_constant(_value):
    raise ValueError("nonfinite JSON value")


def read_file(path, limit, error):
    try:
        # O_NONBLOCK prevents waiting on a misconfigured FIFO, even before fstat.
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        if path.is_symlink():
            raise Refused(error)
        with os.fdopen(os.open(path, flags), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise Refused(error)
            data = source.read(limit + 1)
    except OSError as exc:
        raise Refused(error) from exc
    if not data or len(data) > limit:
        raise Refused(error)
    return data


def decode_json(data, error):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_mapping, parse_constant=no_constant)
    except (ValueError, RecursionError) as exc:
        raise Refused(error) from exc


def relative_path(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._/-]{1,512}", value) is None:
        return False
    path = PurePosixPath(value)
    return bool(path.parts) and not path.is_absolute() and ".." not in path.parts and str(path) == value


def valid_ref(reference):
    return (
        exact_fields(reference, {"ref", *REF_FIELDS})
        and matches(SLUG, reference["ref"])
        and (reference["finding_id"] is None or matches(FINDING, reference["finding_id"]))
        and (
            reference["finding_root_cause"] is None
            or (
                reference["finding_id"] is not None
                and matches(ROOT_CAUSE, reference["finding_root_cause"])
                and len(reference["finding_root_cause"]) <= 128
            )
        )
        and all(matches(SHA256, reference[key]) for key in DIGESTS)
        and type(reference["evaluated_at"]) is int
        and 0 < reference["evaluated_at"] < 2**64
    )


def public_ref(reference_id, entry):
    return {"ref": reference_id, **{key: entry[key] for key in sorted(REF_FIELDS)}}


def finding_counts(report):
    return Counter((finding.id, finding.root_cause) for finding in report.findings)


def archive():
    setting = os.environ.get("OPENWITNESS_ASSESS_ARCHIVE", os.environ.get("OPENWITNESS_KEEL_ARCHIVE", ""))
    path = Path(setting)
    if not path.is_absolute():
        raise Refused("set OPENWITNESS_ASSESS_ARCHIVE to the approved absolute archive manifest path")
    invalid = "invalid OpenWitness archive manifest"
    document = decode_json(read_file(path, MAX_INDEX_BYTES, invalid), invalid)
    if not exact_fields(document, {"schema", "references"}) or document["schema"] != ARCHIVE_SCHEMA:
        raise Refused(invalid)
    entries = document["references"]
    if not isinstance(entries, dict) or not 1 <= len(entries) <= MAX_REFERENCES:
        raise Refused(invalid)
    for reference_id, entry in entries.items():
        if not (
            exact_fields(entry, ENTRY_FIELDS)
            and valid_ref(public_ref(reference_id, entry))
            and matches(SLUG, entry["system_id"])
            and assessment_date(entry["date"])
            and valid_subject(entry["subject"])
            and all(relative_path(entry[key]) for key in FILES)
        ):
            raise Refused("invalid evidence reference in the approved archive manifest")
    return path.parent.resolve(), entries


def references(section, report, entries):
    if not exact_fields(section, {"schema", "references"}) or section["schema"] != SECTION_SCHEMA:
        raise Refused("invalid evidence reference section")
    items = section["references"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_REFERENCES:
        raise Refused("invalid evidence reference list")
    found = {}
    findings = finding_counts(report)
    for reference in items:
        if not valid_ref(reference) or reference["ref"] in found:
            raise Refused("invalid or duplicate evidence reference")
        ref_id = reference["ref"]
        entry = entries.get(ref_id)
        if not entry or public_ref(ref_id, entry) != reference:
            raise Refused("evidence reference does not match the approved archive")
        validate_assessment(entry, report, findings)
        found[ref_id] = reference
    return found


def validate_assessment(entry, report, findings=None):
    if (entry["system_id"], entry["date"]) != (report.system_id, report.date):
        raise Refused("evidence reference is pinned to another assessment")
    if (finding_id := entry["finding_id"]) is not None:
        counts = findings if findings is not None else finding_counts(report)
        count = counts[finding_id, entry["finding_root_cause"]]
        if count == 0:
            raise Refused("evidence reference names a missing assessment finding")
        if count != 1:
            raise Refused("evidence reference names an ambiguous assessment finding")


def archive_file(root, relative):
    path = root
    for part in PurePosixPath(relative).parts:
        path /= part
        if path.is_symlink():
            raise Refused("archive files must be regular files inside the archive directory")
    if not path.is_file():
        raise Refused("archive files must be regular files inside the archive directory")
    return path


def replay(root, entry):
    binary = Path(os.environ.get("OPENWITNESS_BIN", ""))
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        raise Refused("set OPENWITNESS_BIN to an approved absolute OpenWitness executable path")
    files = {key: archive_file(root, entry[key]) for key in FILES}
    invalid_requirements = "archived requirements do not match the approved scenario"
    raw_requirements = read_file(files["requirements"], MAX_JSON_BYTES, invalid_requirements)
    requirements = decode_json(raw_requirements, invalid_requirements)
    if (
        not isinstance(requirements, dict)
        or requirements.get("schema") != "openwitness.requirements/v1"
        or requirements.get("scenario_sha256") != entry["scenario_sha256"]
    ):
        raise Refused(invalid_requirements)
    with tempfile.TemporaryDirectory(prefix="ow-keel-replay-") as directory:
        snapshot = Path(directory) / "requirements.json"
        snapshot.write_bytes(raw_requirements)
        output = Path(directory) / "replay.json"
        files["requirements"] = snapshot
        args = [str(binary), "replay", "evaluate"]
        for key in FILES:
            args.extend(("--" + key.replace("_", "-"), str(files[key])))
        args.extend((
            "--subject=" + entry["subject"],
            "--artifact-sha256", entry["artifact_sha256"],
            "--historical-policy-sha256", entry["historical_policy_sha256"],
            "--attestation-sha256", entry["attestation_sha256"],
            "--evaluated-at", str(entry["evaluated_at"]),
            "--output", str(output),
        ))
        try:
            result = subprocess.run(
                args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15, check=False, env={}, cwd=directory,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused("OpenWitness replay could not complete") from exc
        if result.returncode:
            raise Refused("OpenWitness replay rejected the pinned archive or recorded decision")
        invalid = "OpenWitness replay returned an invalid result"
        value = decode_json(read_file(output, MAX_JSON_BYTES, invalid), invalid)
        return replay_status(value, entry, invalid)


def replay_status(value, entry, invalid):
    historical = value.get("historical") if isinstance(value, dict) else None
    decision = historical.get("decision") if isinstance(historical, dict) else None
    if not (
        isinstance(decision, dict)
        and value.get("schema") == REPLAY_SCHEMA
        and value.get("recorded_decision_matched") is True
        and type(value.get("evaluated_at")) is int
        and value["evaluated_at"] == entry["evaluated_at"]
        and value.get("attestation_sha256") == entry["attestation_sha256"]
        and historical.get("policy_sha256") == entry["historical_policy_sha256"]
        and decision.get("schema") == "openwitness.admission-decision/v1"
        and decision.get("subject") == {"name": entry["subject"], "sha256": entry["artifact_sha256"]}
        and decision.get("status") in ("allow", "deny", "review")
    ):
        raise Refused(invalid)
    return decision["status"]
