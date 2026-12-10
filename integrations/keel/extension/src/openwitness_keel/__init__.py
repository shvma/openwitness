"""Keel extension for operator-pinned OpenWitness replay references."""

import argparse
import json
import sys

from .archive import (
    MAX_REFERENCES,
    SECTION_SCHEMA,
    SLUG,
    Refused,
    archive,
    assessment_date,
    matches,
    public_ref,
    references,
    replay,
    validate_assessment,
)


name = "openwitness"


def check(report, section):
    """Validate metadata and its archive/assessment binding during normal Keel saves."""
    try:
        _, entries = archive()
        references(section, report, entries)
    except Refused as exc:
        return [str(exc)]
    except (OSError, RuntimeError, TypeError, ValueError):
        return ["OpenWitness evidence reference validation failed"]
    return []


def find_reference(data, entries, ref_id, *, attach):
    from keel.schemas.report import Report

    report = Report.model_validate(data)
    if attach and report.status != "draft":
        raise Refused("OpenWitness evidence can only be attached to a draft assessment")
    entry = entries.get(ref_id)
    if entry is None:
        raise Refused("evidence reference is absent from the approved archive")
    validate_assessment(entry, report)
    section = report.extensions.get(name)
    existing = references(section, report, entries) if section is not None else {}
    if not attach and ref_id not in existing:
        raise Refused("evidence reference is not attached to this assessment")
    if attach and ref_id not in existing and len(existing) >= MAX_REFERENCES:
        raise Refused("this assessment already has the maximum number of evidence references")
    return entry, existing


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        super().error("invalid arguments (see --help)")


def main(argv):
    parser = Parser(prog="keel openwitness-evidence", description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("attach", "show"))
    parser.add_argument("--system-id", required=True, help="Keel assessment system ID")
    parser.add_argument("--date", required=True, help="Keel assessment date (YYYY-MM-DD)")
    parser.add_argument("--ref", required=True, help="Reference ID from the trusted archive")
    args = parser.parse_args(argv)
    if not (matches(SLUG, args.system_id) and assessment_date(args.date) and matches(SLUG, args.ref)):
        parser.error("invalid system ID, date or evidence reference")
    try:
        summary = run(args.action, args.system_id, args.date, args.ref)
    except Refused as exc:
        print(f"openwitness-evidence: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


def run(action, system_id, date, ref_id):
    from keel.errors import KeelError
    from keel.services import report_service
    from pydantic import ValidationError

    attaching = action == "attach"
    root, entries = archive()
    try:
        data = report_service.get_report(system_id, date)["report"]
        entry, existing = find_reference(data, entries, ref_id, attach=attaching)
        result = replay(root, entry)
        reference = public_ref(ref_id, entry)
        if attaching:
            # Re-read after replay so unrelated edits made while verification ran survive.
            data = report_service.get_report(system_id, date)["report"]
            _, existing = find_reference(data, entries, ref_id, attach=True)
            if ref_id not in existing:
                data["extensions"][name] = {
                    "schema": SECTION_SCHEMA, "references": [*existing.values(), reference],
                }
                report_service.save_report(system_id, date, data)
    except (KeelError, ValidationError, OSError) as exc:
        raise Refused("Keel could not read or save the requested assessment") from exc
    return {
        "schema": "openwitness.keel-replay-summary/v1",
        "system_id": system_id,
        "date": date,
        "reference": reference,
        "historical_status": result,
        "recorded_decision_matched": True,
    }


commands = {"openwitness-evidence": main}
