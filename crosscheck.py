"""Offline normalization and corroboration of fictional analyzer reports."""
import argparse
from collections import defaultdict
from hashlib import sha256
from hmac import compare_digest
import json
from pathlib import Path
import re

DIGEST = re.compile(r"[a-f0-9]{64}")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}")
FIELDS = {
    "format": lambda v: v.upper() if v.upper() in {"ELF", "PE"} else invalid(v),
    "architecture": lambda v: {
        "amd64": "x86_64", "x64": "x86_64", "x86-64": "x86_64",
        "x86_64": "x86_64", "aarch64": "arm64", "arm64": "arm64",
        "i386": "x86", "x86": "x86",
    }[v.lower()],
    "byte_order": lambda v: {"little": "little", "big": "big"}[v.lower()],
    "kind": lambda v: {
        "application": "executable", "executable": "executable",
        "shared": "library", "library": "library", "object": "object",
    }[v.lower()],
}


def invalid(value):
    raise ValueError(f"unsupported format: {value!r}")


def strict_object(entries):
    result = {}
    for key, value in entries:
        if key in result:
            raise ValueError(f"repeated JSON key: {key}")
        result[key] = value
    return result


def load_reports(path, limit=524288):
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("JSON input exceeds the allowed byte count")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)


def digest(value):
    return sha256(canonical(value)).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def check_identifier(value, label):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def expect_keys(record, keys, label):
    if not isinstance(record, dict) or set(record) != set(keys):
        raise ValueError(f"invalid {label} keys; expected {', '.join(keys)}")


def normalize_report(report):
    expect_keys(report, ("sample", "subject_sha256", "analyzer", "family", "facts"), "report")
    sample = check_identifier(report["sample"], "sample")
    analyzer = check_identifier(report["analyzer"], "analyzer")
    family = check_identifier(report["family"], "family")
    subject = report["subject_sha256"]
    if not isinstance(subject, str) or not DIGEST.fullmatch(subject):
        raise ValueError("expected lowercase 64-character subject SHA-256")
    raw_facts = report["facts"]
    if not isinstance(raw_facts, dict) or not set(raw_facts) <= FIELDS.keys():
        raise ValueError("unsupported facts schema")
    facts = {}
    for field, value in raw_facts.items():
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError(f"invalid {field} value")
        try:
            facts[field] = FIELDS[field](value.strip())
        except KeyError as error:
            raise ValueError(f"unsupported {field}: {value!r}") from error
    return dict(sample=sample, subject_sha256=subject, analyzer=analyzer,
                family=family, facts=facts)


def evaluate_field(reports, field):
    families = defaultdict(set)
    candidates = defaultdict(list)
    for report in reports:
        if field in report["facts"]:
            value = report["facts"][field]
            families[report["family"]].add(value)
            candidates[value].append({"analyzer": report["analyzer"], "family": report["family"]})
    conflicting_families = sorted(f for f, values in families.items() if len(values) > 1)
    options = []
    for value, sources in candidates.items():
        votes = sorted(f for f, values in families.items() if values == {value})
        options.append({"value": value, "independent_votes": len(votes), "voting_families": votes,
                        "sources": sorted(sources, key=lambda s: s["analyzer"])})
    options.sort(key=lambda c: (-c["independent_votes"], c["value"]))
    winner = None
    if not options:
        confidence, reason = "unknown", "No analyzer reported this field."
    elif len(options) > 1:
        confidence, reason = "disputed", "Conflicting assertions require manual review; ranked votes are not a verdict."
    elif options[0]["independent_votes"] == 1:
        confidence, reason = "limited", "Only one analyzer family supports this assertion."
        winner = options[0]["value"]
    else:
        confidence, reason = "corroborated", "At least two declared analyzer families independently agree."
        winner = options[0]["value"]
    return {"field": field, "confidence": confidence, "reason": reason, "assertion": winner,
            "candidates": options, "conflicting_families": conflicting_families}


def build(data):
    expect_keys(data, ("schema", "reports"), "document")
    if type(data["schema"]) is not int or data["schema"] != 1:
        raise ValueError("expected report schema 1")
    if not isinstance(data["reports"], list) or not 1 <= len(data["reports"]) <= 1000:
        raise ValueError("report count must be 1–1000")
    reports = sorted(map(normalize_report, data["reports"]), key=lambda r: (r["sample"], r["analyzer"]))
    groups, known_families, seen = defaultdict(list), {}, set()
    for report in reports:
        sample, analyzer, family = (report[k] for k in ("sample", "analyzer", "family"))
        if (sample, analyzer) in seen:
            raise ValueError(f"duplicate analyzer for {sample}: {analyzer}")
        if known_families.setdefault(analyzer, family) != family:
            raise ValueError(f"inconsistent family for analyzer {analyzer}")
        seen.add((sample, analyzer))
        groups[sample].append(report)
    samples = []
    for name, group in groups.items():
        subjects = sorted({r["subject_sha256"] for r in group})
        # Do not compare assertions across mismatched claimed subject identities.
        fields = [evaluate_field(group, field) for field in sorted(FIELDS)] if len(subjects) == 1 else []
        status = ("identity-conflict" if len(subjects) != 1 else
                  "contains-disputes" if any(f["confidence"] == "disputed" for f in fields) else
                  "no-reported-conflict")
        samples.append({"sample": name, "status": status, "subject_claims": subjects, "fields": fields})
    evidence = {"schema": 1, "reports": [{"normalized": r, "sha256": digest(r)} for r in reports], "samples": samples}
    return {"evidence": evidence, "sha256": digest(evidence)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="action", required=True)
    analyze = modes.add_parser("analyze")
    analyze.add_argument("reports", type=Path)
    analyze.add_argument("--require-no-conflict", action="store_true")
    verify = modes.add_parser("verify")
    verify.add_argument("reports", type=Path)
    verify.add_argument("supplied_evidence", type=Path)
    verify.add_argument("--pin", type=Path, required=True)
    args = parser.parse_args()
    try:
        expected = build(load_reports(args.reports))
        if args.action == "analyze":
            print(json.dumps(expected, sort_keys=True, indent=2))
            return int(args.require_no_conflict and any(
                s["status"] != "no-reported-conflict" for s in expected["evidence"]["samples"]
            ))
        with args.pin.open("rb") as pin_file:
            pin = pin_file.read(80).decode("ascii").strip()
        if not DIGEST.fullmatch(pin) or not compare_digest(pin, expected["sha256"]):
            raise ValueError("evidence does not match the external pin")
        supplied = load_reports(args.supplied_evidence, limit=4194304)
        if canonical(supplied) != canonical(expected):
            raise ValueError("evidence differs from regenerated report")
        print(json.dumps({"verified": True, "sha256": pin}, sort_keys=True))
        return 0
    except (ValueError, OSError, RecursionError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
