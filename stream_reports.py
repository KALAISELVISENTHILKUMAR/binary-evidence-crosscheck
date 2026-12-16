"""Watch stdin for local report updates and atomically replace a JSON snapshot."""
import argparse
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from crosscheck import build, digest, expect_keys, normalize_report, strict_object

LIMIT = 524288
MACHINES = {
    "advanced micro devices x86-64": "x86_64",
    "intel 80386": "x86",
    "aarch64": "arm64",
}
KINDS = {"EXEC": "executable", "REL": "object"}


def readelf_facts(text):
    """Read GNU readelf --file-header text, never an executable."""
    if not text.lstrip().startswith("ELF Header:"):
        raise ValueError("expected English GNU readelf --file-header text")
    values = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(Class|Data|Machine|Type):\s*(.*?)\s*$", line)
        if match:
            key, value = match.groups()
            if key in values:
                raise ValueError(f"duplicate readelf field {key}")
            values[key] = value
    if set(values) != {"Class", "Data", "Machine", "Type"} or values["Class"] not in {"ELF32", "ELF64"}:
        raise ValueError("incomplete or unsupported readelf header")
    byte_order = re.search(r"\b(little|big) endian\b", values["Data"])
    if not byte_order:
        raise ValueError("unsupported ELF byte order")
    facts = {"format": "ELF", "byte_order": byte_order.group(1)}
    machine = MACHINES.get(values["Machine"].lower())
    if machine:
        facts["architecture"] = machine
    # DYN can be a PIE executable or a shared library. Do not guess from a header.
    kind = KINDS.get(values["Type"].split(" ", 1)[0])
    if kind:
        facts["kind"] = kind
    return facts


def read_local(path):
    # Reject directories, devices and symlink endpoints; open nonblocking so
    # a file replaced with a FIFO cannot block the intake loop.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > LIMIT:
            raise ValueError("source must be a regular local report no larger than 512 KiB")
        raw = handle.read(LIMIT + 1)
        after = os.fstat(handle.fileno())
        if (len(raw) != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("source changed while it was read")
    return raw


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)


def portable_name(name):
    return isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)


def atomic_report(dest, data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=dest.parent,
                                     prefix=f".{dest.name}.", delete=False) as handle:
        tmp = Path(handle.name)
        try:
            json.dump(data, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)


def process_event(event, directory, require_source_pin=False):
    if not isinstance(event, dict):
        raise ValueError("expected a JSON event object")
    format_name = event.get("format")
    source = event.get("file")
    if not portable_name(source):
        raise ValueError("source must be a single filename inside the input folder")
    pin = event.get("source_sha256")
    if "source_sha256" in event and (not isinstance(pin, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", pin)):
        raise ValueError("source SHA-256 pin must be 64 hexadecimal characters")
    if require_source_pin and pin is None:
        raise ValueError("source SHA-256 pin required")
    unpinned_fields = {key: value for key, value in event.items() if key != "source_sha256"}
    if format_name == "normalized":
        expect_keys(unpinned_fields, ("format", "file"), "normalized event")
        if not source.endswith(".json"):
            raise ValueError("normalized reports require a .json filename")
    elif format_name == "gnu-readelf-header":
        expect_keys(unpinned_fields, ("format", "file", "sample", "subject_sha256"), "readelf event")
        if not source.endswith(".txt"):
            raise ValueError("readelf reports require a .txt filename")
    else:
        raise ValueError("unsupported event format")
    raw = read_local(directory / source)
    actual = sha256(raw).hexdigest()
    if pin is not None and not compare_digest(actual, pin.lower()):
        raise ValueError("source report SHA-256 does not match the trusted pin")
    if format_name == "normalized":
        report = normalize_report(parse(raw))
    else:
        report = normalize_report({
            "sample": event["sample"], "subject_sha256": event["subject_sha256"],
            "analyzer": "gnu-readelf-header", "family": "gnu-binutils",
            "facts": readelf_facts(raw.decode("utf-8")),
        })
    metadata = {"filename": source, "format": format_name, "raw_sha256": actual,
                "bytes": len(raw), "sample": report["sample"], "analyzer": report["analyzer"]}
    if pin is not None:
        metadata["matched_source_pin"] = pin.lower()
    return (report["sample"], report["analyzer"]), report, metadata


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--input-dir", type=Path, required=True)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--require-source-pin", action="store_true", help="Require a trusted raw report digest on each event")
    args = cli.parse_args()
    try:
        directory = args.input_dir.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError("input directory must already exist")
        output = args.output.parent.resolve(strict=True) / args.output.name
        if output == directory or directory in output.parents:
            raise ValueError("output must be outside the input directory")
    except (OSError, ValueError) as err:
        cli.exit(2, f"error: {err}\n")

    entries = {}
    while line := sys.stdin.buffer.readline(LIMIT + 1):
        try:
            if len(line) > LIMIT:
                if not line.endswith(b"\n"):
                    while tail := sys.stdin.buffer.readline(LIMIT + 1):
                        if tail.endswith(b"\n"):
                            break
                raise ValueError("stdin event exceeds the byte limit")
            key, report, metadata = process_event(parse(line), directory, args.require_source_pin)
            if key in entries and entries[key][0]["family"] != report["family"]:
                raise ValueError("an existing analyzer cannot change family")
            next_entries = {**entries, key: (report, metadata)}
            snapshot = build({"schema": 1, "reports": [row[0] for row in next_entries.values()]})
            snapshot["sources"] = [next_entries[k][1] for k in sorted(next_entries)]
            snapshot["snapshot_sha256"] = digest(snapshot)
            atomic_report(output, snapshot)
            entries = next_entries
            answer = {"accepted": True, "snapshot_sha256": snapshot["snapshot_sha256"], "reports": len(entries)}
        except (ValueError, OSError, RecursionError) as err:
            answer = {"accepted": False, "error": str(err)}
        print(json.dumps(answer, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
