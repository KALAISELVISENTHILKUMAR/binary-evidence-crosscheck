# Binary Evidence Crosscheck

When two static-analysis reports disagree, copying the first tool's conclusion into an investigation report can make an assumption look like a fact. This offline CLI compares normalized metadata assertions, groups related reports so wrappers don't add votes, preserves contradictions, and verifies a reproducible evidence package against a separately supplied digest. Unlike a build-drift tool, this project never opens the binary itself.

## Setup and demo

Use Python 3.10+ from the repo root. No packages, binaries, accounts, or network are needed.

```sh
python3 crosscheck.py analyze reports.json > generated-evidence.json
python3 crosscheck.py verify reports.json generated-evidence.json --pin demo-pin.sha256
python3 -m unittest -v
```

Try `python3 crosscheck.py analyze reports.json --require-no-conflict` to emit the evidence but exit 1 on discrepancies. Verification and input failures exit 2. Successful verification exits 0; that means integrity, not agreement. The fixture is synthetic: the sample SHA-256 strings are labels, not hashes of supplied executables.

## What the demo proves

- **calc-demo:** two wrappers on one parser family count once. PE format is corroborated, but x86 versus x86_64 and executable versus library stay disputed.
- **text-demo:** aarch64 and arm64 normalize to the same assertion, independently corroborated. Byte order is only single-family evidence.
- **archive-demo:** claimed subject hashes differ, so the system refuses to pool the reports under the same name.

## Evidence design

Input schema 1 is a set of report rows with sample name, claimed subject hash, analyzer name, analyzer family, and optional facts from the supported vocabulary. The tool validates identities and rejects duplicate analyzers per sample, normalizes aliases, groups by sample, and ranks each field's candidates by independent family count. A family disagreeing with itself abstains and remains visible. The result records provenance and reasons; even a majority never resolves a contradiction automatically.

The digest covers normalized reports (each independently hashed), their assertion provenance, and analysis results. Its canonical serialization is sorted, compact ASCII JSON with no floats in records. Reading the source again and rebuilding the entire evidence prevents an altered report with an unchanged embedded hash from verifying. The included demo pin is for reproducibility only. For an independent integrity check, publish/store the pin separately under control of a trusted reviewer; a digest is not a signature.

## Limits

No actual PE/ELF parsing, execution, loading, external tool integration, or malware verdicts. Family independence and subject hashes are supplied assertions, not authenticated facts; correlated tools can still agree on a wrong answer. No claim of validating reality or recording original source bytes. The schema uses four metadata fields only.

AI-assisted portfolio reference with synthetic non-executable data and local CLI tests.

## Local live report mode (Linux)

`stream_reports.py` accepts report arrivals over stdin while running, then writes a new evidence snapshot by atomic rename after each accepted update. It reads report exports, not binaries. Use a dedicated input folder containing trusted, local report exports. The optional GNU readelf adapter accepts English `--file-header` output. An analyst supplies the subject SHA-256 from their trusted acquisition process; the adapter does not derive or validate the subject hash. To try the adapter with an existing authorized benign GNU readelf export, save just its header text as `incoming/header.txt`. Then:

```sh
python3 stream_reports.py --input-dir incoming --output live-evidence.json
```

Send one JSON object followed by a newline, replacing the demo digest with the known digest for your exported report:

```json
{"format":"gnu-readelf-header","file":"header.txt","sample":"my-report","subject_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

For a second independent report, save one normalized report object (an entry from the `reports.json` array, not the whole document) as `incoming/reviewer.json` using the same sample and subject digest. Enter `{"format":"normalized","file":"reviewer.json"}` on the next line. The program prints an acknowledgment per event. Repeat the same analyzer/sample event after editing its input to update the evidence, or close stdin to exit. Keep family IDs honest; the mode trusts declarations of independence.

The output must be outside the input folder. Valid events include raw report byte count and SHA-256 in addition to normalized evidence. `snapshot_sha256` covers the complete snapshot except that field; its existence is not external authentication. Malformed events leave the prior snapshot unchanged. Only paths to regular report files inside the given input directory are accepted, with no endpoint symlinks. The readelf adapter conservatively leaves `DYN` kind unset and only maps recognized machine labels. This is a local stream, not a deployed service, automatic folder watcher, restartable event store, or multiwriter service. The original batch analysis and verification commands are unchanged. Run tests with `python3 -m unittest -v`.

### Pin incoming reports without executing binaries

Start the live worker with `--require-source-pin` for pipelines that receive an upstream SHA-256 from an independently trusted report store. Include `"source_sha256":"<64 hex digits>"` in each normalized or readelf event. The worker checks those **raw report bytes** before parsing them, records the matched pin in the resulting snapshot, and keeps the previous snapshot on missing or mismatched pins. Without the startup flag, sending a pin is optional, but any supplied pin must match. This is independent of `subject_sha256`, which identifies the binary discussed by the report and is not verified by this tool. A matching pin does not establish the report's authorship, the truth of its conclusions, or who supplied the pin.
