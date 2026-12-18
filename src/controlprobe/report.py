from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .models import SCHEMA_VERSION, EvidenceRecord, Status, utc_now

STATUS_ORDER = [Status.PASS, Status.FAIL, Status.ERROR, Status.SKIP]


def summarize(records: Iterable[EvidenceRecord]) -> dict[str, int]:
    counts = Counter(record.status.value for record in records)
    summary = {status.value: counts.get(status.value, 0) for status in STATUS_ORDER}
    summary["total"] = sum(summary.values())
    return summary


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _compact_observed(record: EvidenceRecord) -> str:
    if record.status is Status.ERROR and record.error:
        return record.error
    text = json.dumps(record.observed, sort_keys=True, ensure_ascii=True)
    if len(text) > 220:
        return text[:217] + "..."
    return text


def render_markdown(records: list[EvidenceRecord], generated_at: str, sources: dict[str, Any]) -> str:
    summary = summarize(records)
    lines = [
        "# Control evidence report",
        "",
        f"Generated: {generated_at}",
        f"Tool: controlprobe {__version__}",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "| --- | --- |",
    ]
    for status in STATUS_ORDER:
        lines.append(f"| {status.value.upper()} | {summary[status.value]} |")
    lines.append(f"| TOTAL | {summary['total']} |")
    lines.append("")

    if sources:
        lines.extend(["## Sources", ""])
        for name, meta in sorted(sources.items()):
            lines.append(f"- {name}: {json.dumps(meta, sort_keys=True, ensure_ascii=True)}")
        lines.append("")

    lines.extend(
        [
            "## Checks",
            "",
            "| Control | Status | Source | Check | Observed |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for record in records:
        observed = _compact_observed(record).replace("|", "\\|")
        title = record.title.replace("|", "\\|")
        lines.append(
            f"| {record.control_id} | {record.status.value.upper()} | {record.source} | {title} | {observed} |"
        )
    lines.append("")

    failed = [r for r in records if r.status in (Status.FAIL, Status.ERROR)]
    if failed:
        lines.extend(["## Failed checks", ""])
        for record in failed:
            lines.append(f"### {record.control_id}: {record.title}")
            lines.append("")
            lines.append(f"- Source: {record.source}")
            lines.append(f"- Expected: {record.expected}")
            if record.remediation:
                lines.append(f"- Remediation: {record.remediation}")
            if record.status is Status.ERROR:
                lines.append(f"- Error: {record.error}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_bundle(
    records: list[EvidenceRecord],
    out_dir: str | Path,
    sources: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Write evidence.json, report.md and checksums.json into out_dir."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    generated_at = utc_now()
    source_meta = sources or {}
    summary = summarize(records)
    evidence = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at,
        "tool": {"name": "controlprobe", "version": __version__},
        "sources": source_meta,
        "summary": summary,
        "records": [record.to_dict() for record in records],
    }
    evidence_path = out_path / "evidence.json"
    report_path = out_path / "report.md"
    checksums_path = out_path / "checksums.json"

    evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    report_path.write_text(render_markdown(records, generated_at, source_meta), encoding="utf-8")

    files = {}
    for path in (evidence_path, report_path):
        files[path.name] = {
            "sha256": _sha256(path),
            "bytes": path.stat().st_size,
        }
    checksums = {
        "generated_at": generated_at,
        "algorithm": "sha256",
        "files": files,
    }
    checksums_path.write_text(json.dumps(checksums, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    return {
        "evidence": evidence_path,
        "report": report_path,
        "checksums": checksums_path,
    }
