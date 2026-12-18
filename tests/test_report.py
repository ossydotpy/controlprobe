from __future__ import annotations

import hashlib
import json

from controlprobe.models import Status, run_check, utc_now
from controlprobe.report import summarize, write_bundle


def make_records():
    return [
        run_check(
            control_id="TEST-001",
            title="Passing check",
            source="github:example/repo",
            expected="Nothing breaks",
            remediation="None",
            check=lambda: (True, {"protected": True}),
        ),
        run_check(
            control_id="TEST-002",
            title="Failing check",
            source="github:example/repo",
            expected="Something true",
            remediation="Fix the setting",
            check=lambda: (False, {"protected": False}),
        ),
        run_check(
            control_id="TEST-003",
            title="Erroring check",
            source="aws",
            expected="Collector works",
            remediation="Check credentials",
            check=lambda: (_ for _ in ()).throw(RuntimeError("api unavailable")),
        ),
    ]


def test_summarize_counts_all_statuses():
    summary = summarize(make_records())
    assert summary == {"pass": 1, "fail": 1, "error": 1, "skip": 0, "total": 3}


def test_write_bundle_writes_evidence_report_and_checksums(tmp_path):
    records = make_records()
    out = tmp_path / "evidence"
    paths = write_bundle(
        records,
        out,
        {"github:example/repo": {"branch": "main", "collected_at": utc_now()}},
    )
    search_results = {key: path.exists() for key, path in paths.items()}
    assert all(search_results.values())
    for path in paths.values():
        assert path.parent == out

    evidence = json.loads(paths["evidence"].read_text(encoding="utf-8"))
    assert evidence["schema_version"] == "1.0"
    assert evidence["summary"] == {"pass": 1, "fail": 1, "error": 1, "skip": 0, "total": 3}
    assert [record["control_id"] for record in evidence["records"]] == ["TEST-001", "TEST-002", "TEST-003"]
    assert evidence["records"][2]["status"] == "error"
    assert "api unavailable" in evidence["records"][2]["error"]
    assert evidence["sources"]["github:example/repo"]["branch"] == "main"

    report = paths["report"].read_text(encoding="utf-8")
    assert "TEST-001" in report
    assert "TEST-002" in report
    assert "TEST-003" in report
    assert "## Failed checks" in report
    assert "Fix the setting" in report
    report.encode("ascii")

    checksums = json.loads(paths["checksums"].read_text(encoding="utf-8"))
    assert checksums["algorithm"] == "sha256"
    for name in ("evidence.json", "report.md"):
        expected = hashlib.sha256((out / name).read_bytes()).hexdigest()
        assert checksums["files"][name]["sha256"] == expected
        assert checksums["files"][name]["bytes"] == (out / name).stat().st_size


def test_all_statuses_serialize_to_plain_strings():
    records = make_records()
    assert {record.status for record in records} == {Status.PASS, Status.FAIL, Status.ERROR}
    assert all(isinstance(record.to_dict()["status"], str) for record in records)
