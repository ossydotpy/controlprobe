from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

SCHEMA_VERSION = "1.0"


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"
    SKIP = "skip"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class EvidenceRecord:
    control_id: str
    title: str
    source: str
    status: Status
    expected: str
    observed: dict[str, Any]
    collected_at: str
    duration_ms: int
    remediation: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


CheckFn = Callable[[], tuple[bool, dict[str, Any]]]


def run_check(
    *,
    control_id: str,
    title: str,
    source: str,
    expected: str,
    remediation: str,
    check: CheckFn,
) -> EvidenceRecord:
    """Run one check and convert its result or exception into an evidence record."""
    started = time.perf_counter()
    collected_at = utc_now()
    error: str | None = None
    try:
        passed, observed = check()
        status = Status.PASS if passed else Status.FAIL
    except Exception as exc:  # A failed API call must not hide the other checks.
        status = Status.ERROR
        observed = {}
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    return EvidenceRecord(
        control_id=control_id,
        title=title,
        source=source,
        status=status,
        expected=expected,
        observed=observed,
        collected_at=collected_at,
        duration_ms=duration_ms,
        remediation=remediation,
        error=error,
    )
