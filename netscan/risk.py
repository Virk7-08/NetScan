"""Risk scoring.

Per finding (0-10):
    adjusted = base CVSS-style score
               + 1.0 when public exploit code exists (capped at 10)
               x 1.0 / 0.85 / 0.5 for confidence high / medium / low
               (low = version-only match on a vendor-packaged build, may already be patched)

Per host (0-100): noisy-OR over findings, so one critical issue dominates but many smaller
ones still add up, and the result can never exceed 100:

    host = 100 * (1 - prod(1 - 0.9 * (adjusted_i / 10) ** 2))

Ratings: >=80 critical, >=60 high, >=35 medium, >=10 low, otherwise minimal.
"""
from __future__ import annotations

from .models import Finding, HostResult

CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.85, "low": 0.5}
EXPLOIT_BONUS = 1.0
RATINGS = [(80, "critical"), (60, "high"), (35, "medium"), (10, "low")]


def adjust(f: Finding) -> float:
    base = f.score + (EXPLOIT_BONUS if f.exploit_public and f.score > 0 else 0.0)
    return round(min(10.0, base) * CONFIDENCE_FACTOR.get(f.confidence, 0.85), 1)


def host_score(findings: list[Finding]) -> int:
    safe = 1.0
    for f in findings:
        a = f.adjusted if f.adjusted is not None else adjust(f)
        safe *= 1.0 - 0.9 * (a / 10.0) ** 2
    return round(100 * (1.0 - safe))


def rating(score: int) -> str:
    return next((name for floor, name in RATINGS if score >= floor), "minimal")


def effective(f: Finding) -> float:
    """Score used for display / ordering: the adjusted score when risk scoring ran, else the base score."""
    return f.adjusted if f.adjusted is not None else f.score


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Same id on the same port: keep the stronger (offline entry wins over an NVD duplicate)."""
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.id, f.port, f.proto)
        cur = best.get(key)
        if cur is None or effective(f) > effective(cur):
            best[key] = f
    return list(best.values())


def score_host(host: HostResult) -> None:
    for f in host.findings:
        f.adjusted = adjust(f)
    host.findings = sorted(dedupe(host.findings), key=lambda f: (-effective(f), f.port or 0, f.id))
    host.risk_score = host_score(host.findings)
    host.risk_rating = rating(host.risk_score)


def finalize(host: HostResult, scoring: bool) -> None:
    """Order findings; compute adjusted scores and the host risk only when --risk was requested."""
    if scoring:
        score_host(host)
        return
    host.findings = sorted(dedupe(host.findings), key=lambda f: (-f.score, f.port or 0, f.id))
    host.risk_score, host.risk_rating = 0, "none"
