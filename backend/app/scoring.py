"""Оценка безопасности скана (0–100).

Расчёт детерминированный и начинается со 100 баллов.
Для каждого уровня критичности считается эффективное число находок n —
сумма коэффициентов их статусов:
    confirmed = 1, potential = 0.5, likely false positive = 0.25,
    false-positive / fixed / resolved = 0 (не учитываются).

Штраф уровня = limit * (1 - (1 - weight / limit) ** n).
Первая подтверждённая находка снимает ровно weight баллов, каждая следующая —
меньше; суммарный штраф уровня никогда не превышает limit.

    Critical       weight 61   limit 90
    High           weight 22   limit 55
    Medium         weight  8   limit 30
    Low            weight  2   limit 10
    Informational  weight  0   limit  0

Оценка = округление(100 - сумма штрафов), в диапазоне 0–100.
Любая учитываемая Critical (в том числе потенциальная) ограничивает оценку
до 39 (F); любая учитываемая High — до 69 (D).
Буквы: A >= 90, B >= 80, C >= 70, D >= 55, E >= 40, F < 40.
"""
from __future__ import annotations

import math

LEVELS = {
    "Critical": (61.0, 90.0),
    "High": (22.0, 55.0),
    "Medium": (8.0, 30.0),
    "Low": (2.0, 10.0),
    "Informational": (0.0, 0.0),
}

GRADE_COLORS = {
    "A": "#2dd4bf",
    "B": "#84cc16",
    "C": "#eab308",
    "D": "#f59e0b",
    "E": "#f97316",
    "F": "#ef4444",
}


def normalize_status(status: str | None) -> str:
    return (status or "potential").strip().lower().replace("_", "-")


def status_factor(status: str | None) -> float:
    s = normalize_status(status)
    if s in ("false-positive", "fixed", "resolved"):
        return 0.0
    if s == "confirmed":
        return 1.0
    if s == "likely false positive":
        return 0.25
    # potential and any unknown status are treated as potential
    return 0.5


def grade_for(score: int) -> str:
    for minimum, grade in ((90, "A"), (80, "B"), (70, "C"), (55, "D"), (40, "E")):
        if score >= minimum:
            return grade
    return "F"


def host_of(url: str | None) -> str:
    u = url or ""
    if "://" in u:
        parts = u.split("/")
        return parts[2].lower() if len(parts) > 2 else u.lower()
    return u.lower()


def calculate_score(findings: list[dict]) -> dict:
    groups = {
        sev: {"severity": sev, "confirmed": 0, "potential": 0, "count": 0, "effective": 0.0}
        for sev in LEVELS
    }
    ignored = 0
    for f in findings:
        factor = status_factor(f.get("status"))
        if factor == 0:
            ignored += 1
            continue
        sev = f.get("severity") or "Informational"
        if sev not in groups:
            sev = {"info": "Informational"}.get(str(sev).lower(), str(sev).capitalize())
        if sev not in groups:
            sev = "Low"
        g = groups[sev]
        g["count"] += 1
        g["effective"] += factor
        if factor == 1:
            g["confirmed"] += 1
        else:
            g["potential"] += 1

    total = 0.0
    breakdown = []
    for sev, (weight, limit) in LEVELS.items():
        g = groups[sev]
        if not g["count"]:
            continue
        penalty = limit * (1 - (1 - weight / limit) ** g["effective"]) if limit else 0.0
        total += penalty
        breakdown.append({**g, "penalty": round(penalty, 2)})

    base = max(0, min(100, math.floor(100 - total + 0.5)))
    score = base
    cap = None
    cap_reason = None
    if groups["Critical"]["count"]:
        cap, cap_reason = 39, "Critical"
    elif groups["High"]["count"]:
        cap, cap_reason = 69, "High"
    if cap is not None:
        score = min(score, cap)
    return {
        "score": score,
        "grade": grade_for(score),
        "base_score": base,
        "total_penalty": round(total, 2),
        "cap": cap,
        "cap_reason": cap_reason,
        "capped": score < base,
        "ignored": ignored,
        "breakdown": breakdown,
    }


def report_score(scan: dict, findings: list[dict]) -> dict | None:
    """Return the stored score for a completed scan; incomplete scans have none."""
    if scan.get("status") != "done":
        return None
    result = calculate_score(findings)
    if scan.get("score") is not None and scan.get("grade"):
        result["score"] = scan["score"]
        result["grade"] = scan["grade"]
    return result
