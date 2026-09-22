import csv
from pathlib import Path

from servcheck.models import Audit


def evaluate(reference: Path, observation: Audit) -> dict:
    with reference.open(encoding="utf-8", newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != ["check_id", "expected"]:
            raise ValueError("Referência deve ter colunas check_id,expected")
        rows = list(reader)
    if not rows or any(
        not row["check_id"] or row["expected"] not in {"ok", "finding"} for row in rows
    ):
        raise ValueError("Referência vazia ou rótulo diferente de ok/finding")
    if len({row["check_id"] for row in rows}) != len(rows):
        raise ValueError("Referência contém checks duplicados")
    observed = {check.id: check.status for check in observation.checks}
    counts = dict.fromkeys(["tp", "fp", "tn", "fn"], 0)
    unclassified = []
    for row in rows:
        actual = observed.get(row["check_id"])
        if actual not in {"ok", "finding"}:
            unclassified.append(
                {
                    "check_id": row["check_id"],
                    "expected": row["expected"],
                    "observed": actual or "missing",
                }
            )
            continue
        key = (
            "tp"
            if row["expected"] == actual == "finding"
            else "tn"
            if row["expected"] == actual == "ok"
            else "fp"
            if actual == "finding"
            else "fn"
        )
        counts[key] += 1
    classified = sum(counts.values())
    return {
        "schema_version": 1,
        "run_id": observation.run_id,
        "reference_total": len(rows),
        "classified": classified,
        "coverage": classified / len(rows),
        "unclassified": unclassified,
        **counts,
        "precision": counts["tp"] / (counts["tp"] + counts["fp"])
        if counts["tp"] + counts["fp"]
        else None,
        "recall": counts["tp"] / (counts["tp"] + counts["fn"])
        if counts["tp"] + counts["fn"]
        else None,
        "metrics_scope": "classified_reference_checks_only",
        "note": "Métricas descritivas; não provam equivalência estatística. Inconclusivos e ausentes ficam fora das razões e são expostos na cobertura.",
    }
