import html
import json

from rich.console import Console
from rich.table import Table

from servcheck.models import Audit


def terminal(result: Audit, console: Console) -> None:
    console.print(f"servcheck · {result.target} · {result.origin}", markup=False)
    console.print(
        f"Coleta {result.run_id} | {result.started_at} | {result.duration_ms:.1f} ms", markup=False
    )
    table = Table("Verificação", "Resultado", "Severidade", "Evidência / orientação")
    colors = {
        "ok": "green",
        "finding": "red",
        "inconclusive": "yellow",
        "error": "red",
        "skipped": "dim",
    }
    from rich.text import Text

    for check in result.checks:
        table.add_row(
            Text(check.id),
            Text(check.status, style=colors[check.status]),
            Text(check.severity),
            Text(check.summary + ("\n" + check.recommendation if check.recommendation else "")),
        )
    console.print(table)
    console.print(" · ".join(f"{k}: {v}" for k, v in result.summary.items()), markup=False)
    console.print(
        "Conclusões limitadas ao escopo e à origem desta coleta; skipped não significa saudável.",
        markup=False,
    )


def render_html(result: Audit) -> str:
    esc = html.escape
    rows = []
    for c in result.checks:
        evidence = esc(json.dumps(c.evidence, ensure_ascii=False, indent=2))
        rows.append(
            f'<tr><th scope="row">{esc(c.id)}</th><td class="{c.status}">{esc(c.status)}</td><td>{esc(c.severity)}</td><td>{esc(c.summary)}<p>{esc(c.recommendation)}</p><details><summary>Evidência</summary><pre>{evidence}</pre></details></td></tr>'
        )
    cards = "".join(
        f'<div class="card"><strong>{count}</strong><span>{esc(status)}</span></div>'
        for status, count in result.summary.items()
    )
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>servcheck — {esc(result.target)}</title><style>
:root{{font:16px/1.55 system-ui,sans-serif;color:#14283b;background:#f2f5f8}}body{{max-width:1120px;margin:0 auto;padding:36px 24px}}h1{{font-size:2rem;margin-bottom:4px}}.eyebrow{{text-transform:uppercase;letter-spacing:.12em;color:#375874;font-size:.8rem}}.meta{{color:#365269;overflow-wrap:anywhere}}.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:28px 0}}.card{{background:white;border:1px solid #c9d5de;border-radius:10px;padding:14px 24px;min-width:95px}}.card strong{{display:block;font-size:1.7rem}}.card span{{color:#365269}}.scroll{{overflow:auto;background:white;border:1px solid #c9d5de;border-radius:10px}}table{{border-collapse:collapse;table-layout:fixed;width:100%}}th,td{{padding:14px;text-align:left;vertical-align:top;border-bottom:1px solid #d9e2ea;overflow-wrap:anywhere;word-break:break-word}}thead{{background:#e8eef4}}th[scope=row]{{font-weight:500;overflow-wrap:anywhere}}td p{{margin:8px 0;color:#365269}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.8rem}}summary{{cursor:pointer}}.finding,.error{{color:#a32620;font-weight:700}}.ok{{color:#146242}}.inconclusive{{color:#805100;font-weight:700}}.skipped{{color:#526375}}footer{{margin-top:24px;color:#365269}}@media(max-width:600px){{body{{padding:20px 12px}}th,td{{padding:10px}}}}@media print{{body{{background:white;padding:0}}details{{display:block}}.scroll{{overflow:visible}}}}
</style></head><body><header><div class="eyebrow">Diagnóstico de serviços web</div><h1>servcheck</h1><p class="meta">Alvo: <strong>{esc(result.target)}</strong><br>Origem: {esc(result.origin)}<br>Coleta: {esc(result.started_at)} · versão {esc(result.tool_version)}<br>ID: {esc(result.run_id)} · duração: {result.duration_ms:.1f} ms</p></header>
<section aria-label="Resumo" class="cards">{cards}</section><h2>Verificações</h2><div class="scroll"><table><thead><tr><th>Verificação</th><th>Resultado</th><th>Severidade</th><th>Detalhes</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>
<details><summary>Escopo da coleta</summary><pre>{esc(json.dumps(result.scope, ensure_ascii=False, indent=2))}</pre></details>
<footer>Conclusões restritas ao escopo e à origem registrados. Verificação não executada não significa serviço saudável. Este relatório não substitui a auditoria de referência.</footer></body></html>"""


def compare(before: Audit, after: Audit) -> dict:
    if (
        before.target != after.target
        or before.origin != after.origin
        or before.scope != after.scope
        or before.tool_version != after.tool_version
        or before.system != after.system
    ):
        raise ValueError(
            "Coletas não comparáveis: alvo, origem, sistema, versão e escopo devem coincidir"
        )
    if before.resolved_addresses != after.resolved_addresses:
        raise ValueError("Endereços mudaram entre coletas; revisar baseline")
    old = {c.id: c for c in before.checks}
    new = {c.id: c for c in after.checks}
    if old.keys() != new.keys():
        raise ValueError("Conjuntos de verificações diferentes")
    changes = []
    for key, c in new.items():
        previous = old[key]
        if (previous.status, previous.severity) != (c.status, c.severity):
            changes.append(
                {
                    "id": key,
                    "before": previous.status,
                    "after": c.status,
                    "before_severity": previous.severity,
                    "after_severity": c.severity,
                }
            )
    return {
        "schema_version": 1,
        "before_run": before.run_id,
        "after_run": after.run_id,
        "before_summary": before.summary,
        "after_summary": after.summary,
        "changes": changes,
        "incomplete": any(
            c.status in {"error", "inconclusive"} for c in [*before.checks, *after.checks]
        ),
    }
