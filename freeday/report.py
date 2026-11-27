"""Filing-ready report generator.

Emits one Markdown report per VERIFIED finding, in the house format the
receiving teams accept: summary, impact, reproduction (PoC), evidence,
and a fix suggestion. Leads are never rendered into reports — a lead
without a human PoC is not a finding.
"""
from __future__ import annotations

from pathlib import Path

from .store import Store

TEMPLATE = """# {title}

- Program: {program}
- Severity (claimed): {severity}
- Asset: {asset}
- Status: verified (human PoC attached below)

## Summary
{detail}

## Impact
_Describe the concrete loss class: whose funds / data / access, and how much._

## Reproduction (PoC)
_Executable steps or harness, run against the target's own code where possible.
State prerequisites and limits honestly._

## Evidence
{evidence}

## Suggested fix
_The smallest change that closes the hole, in the maintainers' own idiom._
"""


def generate(store: Store, program: str, outdir: Path) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    assets = {a["id"]: a for a in store.assets()}
    written: list[Path] = []
    for f in store.findings(status="verified"):
        asset = assets.get(f.get("asset_id") or 0, {}).get("value", "-")
        body = TEMPLATE.format(
            title=f["title"], program=program, severity=f["severity"],
            asset=asset, detail=f.get("detail") or "", evidence=f.get("evidence") or "-",
        )
        path = outdir / f"finding-{f['id']}.md"
        path.write_text(body, encoding="utf-8")
        written.append(path)
    return written
