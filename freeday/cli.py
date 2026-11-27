"""Command line entry.

  freeday scan <target> --scope scope.json [--approve-active] [--db path]
                     [--playbook idor,ssrf]     (v0.2 playbooks)
  freeday playbooks                            (v0.2: list playbooks)
  freeday findings [--db path] [--status lead|verified|killed|filed]
  freeday verify <finding-id> | kill <finding-id>     (human PoC decision)
  freeday report --scope scope.json [--db path] [--out reports/]
  freeday serve [--db path] [--port 8899] [--key TOKEN]
"""
from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from .gate import Gate
from .planner import Runner
from .playbooks import load_playbooks
from .report import generate
from .scope import Scope
from .store import Store

BASE = Path.home() / "workspace" / "freeday-the-faunder-v2"
DEFAULT_DB = BASE / "data" / "freeday.db"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="freeday", description="Freeday The Faunder — bug-bounty workbench")
    ap.add_argument("--db", default=str(DEFAULT_DB))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan")
    p.add_argument("target")
    p.add_argument("--scope", required=True)
    p.add_argument("--approve-active", action="store_true",
                   help="operator's explicit word: run gated active steps without prompting")
    p.add_argument("--workers", type=int, default=3)
    p.add_argument("--playbook", default="",
                   help="comma-separated playbook ids to run after the base pipeline (see: playbooks)")

    sub.add_parser("playbooks")

    p = sub.add_parser("findings")
    p.add_argument("--status")

    p = sub.add_parser("verify"); p.add_argument("id", type=int)
    p = sub.add_parser("kill"); p.add_argument("id", type=int)

    p = sub.add_parser("report")
    p.add_argument("--scope", required=True)
    p.add_argument("--out", default=str(BASE / "reports"))

    p = sub.add_parser("serve")
    p.add_argument("--port", type=int, default=8899)
    p.add_argument("--key", default="")

    args = ap.parse_args(argv)
    Path(args.db).parent.mkdir(parents=True, exist_ok=True)
    store = Store(args.db)

    if args.cmd == "playbooks":
        for pb in load_playbooks().values():
            kind = "manual-only" if pb.manual_only else f"{len(pb.steps)} steps"
            print(f"{pb.id:<14} [{pb.bug_class}] {pb.name} — {kind} (from {pb.source_skill})")
        return 0
    if args.cmd == "scan":
        scope = Scope.load(args.scope)
        gate = Gate(mode="auto" if args.approve_active else "interactive",
                    approve_active=args.approve_active,
                    audit_path=BASE / "data" / "gate-audit.log")
        pb_ids = [s.strip() for s in args.playbook.split(",") if s.strip()]
        books = load_playbooks()
        unknown = [pid for pid in pb_ids if pid not in books]
        if unknown:
            print(f"unknown playbook id(s): {', '.join(unknown)} — run `playbooks` to list")
            return 2
        run_id = Runner(scope, store, gate, BASE / "data", workers=args.workers).run(
            args.target, playbook_ids=pb_ids)
        c = store.counts()
        print(f"run {run_id} complete: {c}")
        return 0
    if args.cmd == "findings":
        for f in store.findings(args.status):
            print(f"#{f['id']} [{f['status']}] ({f['severity']}) {f['title']}")
        return 0
    if args.cmd in ("verify", "kill"):
        store.set_finding_status(args.id, "verified" if args.cmd == "verify" else "killed")
        print(f"finding #{args.id} -> {args.cmd}ed" if args.cmd == "kill" else f"finding #{args.id} -> verified")
        return 0
    if args.cmd == "report":
        scope = Scope.load(args.scope)
        written = generate(store, scope.program, Path(args.out))
        print(f"{len(written)} report(s) written to {args.out}")
        return 0
    if args.cmd == "serve":
        from .console import serve
        key = args.key or secrets.token_hex(8)
        serve(store, key, port=args.port)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
