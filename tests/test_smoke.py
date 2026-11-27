"""Smoke tests — no network, no targets. Run: python3 -m pytest tests/ -q
(or plain: python3 tests/test_smoke.py)"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from freeday.gate import Gate
from freeday.planner import Runner
from freeday.playbooks import lead_lines, load_playbooks, match_hints
from freeday.report import generate
from freeday.scope import Scope
from freeday.store import Store
from freeday.tools import run_argv, substitute


def make_scope(tmp):
    p = Path(tmp) / "scope.json"
    p.write_text('{"program":"T","allow":["example.com"],"deny":["admin.example.com"],"max_rate_per_min":45}')
    return Scope.load(str(p))


def test_scope_rules():
    s = make_scope(tempfile.mkdtemp())
    assert s.check("example.com")[0]
    assert s.check("https://api.example.com/x")[0]
    assert not s.check("admin.example.com")[0]      # deny wins
    assert not s.check("evil.com")[0]               # not in scope
    assert not s.check("")[0]                       # fail closed


def test_store_and_report_flow():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    a = st.add_asset("domain", "example.com")
    fid = st.add_finding("Test lead", "high", asset_id=a, source_tool="nuclei")
    assert st.findings(status="lead")[0]["id"] == fid
    assert generate(st, "T", Path(tmp) / "r") == []  # leads never render
    st.set_finding_status(fid, "verified")
    out = generate(st, "T", Path(tmp) / "r")
    assert len(out) == 1 and "Test lead" in out[0].read_text()


def test_planner_refuses_out_of_scope():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    r = Runner(make_scope(tmp), st, Gate(mode="auto"), Path(tmp))
    try:
        r.plan("https://notinscope.io")
        raise AssertionError("planner accepted an out-of-scope target")
    except PermissionError:
        pass


def test_gate_modes():
    g = Gate(mode="auto", approve_active=False)
    assert g.ask("probe", "example.com", active=False) is True
    assert g.ask("scan", "example.com", active=True) is False
    g2 = Gate(mode="auto", approve_active=True)
    assert g2.ask("scan", "example.com", active=True) is True


def test_playbooks_load_and_schema():
    books = load_playbooks()
    assert len(books) >= 10, f"expected >=10 playbooks, got {len(books)}"
    for pb in books.values():
        assert pb.id and pb.name and pb.bug_class
        if pb.manual_only:
            assert pb.steps == [] and pb.notes  # manual playbooks must explain themselves
        else:
            assert pb.steps, f"{pb.id} has no steps and is not manual-only"
        for st in pb.steps:
            assert st.tool and st.argv and isinstance(st.active, bool)
    assert "graphql" in match_hints(books, "server: Apache /graphql apollo")


def test_lead_lines_patterns():
    books = load_playbooks()
    sqli = books["sqli"]
    step = [s for s in sqli.steps if s.tool == "sqlmap"][0]
    lines = ["[*] starting", "Parameter: id (GET)", "the back-end DBMS is MySQL"]
    assert lead_lines(sqli, step, lines) == ["Parameter: id (GET)"]


def test_substitute_and_missing_wordlist():
    out = Path(tempfile.mkdtemp()) / "e.txt"
    got = substitute(["-u", "{target}", "-d", "{host}"], "https://api.example.com/x", out)
    assert got == ["-u", "https://api.example.com/x", "-d", "api.example.com"]
    try:
        substitute(["-w", "{wordlist:Nope/does-not-exist.txt}"], "https://api.example.com", out)
        raise AssertionError("missing wordlist was silently accepted")
    except FileNotFoundError:
        pass


def test_run_argv_with_echo():
    tmp = tempfile.mkdtemp()
    res = run_argv("echo", ["hello {host}"], "https://example.com", Path(tmp))
    assert res.ok and res.lines == 1
    assert "hello example.com" in Path(res.output_file).read_text()
    missing = run_argv("definitely-not-a-real-tool-xyz", [], "https://example.com", Path(tmp))
    assert not missing.ok and "not installed" in missing.note


def test_playbook_active_steps_are_gated():
    tmp = tempfile.mkdtemp()
    st = Store(Path(tmp) / "t.db")
    r = Runner(make_scope(tmp), st, Gate(mode="auto", approve_active=False), Path(tmp))
    run_id = "testrun123"
    st.start_run(run_id, "T", "https://example.com")
    r.run_playbooks(run_id, "https://example.com", ["cors", "race-condition"])
    by_step = {(i["step"], i["tool"]): i["status"] for i in st.intents(run_id)}
    assert by_step[("playbook:cors", "nuclei")] == "blocked"       # active, gate said no
    assert by_step[("playbook:race-condition", "-")] == "manual"   # manual-only, nothing ran


if __name__ == "__main__":
    test_scope_rules(); test_store_and_report_flow()
    test_planner_refuses_out_of_scope(); test_gate_modes()
    test_playbooks_load_and_schema(); test_lead_lines_patterns()
    test_substitute_and_missing_wordlist(); test_run_argv_with_echo()
    test_playbook_active_steps_are_gated()
    print("all smoke tests passed")
