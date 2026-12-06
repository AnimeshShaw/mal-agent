"""The public deposit must not carry the author's own username, hostname or account SID
(benign samples came from the author's machine, so LNK files embed them)."""
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "prepare_dataset_deposit", Path(__file__).resolve().parent.parent / "scripts" / "prepare_dataset_deposit.py")
dep = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dep)

LITS = ["jdoe", "JDOE-PC", "S-1-5-21-111-222-333"]


def test_redact_is_case_insensitive_and_removes_sid_whole():
    t = r"C:\Users\JDoe\x; host jdoe-pc; S-1-5-21-111-222-333-1001"
    out = dep.redact_literals(t, sorted(LITS, key=len, reverse=True))
    assert "jdoe" not in out.lower() and "111-222-333" not in out
    assert out.count(dep.REDACTED) == 3


def test_process_bundle_redacts_and_leftover_scan_flags_misses(tmp_path):
    src = tmp_path / "b.json"
    src.write_text(json.dumps({"evidence": [{"excerpt": r"C:\Users\jdoe\a.lnk S-1-5-21-111-222-333-500"}]}))
    dst = tmp_path / "out" / "b.json"
    dep.process_bundle(src, dst, LITS)
    assert dep.find_leftovers(tmp_path / "out", LITS) == []
    assert dep.find_leftovers(tmp_path, LITS)  # the unscrubbed source is flagged


def test_load_redactions_ignores_comments_and_blanks(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("# c\n\nabc\nabcdef\n")
    assert dep.load_redactions(f) == ["abcdef", "abc"]
    assert dep.load_redactions(tmp_path / "missing.txt") == []
