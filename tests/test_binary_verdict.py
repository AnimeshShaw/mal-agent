"""Product surfaces answer malicious/benign (never 'undetermined'); the research harness is
unaffected because it never calls finalize_binary."""
from __future__ import annotations
import os
from malagent.contracts import AnalysisState, EvidenceRecord, Finding, Provenance, Sample, StageResult, Verdict
from malagent.reporter import build_verdict, finalize_binary
from malagent.localdefaults import apply_local_defaults


def _state(n_medium, severity="medium"):
    s = AnalysisState(run_id="r", sample=Sample(sha256="a" * 64, md5="b" * 32, path="/x", file_type="Script",
                                                size=1, provenance=Provenance()))
    s.evidence = [EvidenceRecord(evidence_id=f"e{i}", artifact_id="a", locator=f"script:indicator:x:{i}",
                                 excerpt="x", trust="tool") for i in range(n_medium)]
    s.findings = [Finding(finding_id=f"f{i}", claim="c", category="capability", severity=severity,
                          confidence=0.6, evidence=[f"e{i}"], grounded=True) for i in range(n_medium)]
    s.stage_results = [StageResult(stage="triage", status="ok")]
    return s


def _undet(s):
    return Verdict(sample_sha256=s.sample.sha256, verdict="undetermined", confidence=0.3)


def test_undetermined_is_always_resolved_to_a_binary_label():
    for n in range(0, 5):
        s = _state(n)
        out = finalize_binary(s, _undet(s))
        assert out.verdict in ("malicious", "benign")
        assert out.raw_verdict == "undetermined" and out.decision_basis


def test_two_medium_findings_is_malicious_one_is_benign():
    assert finalize_binary(_state(2), _undet(_state(2))).verdict == "malicious"
    assert finalize_binary(_state(1), _undet(_state(1))).verdict == "benign"
    assert finalize_binary(_state(0), _undet(_state(0))).verdict == "benign"


def test_benign_without_coverage_is_flagged_and_low_confidence():
    s = _state(0)
    out = finalize_binary(s, _undet(s))
    assert out.verdict == "benign" and out.confidence <= 0.4 and "LOW COVERAGE" in out.decision_basis
    covered = finalize_binary(s, _undet(s).model_copy(update={"evidence_complete": True}))
    assert covered.verdict == "benign" and covered.confidence > 0.4 and "LOW COVERAGE" not in covered.decision_basis


def test_valid_signature_raises_the_bar_but_does_not_exempt(monkeypatch):
    import malagent.reporter as R
    monkeypatch.setattr(R, "_is_validly_signed", lambda g, st: True)
    assert finalize_binary(_state(2), _undet(_state(2))).verdict == "benign"
    assert finalize_binary(_state(4), _undet(_state(4))).verdict == "malicious"


def test_local_defaults_find_yara_rules_and_diec(tmp_path):
    exe = "diec.exe" if os.name == "nt" else "diec"
    (tmp_path / "die").mkdir()
    (tmp_path / "die" / exe).write_text("x")
    rules = tmp_path / "yara-forge-core" / "packages" / "core"
    rules.mkdir(parents=True)
    (rules / "yara-rules-core.yar").write_text("rule a { condition: false }")
    env = {"PATH": ""}
    got = apply_local_defaults(env, roots=[tmp_path], repo=tmp_path)
    assert env["YARA_RULES_PATH"].endswith("yara-rules-core.yar")
    assert env["DIEC_PATH"].endswith(exe) and env["PATH"] == "" and "DIEC_PATH" in got


def test_known_good_allowlist_is_never_auto_discovered(tmp_path):
    (tmp_path / "known_good_hashes.csv").write_text("x")
    env = {}
    apply_local_defaults(env, roots=[tmp_path], repo=tmp_path)
    assert "KNOWN_GOOD_HASHES_PATH" not in env


def test_suspicious_becomes_malicious_and_committed_verdicts_are_kept():
    s = _state(1)
    assert finalize_binary(s, Verdict(sample_sha256="a" * 64, verdict="suspicious")).verdict == "malicious"
    kept = finalize_binary(s, Verdict(sample_sha256="a" * 64, verdict="benign", confidence=0.9))
    assert kept.verdict == "benign" and kept.confidence == 0.9


def test_research_verdict_is_untouched_by_binary_mode():
    s = _state(0)
    assert build_verdict(s).verdict == "undetermined" and build_verdict(s).raw_verdict is None


def test_local_defaults_fill_only_unset_vars_and_never_override(tmp_path):
    tools = tmp_path / "t"
    (tools / "ember-models").mkdir(parents=True)
    (tools / "ember-models" / "EMBER2024_all.model").write_text("m")
    env = {}
    got = apply_local_defaults(env, roots=[tools], repo=tmp_path)
    assert env["EMBER_MODEL_PATH"].endswith("EMBER2024_all.model") and "EMBER_MODEL_PATH" in got
    env2 = {"EMBER_MODEL_PATH": "mine"}
    assert apply_local_defaults(env2, roots=[tools], repo=tmp_path) == {} and env2["EMBER_MODEL_PATH"] == "mine"
    assert apply_local_defaults({"MAL_AGENT_NO_LOCAL_DEFAULTS": "1"}, roots=[tools], repo=tmp_path) == {}
