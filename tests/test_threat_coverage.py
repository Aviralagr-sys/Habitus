"""The 'what protects me from what' list may only claim things the code and tests really have."""
from pathlib import Path
from telemetry import advisor, security

ROOT = Path(__file__).resolve().parent
TRIAGE = (ROOT.parent / "src" / "telemetry" / "triage.py").read_text(encoding="utf-8")
# platform claims -> the test that proves them
PLATFORM = {
    "monitor_heartbeat": ("test_monitor_api_and_server_fixes.py", "def test_status_endpoint_running_and_stale"),
    "watchdog": ("test_service_supervisor.py", "test_a_crash_loop_raises_one_alert_for_the_person"),
    "device_keys": ("test_security.py", "test_a_device_key_cannot_grant_consent_or_read_findings"),
    "server_rechecks": ("test_security.py", "test_the_server_rechecks_the_rhythm_instead_of_trusting_the_sender"),
    "per_user_isolation": ("test_multiuser.py", "test_users_see_only_their_own_data"),
}


def items():
    for g in security.load_coverage()["groups"]:
        for it in g["items"]:
            yield g["id"], it


def test_every_claimed_rule_really_exists():
    adv = {r.key for r in advisor.RULES}
    for _, it in items():
        for rid in it["rules"]:
            kind, name = rid.split(":", 1)
            if kind == "security":
                assert name in security.RULES, rid
            elif kind == "advisor":
                assert name in adv, rid
            elif kind == "triage":
                assert f'"{name}"' in TRIAGE, rid
            elif kind == "platform":
                f, t = PLATFORM[name]
                assert t in (ROOT / f).read_text(encoding="utf-8"), rid
            else:
                raise AssertionError(rid)


def test_status_is_honest_and_complete():
    for _, it in items():
        assert it["status"] in ("detects", "partial", "none"), it["threat"]
        assert all(it.get(k) for k in ("threat", "how", "limits", "action")), it["threat"]
        assert (it["status"] == "none") == (not it["rules"]), f"{it['threat']}: 'none' means no rules, anything else needs at least one"


def test_the_big_threat_families_are_all_listed_including_the_uncovered():
    text = " ".join(it["threat"].lower() for _, it in items())
    for word in ("ransomware", "port scans", "usb", "evil twin", "keyloggers", "webcam"):
        assert word in text, word


def test_every_security_rule_is_explained_somewhere():
    named = {r.split(":", 1)[1] for _, it in items() for r in it["rules"] if r.startswith("security:")}
    assert set(security.RULES) <= named, set(security.RULES) - named


def test_every_claim_names_real_tests_and_the_uncovered_name_none():
    import ast
    repo = ROOT.parent
    for _, it in items():
        tests = it.get("tests") or []
        if it["status"] == "none":
            assert not tests, f"{it['threat']}: nothing is claimed, so no test is cited"
            continue
        assert tests, f"{it['threat']}: a claim needs at least one test that proves it"
        for ref in tests:
            path, _, name = ref.partition("::")
            f = repo / path
            assert f.is_file() and name, ref
            fns = {n.name for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))) if isinstance(n, ast.FunctionDef)}
            assert name in fns, f"{ref} does not exist"


def test_the_published_coverage_doc_is_generated_from_the_yaml():
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_doc", ROOT.parent / "tools" / "gen_threat_coverage_doc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--check"]) == 0, "docs/THREAT_COVERAGE.md is out of date: run python tools/gen_threat_coverage_doc.py"
