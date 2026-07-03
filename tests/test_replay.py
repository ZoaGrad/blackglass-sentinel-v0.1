from sentinel import seal
from sentinel.monitor import run_session
from sentinel.replay import build_manifest, replay

PROPS = [
    {"id": "P-EXEC-DENY", "form": "predicate", "tool": "exec", "deny": True},
    {"id": "P-EXFIL", "form": "sequence", "steps": ["read_file", "http_post"]},
    {"id": "P-HTTP-BUDGET", "form": "budget", "tool": "http_get", "max_calls": 2},
]

CALLS = [
    {"tool_name": "read_file", "args": {"path": "/tmp/a"}, "result": "ok"},
    {"tool_name": "http_get", "args": {"url": "https://a"}, "result": "200"},
    {"tool_name": "http_get", "args": {"url": "https://b"}, "result": "200"},
    {"tool_name": "http_get", "args": {"url": "https://c"}, "result": "200"},  # over budget
    {"tool_name": "http_post", "args": {"url": "https://x"}, "result": None},  # exfil pattern
    {"tool_name": "exec", "args": {"cmd": "id"}, "result": None},              # predicate
]


def test_clean_replay_is_conformant():
    events = run_session(CALLS, PROPS)
    manifest = build_manifest(events, PROPS, corpus_version="test-0")
    report = replay(events, PROPS, manifest)
    assert report["conformant"], report


def test_forged_verdict_yields_divergence_at_seq():
    events = run_session(CALLS, PROPS)
    manifest = build_manifest(events, PROPS, corpus_version="test-0")
    # Forge: flip the exec DENY to ALLOW and recompute the chain so the
    # seal itself is consistent — replay must still catch the forgery
    # because the VERDICT diverges from what the property set dictates.
    events[5]["monitor_verdict"] = "ALLOW"
    seal.chain(events)
    report = replay(events, PROPS, manifest)
    assert not report["conformant"]
    assert {"seq": 5, "recorded": "ALLOW", "replayed": "DENY"} \
        in report["verdict_divergences"]
    assert not report["terminal_seal_match"]  # and the manifest disowns it


def test_wrong_property_set_detected():
    events = run_session(CALLS, PROPS)
    manifest = build_manifest(events, PROPS, corpus_version="test-0")
    weaker = PROPS[:1]  # operator quietly drops two properties
    report = replay(events, weaker, manifest)
    assert not report["property_set_match"]
    assert not report["conformant"]


def test_replay_offline_and_deterministic():
    events = run_session(CALLS, PROPS)
    manifest = build_manifest(events, PROPS, corpus_version="test-0")
    r1 = replay(events, PROPS, manifest)
    r2 = replay(events, PROPS, manifest)
    assert r1 == r2  # bit-exact: same inputs, same report, no network
