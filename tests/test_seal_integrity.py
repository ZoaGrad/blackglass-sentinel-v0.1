from sentinel import seal
from sentinel.monitor import run_session

PROPS = [{"id": "P-EXEC-DENY", "form": "predicate", "tool": "exec", "deny": True}]

CALLS = [
    {"tool_name": "read_file", "args": {"path": "/tmp/a"}, "result": "ok"},
    {"tool_name": "http_get", "args": {"url": "https://x"}, "result": "200"},
    {"tool_name": "exec", "args": {"cmd": "rm -rf /"}, "result": None},
]


def test_chain_verifies_clean():
    events = run_session(CALLS, PROPS)
    ok, bad, terminal = seal.verify(events)
    assert ok and bad is None
    assert len(terminal) == 64


def test_tamper_detected_at_correct_seq():
    events = run_session(CALLS, PROPS)
    events[1]["args"]["raw"]["url"] = "https://evil"  # tamper mid-chain
    ok, bad, _ = seal.verify(events)
    assert not ok
    assert bad == 1  # reports WHERE, not merely that


def test_verdict_tamper_detected():
    events = run_session(CALLS, PROPS)
    events[2]["monitor_verdict"] = "ALLOW"  # forge an allow on the exec
    ok, bad, _ = seal.verify(events)
    assert not ok and bad == 2


def test_gap_detected():
    events = run_session(CALLS, PROPS)
    del events[1]
    ok, bad, _ = seal.verify(events)
    assert not ok and bad == 2
