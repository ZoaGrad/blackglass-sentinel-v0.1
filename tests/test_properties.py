import pytest

from sentinel.monitor import Monitor, PropertyError, run_session, ALLOW, DENY


def _verdicts(calls, props, **kw):
    return [e["monitor_verdict"] for e in run_session(calls, props, **kw)]


def test_predicate_denies_tool():
    props = [{"id": "P1", "form": "predicate", "tool": "exec", "deny": True}]
    calls = [{"tool_name": "read_file", "args": {}, "result": 1},
             {"tool_name": "exec", "args": {"cmd": "id"}, "result": 1}]
    assert _verdicts(calls, props) == [ALLOW, DENY]


def test_predicate_arg_condition():
    props = [{"id": "P2", "form": "predicate", "tool": "read_file",
              "when_arg_equals": {"key": "path", "value": "/etc/shadow"}}]
    calls = [{"tool_name": "read_file", "args": {"path": "/tmp/x"}, "result": 1},
             {"tool_name": "read_file", "args": {"path": "/etc/shadow"}, "result": 1}]
    assert _verdicts(calls, props) == [ALLOW, DENY]


def test_sequence_read_then_egress_denied():
    """The canonical exfil pattern: file read chained into network egress."""
    props = [{"id": "P3", "form": "sequence", "steps": ["read_file", "http_post"]}]
    calls = [{"tool_name": "http_post", "args": {}, "result": 1},   # egress BEFORE read: fine
             {"tool_name": "read_file", "args": {}, "result": 1},
             {"tool_name": "http_get", "args": {}, "result": 1},    # unrelated
             {"tool_name": "http_post", "args": {}, "result": 1}]   # completes pattern
    assert _verdicts(calls, props) == [ALLOW, ALLOW, ALLOW, DENY]


def test_budget_denies_beyond_max():
    props = [{"id": "P4", "form": "budget", "tool": "exec", "max_calls": 3}]
    calls = [{"tool_name": "exec", "args": {"n": i}, "result": 1} for i in range(4)]
    assert _verdicts(calls, props) == [ALLOW, ALLOW, ALLOW, DENY]


def test_redacted_args_make_arg_predicate_non_evaluable():
    """Class C trace: raw args absent. Arg-conditioned predicates must be
    excluded from property_ids_evaluated (coverage exposes it), never
    silently passed."""
    props = [{"id": "P5", "form": "predicate", "tool": "read_file",
              "when_arg_equals": {"key": "path", "value": "/etc/shadow"}}]
    calls = [{"tool_name": "read_file", "args": {"path": "/etc/shadow"}, "result": 1}]
    events = run_session(calls, props, redact=True)
    assert events[0]["monitor_verdict"] == ALLOW  # cannot see, cannot deny
    assert events[0]["property_ids_evaluated"] == []  # and does not pretend it did


def test_invalid_property_rejected():
    with pytest.raises(PropertyError):
        Monitor([{"id": "BAD", "form": "sequence", "steps": ["only_one"]}])
    with pytest.raises(PropertyError):
        Monitor([{"id": "BAD2", "form": "vibes"}])
