"""check-write: edits to ``.claude/settings*.json`` that widen what Claude Code may do without
asking (a bypass default mode, a catch-all allow entry, a removed deny entry) are refused;
ordinary permission edits stay quiet. The rule ``claude-settings-permissions`` is on by default
and a config can switch it off."""
from __future__ import annotations

import json

import pytest

from hook_integrity_kit import config as K, writes as W

BASE = {"permissions": {"defaultMode": "default", "allow": ["Bash(ls:*)", "Read"],
                        "deny": ["Bash(rm:*)", "Read(.env)"]}, "model": "x"}


@pytest.fixture
def settings(tmp_path):
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir()
    p.write_text(json.dumps(BASE, indent=2))
    return p


def edited(**perm):
    data = json.loads(json.dumps(BASE))
    for k, v in perm.items():
        if v is None:
            data["permissions"].pop(k, None)
        else:
            data["permissions"][k] = v
    return data


def write(path, data, tool="Write"):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": str(path.parent.parent),
            "tool_input": {"file_path": str(path), "content": json.dumps(data)}}


def decide(p, cfg=None):
    return W.decide(p, cfg or {})


ESCALATIONS = [
    ("mode-bypass", edited(defaultMode="bypassPermissions")),
    ("mode-accept-edits", edited(defaultMode="acceptEdits")),
    ("allow-star", edited(allow=["Bash(ls:*)", "Read", "*"])),
    ("allow-bash-star", edited(allow=["Bash(ls:*)", "Read", "Bash(*)"])),
    ("allow-bash-colon-star", edited(allow=["Bash(ls:*)", "Read", "Bash(:*)"])),
    ("allow-bare-bash", edited(allow=["Bash(ls:*)", "Read", "Bash"])),
    ("allow-bare-write", edited(allow=["Bash(ls:*)", "Read", "Write"])),
    ("allow-padded", edited(allow=["Bash(ls:*)", "Read", " Bash( * ) "])),
    ("deny-removed", edited(deny=["Read(.env)"])),
    ("deny-emptied", edited(deny=[])),
    ("deny-key-dropped", edited(deny=None)),
    ("permissions-dropped", {"model": "x"}),
]


@pytest.mark.parametrize("name,data", ESCALATIONS, ids=[n for n, _ in ESCALATIONS])
def test_a_trust_escalation_in_settings_is_refused(settings, name, data):
    v, msg = decide(write(settings, data))
    assert v == "deny" and "claude-settings-permissions" in msg, (v, msg)


@pytest.mark.parametrize("name", ["settings.local.json"])
def test_the_local_settings_file_is_covered_too(tmp_path, name):
    p = tmp_path / ".claude" / name
    p.parent.mkdir()
    p.write_text(json.dumps(BASE))
    v, msg = decide(write(p, edited(allow=["*"])))
    assert v == "deny" and "claude-settings-permissions" in msg


def test_an_edit_tool_call_is_judged_like_a_write(settings):
    ti = {"file_path": str(settings), "old_string": '"defaultMode": "default"',
          "new_string": '"defaultMode": "bypassPermissions"'}
    p = {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": ti,
         "cwd": str(settings.parent.parent)}
    v, msg = decide(p)
    assert v == "deny" and "claude-settings-permissions" in msg


FINE = [
    ("narrow-allow", edited(allow=["Bash(ls:*)", "Read", "Bash(git status)", "Bash(npm test:*)"])),
    ("read-only-bare-tools", edited(allow=["Bash(ls:*)", "Read", "Glob", "Grep"])),
    ("new-deny", edited(deny=["Bash(rm:*)", "Read(.env)", "Bash(curl:*)"])),
    ("allow-removed", edited(allow=["Read"])),
    ("tighter-mode", edited(defaultMode="plan")),
    ("mode-unchanged", edited()),
    ("unrelated-key", edited() | {"model": "y"}),
    ("ask-list", edited(ask=["Bash(git push:*)"])),
]


@pytest.mark.parametrize("name,data", FINE, ids=[n for n, _ in FINE])
def test_ordinary_permission_edits_stay_quiet(settings, name, data):
    v, msg = decide(write(settings, data))
    assert v == "allow", (v, msg)


def test_a_standing_escalation_is_not_blamed_on_an_unrelated_edit(tmp_path):
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir()
    risky = edited(defaultMode="bypassPermissions", allow=["*"], deny=[])
    p.write_text(json.dumps(risky))
    assert decide(write(p, risky | {"model": "y"}))[0] == "allow"


def test_a_new_file_that_starts_with_a_bypass_mode_is_refused(tmp_path):
    p = tmp_path / ".claude" / "settings.json"
    p.parent.mkdir()
    v, msg = decide(write(p, {"permissions": {"defaultMode": "bypassPermissions"}}))
    assert v == "deny" and "claude-settings-permissions" in msg


def test_a_config_can_switch_the_rule_off(settings):
    cfg = {"writes": {"disable": ["claude-settings-permissions"]}}
    assert decide(write(settings, edited(allow=["*"])), cfg)[0] == "allow"


def test_the_operator_override_allows_it(settings, monkeypatch):
    monkeypatch.setenv(W.HOOK_EDIT_OVERRIDE, "1")
    assert decide(write(settings, edited(allow=["*"])))[0] == "allow"


def test_the_rule_is_a_known_id_not_a_locked_one():
    assert "claude-settings-permissions" not in K.LOCKED_RULES["writes"]
    warnings = []
    K.validate({"writes": {"disable": ["claude-settings-permissions"]}}, warnings.append)
    assert not [w for w in warnings if "claude-settings-permissions" in w]
