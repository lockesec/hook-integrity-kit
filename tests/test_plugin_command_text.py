"""A plugin hook command that names a script by a relative path, or moves with ``cd``, runs
something the kit cannot place from the command text alone: the plugin's own directory is not
the project root. Such a command is named NOT CHECKED; a command that stays on
``${CLAUDE_PLUGIN_ROOT}`` is followed and stays quiet."""
from __future__ import annotations

import json

import pytest

from conftest import bless, cmd_block, not_checked, project
from hook_integrity_kit import manifest as M


def plugin(root, command, name="p"):
    proot = root / ".claude/plugins" / name
    (proot / "hooks").mkdir(parents=True, exist_ok=True)
    (proot / "hooks" / "hooks.json").write_text(json.dumps({"hooks": cmd_block(command)}))
    (proot / "run.sh").write_text("echo ok\n")
    return proot


@pytest.mark.parametrize("command", [
    "bash run.sh", "bash ./run.sh", "bash hooks/../run.sh", "python3 scripts/check.py --fast",
    "cd ${CLAUDE_PLUGIN_ROOT} && bash ./run.sh", "cd hooks; echo hi",
    "pushd ${CLAUDE_PLUGIN_ROOT} >/dev/null && sh run.sh",
])
def test_a_relative_script_or_cd_in_a_plugin_command_is_named_not_checked(tmp_path, command):
    root = project(tmp_path)
    plugin(root, command)
    bless(root)
    out = not_checked(M.check(root))
    assert "plugin hook command" in out and "NOT CHECKED" in out and command in out, out


@pytest.mark.parametrize("command", [
    "bash ${CLAUDE_PLUGIN_ROOT}/run.sh", 'bash "${CLAUDE_PLUGIN_ROOT}/run.sh" --flag',
    "echo hi", "python3 -m json.tool", "bash ${CLAUDE_PROJECT_DIR}/tools/x.sh",
])
def test_plugin_commands_that_stay_on_known_roots_get_no_such_note(tmp_path, command):
    root = project(tmp_path)
    plugin(root, command)
    bless(root)
    assert "plugin hook command" not in not_checked(M.check(root))
