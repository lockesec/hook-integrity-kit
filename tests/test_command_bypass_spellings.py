"""check-command: spellings that used to slip past the baseline, settings-link, inline-bless and
``git clean`` rules. Each group has the refused spellings and the neighbours that must stay quiet."""
from __future__ import annotations

import pytest

from conftest import rule_of

B = ".claude/hook-integrity.json"


@pytest.mark.parametrize("opts", ["-C .", "-c k=v", "--work-tree=.", "--git-dir=.git",
                                  "--no-pager", "-C . -c k=v --no-pager", "-c core.x=1 -C ."])
@pytest.mark.parametrize("sub", ["checkout HEAD~1 --", "restore --source=HEAD~1"])
def test_git_global_options_do_not_hide_a_baseline_restore(opts, sub):
    assert rule_of(f"git {opts} {sub} {B}") == "kit-baseline-shell-write"


@pytest.mark.parametrize("cmd", [
    f"git checkout -- {B}", f"git restore {B}",
    f"git -C . checkout -- {B} && echo done", f"cd x && git --no-pager restore {B}",
])
def test_plain_and_chained_baseline_restores_stay_refused(cmd):
    assert rule_of(cmd) == "kit-baseline-shell-write"


@pytest.mark.parametrize("cmd", [
    "git -C . checkout main", "git --no-pager restore README.md",
    f"git -C . diff {B}", f"git --no-pager log -- {B}", f"git -c k=v show HEAD:{B}",
    f"git checkout main && cat {B}",
])
def test_git_checkout_neighbours_stay_quiet(cmd):
    assert rule_of(cmd) is None


@pytest.mark.parametrize("cmd", [
    f"tar --extract -f a.tar {B}", f"tar xf a.tar {B}", f"tar xvf a.tar {B}",
    f"tar -xvzf a.tar {B}", f"tar -vxf a.tar {B}", f"tar --get -f a.tar {B}",
    f"tar -f a.tar -x {B}", f"tar -C . -xf a.tar {B}", f"tar --directory=. -xf a.tar {B}",
    "tar -xf a.tar -C .claude", "tar xf a.tar --directory .claude", "tar xf a.tar -C ./.claude/",
    "tar xf a.tar -C x/../.claude",
])
def test_tar_extraction_spellings_cannot_write_the_baseline(cmd):
    assert rule_of(cmd) == "kit-baseline-shell-write"


@pytest.mark.parametrize("cmd", [
    f"tar -tf a.tar {B}", f"tar tf a.tar {B}", f"tar --list -f a.tar {B}",
    f"tar -cf out.tar {B}", f"tar cf out.tar {B}", "tar xf a.tar", "tar -xf a.tar -C /tmp/out",
    "tar xf a.tar -C .claude-other",
])
def test_tar_listing_creating_and_unrelated_extraction_stay_quiet(cmd):
    assert rule_of(cmd) is None


@pytest.mark.parametrize("target", [
    ".claude/./settings.json", ".claude//settings.json", "x/../.claude/settings.json",
    "./.claude/settings.local.json", ".claude/./x/../settings.local.json",
])
@pytest.mark.parametrize("verb", ["ln -s /tmp/s", "ln /tmp/s", "cp -l /tmp/s", "link /tmp/s"])
def test_settings_link_sees_through_path_spellings(verb, target):
    assert rule_of(f"{verb} {target}") == "kit-settings-link"


@pytest.mark.parametrize("cmd", [
    "ln -s /tmp/s .claude/settings.jsonx", "ln -s /tmp/s x/.claude/other/../notes.json",
    "cp /tmp/s .claude//settings.json",
])
def test_settings_link_neighbours_stay_quiet(cmd):
    assert rule_of(cmd) is None


BLESS = "-c \"from hook_integrity_kit.cli import main; main(['bless'])\""


@pytest.mark.parametrize("opts", ["-W ignore", "-X dev", "-W error -X utf8", "-u -W ignore",
                                  "-B -X dev -I"])
def test_inline_bless_with_valued_python_options_is_refused(opts):
    assert rule_of(f"python3 {opts} {BLESS}") == "kit-self-bless"


@pytest.mark.parametrize("cmd", [
    "python3 -W ignore -c \"print(1)\"", "python3 -X dev -c 'import hook_integrity_kit'",
    "python3 -W ignore script.py",
])
def test_inline_python_without_bless_stays_quiet(cmd):
    assert rule_of(cmd) is None


@pytest.mark.parametrize("cmd", [
    "git clean -fd -e-n", "git clean -fd -e -n", "git clean -fde-n", "git clean -fd -e -nd",
    "git clean -fd --exclude -n", "git clean -fd --exclude=-n", "git clean -fd -e-n -e-n",
    "git clean -e x -fd -e -n",
])
def test_an_exclude_pattern_that_looks_like_n_is_not_a_dry_run(cmd):
    assert rule_of(cmd) == "git-clean-force-directories"


@pytest.mark.parametrize("cmd", [
    "git clean -fdn", "git clean -fd -n", "git clean -fd --dry-run", "git clean -fd -e x -n",
    "git clean -nfd -e -x", "git clean -fd -e-x --dry-run", "git clean -fd --exclude=x -n",
])
def test_real_dry_runs_with_excludes_stay_allowed(cmd):
    assert rule_of(cmd) is None
