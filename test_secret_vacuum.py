#!/usr/bin/env python3
"""Tests for secret-vacuum. Plain asserts, no framework -- `python3 test_secret_vacuum.py`
or `pytest` both work.

Test secrets are assembled at runtime from split literals so this file does not itself
trip a secret scanner. Nothing here is a real credential.
"""

from __future__ import annotations

import contextlib
import io
import os
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import urllib.error
import urllib.request
from pathlib import Path

import secret_vacuum as sv

# Fabricated, and split so the source text does not read as a live credential.
# The gitleaks:allow markers keep this repo's own scanner honest about them.
FAKE_AWS_ID = "AKIA" + "3QZ7XK2LMNP4WRTV"  # gitleaks:allow
FAKE_AWS_SECRET = "hT8vQm2NxL9pRzK4" + "wYcE7bJfA1sD6gU3nV0iZoXq"  # gitleaks:allow
FAKE_STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"  # gitleaks:allow


def finding(path: str, secret: str, line: int = 1, end: int | None = None,
            rule: str = "test-rule", match: str = "") -> sv.Finding:
    return sv.Finding(
        fingerprint=f"{path}:{rule}:{line}",
        path=path,
        rule=rule,
        match=match,
        description="a test rule",
        start_line=line,
        end_line=end or line,
        entropy=4.2,
        secret=secret,
    )


def act(action: str, *findings: sv.Finding) -> dict:
    """Apply one action to the group each finding belongs to."""
    groups = {g.key: g for g in sv.group_findings(list(findings))}
    return sv.apply_actions(groups, [{"key": k, "action": action} for k in groups])


def sandbox(tmp_path: Path) -> None:
    """Point all tool state at a temp dir so tests never touch the real ~/.secret-vacuum."""
    sv.STATE = tmp_path / "state"
    sv.TRASH = sv.STATE / "trash"
    sv.IGNORE_FILE = sv.STATE / ".gitleaksignore"


def _jwt(**claims) -> str:
    # built at runtime so this file does not trip its own scanner
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return ".".join([enc({"alg": "HS256", "typ": "JWT"}), enc(claims), "c2lnbmF0dXJlLXZhbHVl"])


def test_mask_never_reveals_more_than_eight_characters():
    assert sv.mask(FAKE_AWS_SECRET) == FAKE_AWS_SECRET[:4] + sv.DOT * 6 + FAKE_AWS_SECRET[-4:]
    assert FAKE_AWS_SECRET[4:-4] not in sv.mask(FAKE_AWS_SECRET)
    # Short values give up nothing at all: 8 of 10 characters would be most of it.
    assert sv.mask("short1234") == sv.DOT * 9
    assert sv.mask("") == ""
    assert len(sv.mask("x" * 500)) == 14


def test_public_payload_carries_no_secret_value():
    f = finding("/tmp/x/.env", FAKE_AWS_SECRET)
    blob = json.dumps(f.public())
    assert FAKE_AWS_SECRET not in blob
    assert FAKE_AWS_SECRET[4:-4] not in blob
    assert f.public()["sha8"] == f.sha8 and len(f.sha8) == 8
    # repr is used by tracebacks and debuggers, so it must be quiet too.
    assert FAKE_AWS_SECRET not in repr(f)


def test_ignore_store_holds_fingerprints_only(tmp_path: Path):
    sandbox(tmp_path)
    f = finding("/tmp/x/.env", FAKE_STRIPE)
    sv.add_ignore(f)
    sv.add_ignore(f)  # idempotent
    body = sv.IGNORE_FILE.read_text()
    assert body.split() == [f.fingerprint, f"sv:{f.sha8}"], body
    assert FAKE_STRIPE not in body, "the store never holds a value"
    assert f.secret[:8] not in body, "not even a prefix of one"


def test_manifest_records_paths_not_values(tmp_path: Path):
    sandbox(tmp_path)
    target = tmp_path / "creds.env"
    target.write_text(f"token={FAKE_STRIPE}\n")
    f = finding(str(target), FAKE_STRIPE)
    act("remove", f)
    raw = next(sv.TRASH.rglob("manifest.json")).read_text()
    assert FAKE_STRIPE not in raw
    # compared as data, not as JSON text: a Windows path is backslash-escaped in
    # the encoding and would never match the literal
    entries = json.loads(raw)["entries"]
    assert [Path(e["path"]) for e in entries] == [target]


# --------------------------------------------------------------- guarantee 2: move, never unlink


def test_remove_moves_to_trash_and_undo_restores_byte_identical(tmp_path: Path):
    sandbox(tmp_path)
    target = tmp_path / "repo" / ".env"
    target.parent.mkdir()
    original = f"AWS_ACCESS_KEY_ID={FAKE_AWS_ID}\nOTHER=keep-me\n"
    target.write_text(original)

    f = finding(str(target), FAKE_AWS_ID)
    out = act("remove", f)

    assert out["results"][0]["ok"] and not target.exists()
    stashed = sv.TRASH / out["batch"] / "files" / sv.trash_rel(target)
    assert stashed.read_text() == original, "the file must survive intact in the trash"

    assert sv.undo()["ok"]
    assert target.read_text() == original
    # Undo moves rather than copies, so no plaintext copy is left in the trash.
    assert not list(sv.TRASH.rglob("*.env")), "a restored secret must not stay in the trash"
    # And a restored batch is not replayed by the next undo.
    assert sv.undo()["detail"] == "nothing in the trash"


def test_history_files_are_redact_only(tmp_path: Path):
    sandbox(tmp_path)
    hist = tmp_path / ".zsh_history"
    hist.write_text(f"curl -H 'Authorization: Bearer {FAKE_STRIPE}'\n")
    f = finding(str(hist), FAKE_STRIPE)
    assert not f.removable
    out = act("remove", f)
    assert not out["results"][0]["ok"]
    assert hist.exists(), "a shell history file must never be removed wholesale"


def test_remove_wins_over_redact_on_the_same_file(tmp_path: Path):
    sandbox(tmp_path)
    target = tmp_path / "two.env"
    target.write_text(f"a={FAKE_AWS_ID}\nb={FAKE_STRIPE}\n")
    a, b = finding(str(target), FAKE_AWS_ID, 1), finding(str(target), FAKE_STRIPE, 2)
    groups = {g.key: g for g in sv.group_findings([a, b])}
    out = sv.apply_actions(groups, [
        {"key": a.digest, "action": "remove"},
        {"key": b.digest, "action": "redact"},
    ])
    assert not target.exists()
    # The redaction never ran, but its value went with the file, so both selected
    # groups must report an outcome. A row that silently shows nothing reads as
    # "the tool ignored me" when the secret is in fact gone.
    assert {r["key"] for r in out["results"]} == set(groups)
    assert all(r["ok"] for r in out["results"]), out["results"]

    assert sv.undo()["ok"] and target.exists()


def test_one_value_in_many_places_is_one_row_and_one_action(tmp_path: Path):
    """The multiplier that makes a real machine unreadable: the same credential
    copied across worktrees. It is one secret, and removing it clears every copy."""
    sandbox(tmp_path)
    copies = []
    for tree in ("repo-main", "repo-featureA", "repo-featureB"):
        f = tmp_path / tree / ".env"
        f.parent.mkdir(parents=True)
        f.write_text(f"KEY={FAKE_STRIPE}\n")
        copies.append(f)
    other = tmp_path / "unrelated" / ".env"
    other.parent.mkdir()
    other.write_text(f"KEY={FAKE_AWS_ID}\n")

    found = sv.scan([str(tmp_path)])
    groups = sv.group_findings(found)
    assert len(found) == 4 and len(groups) == 2, "four locations, two distinct values"

    shared = next(g for g in groups if g.lead.secret == FAKE_STRIPE)
    assert shared.public()["copies"] == 3
    assert FAKE_STRIPE not in json.dumps(shared.public())

    out = sv.apply_actions({shared.key: shared}, [{"key": shared.key, "action": "remove"}])
    assert out["results"][0]["ok"] and out["results"][0]["detail"] == "handled 3 copies"
    assert not any(c.exists() for c in copies), "every copy of the value is gone"
    assert other.exists(), "an unrelated secret is untouched"

    assert sv.undo()["ok"]
    assert all(c.exists() for c in copies)


def test_a_group_is_committed_if_any_copy_is(tmp_path: Path):
    a = finding("/x/loose/.env", FAKE_STRIPE)
    b = finding("/x/repo/.env", FAKE_STRIPE)
    b.tracked = True
    g = sv.group_findings([a, b])[0]
    assert g.tracked and g.public()["tracked_copies"] == 1


def test_two_secrets_in_one_file_both_report_success(tmp_path: Path):
    """The first remove takes the file; the second must not read as a failure."""
    sandbox(tmp_path)
    target = tmp_path / "svc" / ".env"
    target.parent.mkdir()
    target.write_text(f"AWS_ACCESS_KEY_ID={FAKE_AWS_ID}\nSTRIPE={FAKE_STRIPE}\n")

    groups = {g.key: g for g in sv.group_findings(sv.scan([str(tmp_path)]))}
    assert len(groups) == 2, "two distinct values in one file"

    out = sv.apply_actions(groups, [{"key": k, "action": "remove"} for k in groups])
    assert all(r["ok"] for r in out["results"]), out["results"]
    assert not target.exists()
    assert sv.undo()["ok"] and target.exists()


def test_a_group_containing_a_history_file_cannot_be_removed_wholesale(tmp_path: Path):
    """One value in both a .env and ~/.zsh_history: the group must not offer to
    delete the history file just because the .env would be safe to delete."""
    mixed = sv.group_findings([finding("/h/proj/.env", FAKE_STRIPE),
                               finding("/h/.zsh_history", FAKE_STRIPE)])[0]
    assert mixed.removable is False and mixed.suggested == "redact"

    pure = sv.group_findings([finding("/h/a/.env", FAKE_STRIPE),
                              finding("/h/b/.env", FAKE_STRIPE)])[0]
    assert pure.removable is True and pure.suggested == "remove"

    config = sv.group_findings([finding("/h/.cursor/settings.json", FAKE_STRIPE)])[0]
    assert config.removable is True and config.suggested == "redact"


def test_every_selected_group_gets_an_outcome(tmp_path: Path):
    """Whatever combination is applied, no row may come back with nothing. A blank
    result reads as "the tool ignored me" even when the secret is gone."""
    sandbox(tmp_path)
    keep = tmp_path / "rc"
    keep.write_text(f"export K={FAKE_STRIPE}\n")
    creds = tmp_path / "svc" / ".env"
    creds.parent.mkdir()
    creds.write_text(f"A={FAKE_AWS_ID}\nB={FAKE_AWS_SECRET}\n")
    hist = tmp_path / ".zsh_history"
    hist.write_text(f"curl -H 'x: {FAKE_AWS_SECRET}'\n")

    findings = [
        finding(str(keep), FAKE_STRIPE, 1),
        finding(str(creds), FAKE_AWS_ID, 1),
        finding(str(creds), FAKE_AWS_SECRET, 2),
        finding(str(hist), FAKE_AWS_SECRET, 1),
    ]
    for i, f in enumerate(findings):
        f.fingerprint += f":{i}"
    groups = {g.key: g for g in sv.group_findings(findings)}

    for actions in (["remove"] * len(groups), ["redact"] * len(groups),
                    ["remove", "redact", "ignore"][: len(groups)]):
        sandbox(tmp_path / f"state-{'-'.join(actions)}")
        keep.write_text(f"export K={FAKE_STRIPE}\n")
        creds.write_text(f"A={FAKE_AWS_ID}\nB={FAKE_AWS_SECRET}\n")
        hist.write_text(f"curl -H 'x: {FAKE_AWS_SECRET}'\n")
        req = [{"key": k, "action": a} for k, a in zip(groups, actions)]
        out = sv.apply_actions(groups, req)
        assert {r["key"] for r in out["results"]} == {r["key"] for r in req}, (
            f"missing outcomes for {actions}: {out['results']}"
        )


# --------------------------------------------------------------- redaction is surgical


def test_redaction_replaces_only_the_secret(tmp_path: Path):
    sandbox(tmp_path)
    target = tmp_path / ".zshrc"
    before = f"# comment\nexport TOKEN={FAKE_STRIPE}  # trailing\nexport PATH=$PATH:/usr/local/bin\n"
    target.write_text(before)

    f = finding(str(target), FAKE_STRIPE, line=2)
    act("redact", f)

    after = target.read_text().splitlines(keepends=True)
    assert FAKE_STRIPE not in target.read_text()
    assert after[1] == f"export TOKEN={sv.PLACEHOLDER}  # trailing\n"
    assert [after[0], after[2]] == before.splitlines(keepends=True)[::2], "other lines untouched"


def test_redaction_refuses_when_the_value_moved(tmp_path: Path):
    sandbox(tmp_path)
    target = tmp_path / "moved.env"
    target.write_text("nothing to see here\n")
    f = finding(str(target), FAKE_STRIPE, line=1)
    out = act("redact", f)
    assert not out["results"][0]["ok"]
    assert target.read_text() == "nothing to see here\n", "refuse rather than corrupt"


def test_multiline_block_is_replaced_whole(tmp_path: Path):
    sandbox(tmp_path)
    pem = tmp_path / "id_rsa"
    body = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\n"
    pem.write_text("keep\n" + body)
    f = finding(str(pem), body, line=2, end=5)
    act("redact", f)
    assert pem.read_text() == f"keep\n{sv.PLACEHOLDER}\n"


def test_a_clean_scan_returns_nothing_whatever_gitleaks_prints(tmp_path: Path):
    """Success is the exit code, not the shape of stdout. gitleaks 8.30.1 prints "[]"
    on a clean scan, but keying off that would break on any version that prints
    nothing, so an empty stdout with a zero exit is simply no findings."""
    sandbox(tmp_path)
    (tmp_path / "boring.txt").write_text("nothing secret here\n")
    assert sv.scan([str(tmp_path)]) == []

    real_run = subprocess.run

    def silent_success(cmd, **kw):  # gitleaks that completes but prints nothing
        if "gitleaks" in cmd[0] and "dir" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real_run(cmd, **kw)

    sv.subprocess.run = silent_success
    try:
        assert sv.scan_root(tmp_path) == ([], []), "empty stdout with exit 0 is a clean scan"
    finally:
        sv.subprocess.run = real_run

    def noisy_failure(cmd, **kw):  # gitleaks that dies
        if "gitleaks" in cmd[0] and "dir" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "FTL something broke")
        return real_run(cmd, **kw)

    sv.subprocess.run = noisy_failure
    try:
        raised = False
        try:
            sv.scan_root(tmp_path)
        except RuntimeError as e:
            raised = "something broke" in str(e)
        assert raised, "a non-zero exit must raise even though stdout was empty too"
    finally:
        sv.subprocess.run = real_run


def test_a_scanner_failure_is_loud_not_an_empty_result(tmp_path: Path):
    """A broken config or a missing binary must never read as "you are clean"."""
    sandbox(tmp_path)
    broken = tmp_path / "broken.toml"
    broken.write_text("this is not valid toml [[[\n")
    original, sv.CONFIG_FILE = sv.CONFIG_FILE, broken
    try:
        raised = False
        try:
            sv.scan([str(tmp_path)])
        except RuntimeError as e:
            raised = "gitleaks failed" in str(e)
        assert raised, "when every root fails, scan must raise rather than return []"
    finally:
        sv.CONFIG_FILE = original


def test_suggested_action_never_defaults_to_removing_a_file_you_need():
    cred = finding("/home/u/project/.env", FAKE_STRIPE)
    key = finding("/home/u/.ssh/id_ed25519", FAKE_STRIPE)
    pem = finding("/home/u/certs/server.pem", FAKE_STRIPE)
    rc = finding("/home/u/.zshrc", FAKE_STRIPE)
    settings = finding("/home/u/.cursor/settings.json", FAKE_STRIPE)
    hist = finding("/home/u/.zsh_history", FAKE_STRIPE)
    assert [f.suggested for f in (cred, key, pem)] == ["remove"] * 3
    assert [f.suggested for f in (rc, settings, hist)] == ["redact"] * 3


# Every allowlisted tree in gitleaks.toml. A typo in one of those regexes fails
# silently, so each pattern gets a planted secret here.
GENERATED_TREES = [
    "node_modules/p/c.env", "bower_components/p/c.env", "vendor/p/c.env", "Pods/p/c.env",
    "dbt_packages/p/c.env", ".venv/l/c.env", "venv/l/c.env", "x/site-packages/p/c.env",
    "__pycache__/c.env", ".mypy_cache/c.env", ".pytest_cache/c.env", ".tox/c.env",
    "dist/c.env", "build/c.env", "out/c.env", "target/c.env", ".next/c.env",
    ".gradle/c.env", ".terraform/c.env", "coverage/c.env", "htmlcov/c.env",
    "package-lock.json", "app.min.js",
]


def test_generated_trees_are_not_reported(tmp_path: Path):
    """A dependency cache full of other people's fixtures is not your leak."""
    sandbox(tmp_path)
    for rel in [*GENERATED_TREES, "real/service.env"]:
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"aws_access_key_id = {FAKE_AWS_ID}\n")
    paths = [Path(f.path).name for f in sv.scan([str(tmp_path)])]
    assert paths == ["service.env"], f"only the authored file should surface, got {paths}"


def test_overlapping_multiline_redactions_do_not_eat_the_file(tmp_path: Path):
    """Collapsing a block shortens the file, so a second overlapping block's line
    numbers stop meaning what gitleaks said. Before this was guarded, redacting
    two overlapping PEM-shaped findings destroyed everything between them."""
    sandbox(tmp_path)
    body = [f"line{i}\n" for i in range(1, 16)]
    target = tmp_path / "overlap.txt"
    target.write_text("".join(body))

    def block(start: int, end: int) -> sv.Finding:
        return sv.Finding(f"{target}:private-key:{start}", str(target), "private-key",
                          "d", start, end, 4.0, "".join(body[start - 1:end]))

    a, b = block(5, 10), block(8, 15)
    out = list(body)
    applied = []
    for f in sorted([a, b], key=lambda f: -f.start_line):
        out, ok = sv.redact_lines(out, f)
        applied.append(ok)

    assert applied == [True, False], "the second, now-stale block must be refused"
    # Lines 1-4 are outside every finding and must be untouched.
    assert out[:4] == body[:4]
    # Nothing is invented and nothing outside the applied block is lost.
    assert out == body[:7] + [f"{sv.PLACEHOLDER}\n"]
    assert sum(l == f"{sv.PLACEHOLDER}\n" for l in out) == 1


def test_two_single_line_secrets_on_one_line_both_get_redacted(tmp_path: Path):
    """Single-line redaction does not shift indices, so overlapping on the same
    line must still work -- the multi-line guard must not over-refuse."""
    sandbox(tmp_path)
    target = tmp_path / "pair.env"
    target.write_text(f"A={FAKE_AWS_ID} B={FAKE_STRIPE}\n")
    one = finding(str(target), FAKE_AWS_ID, line=1)
    two = finding(str(target), FAKE_STRIPE, line=1)
    two.fingerprint += ":2"

    groups = {g.key: g for g in sv.group_findings([one, two])}
    out = sv.apply_actions(groups, [{"key": k, "action": "redact"} for k in groups])
    assert all(r["ok"] for r in out["results"]), out["results"]
    text = target.read_text()
    assert FAKE_AWS_ID not in text and FAKE_STRIPE not in text
    assert text.count(sv.PLACEHOLDER) == 2


def test_a_failed_redaction_leaves_no_backup_and_does_not_touch_the_file(tmp_path: Path):
    """An orphaned stash is an extra plaintext copy of a secret we did not remove."""
    sandbox(tmp_path)
    target = tmp_path / "unchanged.env"
    target.write_text("nothing to redact here\n")
    before = target.stat().st_mtime_ns

    stale = finding(str(target), FAKE_STRIPE, line=1)  # value is not in the file
    out = act("redact", stale)

    assert not out["results"][0]["ok"]
    assert target.read_text() == "nothing to redact here\n"
    assert target.stat().st_mtime_ns == before, "an untouched file must keep its mtime"
    assert out["batch"] is None, "no batch should be recorded"
    assert not list(sv.TRASH.rglob("unchanged.env")), "no orphaned copy in the trash"


def test_a_partial_redaction_still_backs_the_file_up(tmp_path: Path):
    """One of two succeeding must still produce a recoverable original."""
    sandbox(tmp_path)
    target = tmp_path / "partial.env"
    original = f"A={FAKE_AWS_ID}\nB=plain\n"
    target.write_text(original)

    good = finding(str(target), FAKE_AWS_ID, line=1)
    stale = finding(str(target), FAKE_STRIPE, line=2)
    stale.fingerprint += ":2"
    groups = {g.key: g for g in sv.group_findings([good, stale])}
    out = sv.apply_actions(groups, [{"key": k, "action": "redact"} for k in groups])

    assert sorted(r["ok"] for r in out["results"]) == [False, True]
    assert FAKE_AWS_ID not in target.read_text()
    stashed = list(sv.TRASH.rglob("partial.env"))
    assert len(stashed) == 1 and stashed[0].read_text() == original
    assert sv.undo()["ok"] and target.read_text() == original


def test_two_applies_never_share_a_trash_batch(tmp_path: Path):
    """Second-granularity batch names collided, so two applies in the same second
    landed in one directory and a single undo put both of them back."""
    sandbox(tmp_path)
    first, second = tmp_path / "one.env", tmp_path / "two.env"
    first.write_text(f"K={FAKE_AWS_ID}\n")
    second.write_text(f"K={FAKE_STRIPE}\n")

    a = act("remove", finding(str(first), FAKE_AWS_ID))
    b = act("remove", finding(str(second), FAKE_STRIPE))
    assert a["batch"] != b["batch"], "each apply needs its own batch"
    assert sv.batches() == sorted(sv.batches()), "batch names must still sort chronologically"

    assert sv.undo()["ok"]
    assert second.exists() and not first.exists(), "undo restores only the newest batch"
    assert sv.undo()["ok"]
    assert first.exists()


def test_the_mutation_lock_is_released_even_when_apply_raises(tmp_path: Path):
    """A leaked lock deadlocks every later action, which is worse than the crash."""
    raised = False
    try:
        sv.apply_actions(None, [{"key": "x", "action": "remove"}])
    except Exception:  # noqa: BLE001
        raised = True
    assert raised
    assert not sv.MUTATE.locked(), "the lock must not survive an exception"


def test_undo_is_safe_when_the_trash_empties_underneath_it(tmp_path: Path):
    """undo listed the trash twice, so a concurrent undo between the two calls
    turned it into an IndexError instead of a clean "nothing in the trash"."""
    sandbox(tmp_path)
    assert sv.undo() == {"ok": False, "detail": "nothing in the trash"}

    target = tmp_path / "solo.env"
    target.write_text(f"K={FAKE_STRIPE}\n")
    act("remove", finding(str(target), FAKE_STRIPE))

    done, errors = [], []

    def race():
        try:
            done.append(sv.undo())
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=race) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"concurrent undo raised: {errors}"
    assert sum(r["ok"] for r in done) == 1, "exactly one undo does the work"
    assert target.exists()


def test_vendored_content_and_placeholders_are_not_reported(tmp_path: Path):
    """A real dotfile scan was 28% signal: editor extensions, downloaded plugin
    docs and YOUR_TOKEN placeholders drowned the handful of real credentials."""
    sandbox(tmp_path)

    def put(rel: str, secret: str) -> Path:
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"aws_access_key_id = {secret}\n")
        return f

    # somebody else's vendored code and downloaded docs
    for rel in (".cursor/extensions/vendor.x/extension.js",
                ".vscode/extensions/vendor.y/lib.py",
                ".dbt/wizard/.tmp/plugins/zoom/skills/guide.md",
                "ext/bundled_skills/thing/SKILL.md",
                "chats/abc/store.db-wal"):
        put(rel, FAKE_AWS_ID)

    # documentation placeholders
    for i, ph in enumerate(("YOUR_ACCESS_TOKEN", "<your-token-here>", "CHANGEME",
                            "REPLACE_ME", "${MY_TOKEN}", "1234567890abcdef",
                            "xxxxxxxxxxxx")):
        (tmp_path / f"doc{i}.md").write_text(
            f'curl -H "Authorization: Bearer {ph}" https://api.example.com\n')

    mine = put("work/service/.env", FAKE_AWS_ID)

    found = sv.scan([str(tmp_path)])
    assert [Path(f.path) for f in found] == [mine], (
        f"only the authored credential should surface, got {[f.path for f in found]}"
    )


def test_every_location_is_reported_not_a_sample(tmp_path: Path):
    """paths was capped at 40 entries. The UI said "and N more", but --json is a
    machine surface and silently dropped the rest, so a caller piping it into
    automation would miss locations that are really there."""
    sandbox(tmp_path)
    for i in range(45):
        f = tmp_path / f"copy{i:03d}" / ".env"
        f.parent.mkdir()
        f.write_text(f"K={FAKE_STRIPE}\n")

    group = sv.group_findings(sv.scan([str(tmp_path)]))[0]
    pub = group.public()
    assert pub["copies"] == 45
    assert len(pub["paths"]) == 45, f"all locations must be listed, got {len(pub['paths'])}"
    assert FAKE_STRIPE not in json.dumps(pub)


def test_all_shell_startup_files_are_scanned(tmp_path: Path):
    """An exported token lives in whichever startup file set it. Only ~/.zshrc was
    covered, so a token exported from ~/.zprofile was invisible."""
    roots = set(sv.QUICK_ROOTS)
    for rc in (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc",
               ".bash_profile", ".bash_login", ".profile",
               ".config/fish/config.fish",
               "Documents/PowerShell", "Documents/WindowsPowerShell"):
        assert rc in roots, f"{rc} is a place an export can hide"
    for hist in (".zsh_history", ".bash_history", "ConsoleHost_history.txt"):
        assert not sv.Finding("f", str(Path.home() / hist), "r", "d", 1, 1, 0.0,
                              FAKE_STRIPE).removable, "history stays redact-only"
    # and the default scope is the whole home directory, not an allow-list: every
    # root sits under home, and every non-denied top-level entry is covered
    roots = sv.default_roots()
    home = Path.home()
    assert roots and all(Path(r).is_relative_to(home) for r in roots)
    for child in home.iterdir():
        if child.is_symlink() or sv.is_skipped(str(child) + ("/" if child.is_dir() else "")):
            continue
        assert any(Path(r) == child or Path(r).is_relative_to(child) for r in roots), child


# --------------------------------------------------------------- guarantee 3: server is locked down


def send(req: urllib.request.Request) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def request(url: str, headers: dict | None = None, method: str = "GET") -> tuple[int, str]:
    return send(urllib.request.Request(url, headers=headers or {}, method=method))


def test_server_rejects_everything_without_the_right_token_host_and_origin(tmp_path: Path):
    sandbox(tmp_path)
    f = finding("/tmp/x/.env", FAKE_STRIPE)
    url = sv.serve([f], ["/tmp/x"], apply_mode=False, open_browser=False)
    base, token = url.split("/?t=")
    port = base.rsplit(":", 1)[1]

    assert request(base + "/api/findings")[0] == 403, "no token"
    assert request(base + "/api/findings?t=wrong")[0] == 403, "wrong token"
    assert request(base + f"/api/findings?t={token}", {"Host": "evil.test"})[0] == 403, "rebinding host"
    assert request(base + f"/api/findings?t={token}", {"Origin": "https://evil.test"})[0] == 403, "foreign origin"

    code, body = request(base + f"/api/findings?t={token}")
    assert code == 200
    assert FAKE_STRIPE not in body, "the API must never serve a secret value"
    assert json.loads(body)["findings"][0]["masked"] == sv.mask(FAKE_STRIPE)

    code, body = request(base + "/api/findings", {"X-SV-Token": token, "Host": f"127.0.0.1:{port}"})
    assert code == 200, "the header form of the token works too"

    # Preview mode refuses writes.
    code, body = request(base + f"/api/apply?t={token}", method="POST")
    assert code == 403 and "preview mode" in body


def test_server_never_emits_a_cors_header(tmp_path: Path):
    sandbox(tmp_path)
    url = sv.serve([], [], apply_mode=False, open_browser=False)
    base, token = url.split("/?t=")
    req = urllib.request.Request(base + f"/api/findings?t={token}")
    with urllib.request.urlopen(req, timeout=5) as r:
        assert not any(h.lower().startswith("access-control") for h in r.headers)
        assert r.headers["Cache-Control"] == "no-store"


def test_malformed_and_oversized_requests_are_refused_not_crashed(tmp_path: Path):
    sandbox(tmp_path)
    url = sv.serve([], [], apply_mode=True, open_browser=False)
    base, token = url.split("/?t=")

    req = urllib.request.Request(base + f"/api/apply?t={token}", data=b"not json", method="POST")
    assert send(req)[0] == 400

    req = urllib.request.Request(base + f"/api/apply?t={token}", data=b'"a string"', method="POST")
    assert send(req)[0] == 400

    req = urllib.request.Request(base + f"/api/apply?t={token}", method="POST",
                                 data=b"{}", headers={"Content-Length": "2000000"})
    assert send(req)[0] == 413


def test_scan_json_output_is_grouped_and_carries_no_values(tmp_path: Path):
    """--json is the scriptable surface, so it must agree with the table and stay clean."""
    sandbox(tmp_path)
    for tree in ("a", "b"):
        f = tmp_path / tree / ".env"
        f.parent.mkdir()
        f.write_text(f"K={FAKE_STRIPE}\n")

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        sv.main(["scan", "--json", "--root", str(tmp_path)])
    payload = out.getvalue()

    doc = json.loads(payload)
    groups = doc["findings"]
    assert len(groups) == 1 and groups[0]["copies"] == 2
    assert FAKE_STRIPE not in payload
    assert "key" in groups[0] and "paths" in groups[0]
    assert "suppressed" in doc, "the machine surface must report what was filtered too"
    assert doc["failures"] == [] and doc["warnings"] == []


def test_a_non_ascii_token_is_refused_not_a_crash(tmp_path: Path):
    """hmac.compare_digest raises TypeError on a non-ASCII str, so comparing the
    decoded query token as a string turned a bad token into a 500."""
    sandbox(tmp_path)
    url = sv.serve([], [], apply_mode=False, open_browser=False)
    base, token = url.split("/?t=")

    for bad in ("%C3%A9caf%C3%A9", "caf%C3%A9", "%F0%9F%92%A9"):
        code, _ = request(f"{base}/api/findings?t={bad}")
        assert code == 403, f"non-ascii token {bad} should be refused, got {code}"

    code, _ = request(base + f"/api/findings?t={token}")
    assert code == 200, "the real token still works"


def test_grouping_keys_on_the_whole_digest(tmp_path: Path):
    """A 32-bit prefix collides about once in a million at this scale, and the
    consequence is removing a different secret's files."""
    f = finding("/x/.env", FAKE_STRIPE)
    assert len(f.digest) == 64 and f.sha8 == f.digest[:8]
    group = sv.group_findings([f])[0]
    assert group.key == f.digest, "the group key must be the full digest"
    assert group.public()["sha8"] == f.sha8, "the short form is still shown"
    assert FAKE_STRIPE not in json.dumps(group.public())


def test_an_empty_batch_is_not_treated_as_restorable(tmp_path: Path):
    """A stale empty directory made undo report restoring nothing as success."""
    sandbox(tmp_path)
    stale = sv.TRASH / "20260101T000000.000000Z" / "files"
    stale.mkdir(parents=True)
    assert sv.batches() == [], "an empty batch is not a batch"
    assert sv.undo() == {"ok": False, "detail": "nothing in the trash"}

    target = tmp_path / "real.env"
    target.write_text(f"K={FAKE_STRIPE}\n")
    act("remove", finding(str(target), FAKE_STRIPE))
    assert len(sv.batches()) == 1, "the stale empty one is still ignored"
    assert sv.undo()["ok"] and target.exists()


def test_an_oserror_from_the_scanner_is_a_failure_not_a_crash(tmp_path: Path):
    """The binary is resolved once, so it can vanish or lose its execute bit before
    it runs. subprocess.run then raises OSError, which is not a RuntimeError."""
    sandbox(tmp_path)
    (tmp_path / "s.env").write_text(f"k = {FAKE_AWS_ID}\n")

    real_run = subprocess.run

    def gone(cmd, **kw):
        if "gitleaks" in cmd[0] and "dir" in cmd:
            raise OSError(8, "Exec format error")
        return real_run(cmd, **kw)

    sv.subprocess.run = gone
    try:
        raised = False
        try:
            sv.scan([str(tmp_path)])
        except RuntimeError as e:
            raised = "could not run gitleaks" in str(e)
        assert raised, "an OSError must surface as a scan failure, not escape the scan"
    finally:
        sv.subprocess.run = real_run


def test_one_bad_root_does_not_discard_the_others(tmp_path: Path):
    """A permission error on one root must not throw away what every other root
    found, and must not pass unnoticed either."""
    sandbox(tmp_path)
    good = tmp_path / "good"
    good.mkdir()
    (good / "svc.env").write_text(f"aws_access_key_id = {FAKE_AWS_ID}\n")
    bad = tmp_path / "bad"
    bad.mkdir()

    real_root = sv.scan_root

    def flaky(root: Path):
        if root.name == "bad":
            raise RuntimeError(f"gitleaks failed on {root}: boom")
        return real_root(root)

    sv.scan_root = flaky
    try:
        failures: list[str] = []
        found = sv.scan([str(good), str(bad)], failures=failures)
        assert len(found) == 1, "the healthy root's findings survive"
        assert failures and "bad" in failures[0], "the failure is reported to the caller"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = sv.main(["scan", "--json", "--root", str(good), "--root", str(bad)])
        assert code == 1, "a partial scan is not a clean exit"
        assert json.loads(out.getvalue())["failures"], "and the machine surface says why"
    finally:
        sv.scan_root = real_root


def test_rescan_reasks_git_so_a_committed_badge_cannot_go_stale(tmp_path: Path):
    """git_tracked is cached for the life of the process. Without clearing it, a
    file committed between scans keeps reporting untracked."""
    sandbox(tmp_path)
    repo = tmp_path / "r"
    repo.mkdir()
    run = lambda *a: subprocess.run(a, cwd=repo, capture_output=True, check=True)
    run("git", "init", "-q")
    run("git", "config", "user.email", "t@t.test")
    run("git", "config", "user.name", "t")
    target = repo / "later.env"
    target.write_text(f"k = {FAKE_STRIPE}\n")

    sv.clear_git_cache()
    assert sv.scan([str(repo)])[0].tracked is False

    run("git", "add", "later.env")
    run("git", "commit", "-q", "-m", "committed now")

    assert sv.scan([str(repo)])[0].tracked is False, "the cache is why this is stale"
    sv.clear_git_cache()  # what /api/rescan now does
    assert sv.scan([str(repo)])[0].tracked is True


def test_rescan_answers_with_an_error_when_every_root_fails(tmp_path: Path):
    """scan raises when nothing could be read. The handler must turn that into a
    response, not drop the connection with no reply at all."""
    sandbox(tmp_path)
    url = sv.serve([], [str(tmp_path)], apply_mode=True, open_browser=False)
    base, token = url.split("/?t=")

    real_root = sv.scan_root
    sv.scan_root = lambda root: (_ for _ in ()).throw(RuntimeError("gitleaks failed: nope"))
    try:
        req = urllib.request.Request(base + f"/api/rescan?t={token}", data=b"{}", method="POST")
        code, body = send(req)
        assert code == 503, f"expected a 503, got {code}"
        assert "scan failed" in body and "nope" in body
    finally:
        sv.scan_root = real_root

    req = urllib.request.Request(base + f"/api/rescan?t={token}", data=b"{}", method="POST")
    assert send(req)[0] == 200, "a healthy rescan still works afterwards"


def test_the_cli_reports_a_total_scan_failure_instead_of_a_traceback(tmp_path: Path):
    sandbox(tmp_path)
    real_root = sv.scan_root
    sv.scan_root = lambda root: (_ for _ in ()).throw(RuntimeError("gitleaks failed: nope"))
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            code = sv.main(["scan", "--root", str(tmp_path)])
    finally:
        sv.scan_root = real_root
    assert code == 2 and "scan failed" in err.getvalue()


def test_roots_that_do_not_exist_are_an_error_not_a_clean_bill(tmp_path: Path):
    """A typo in --root returned [], which reads as "your machine is clean"."""
    sandbox(tmp_path)
    raised = False
    try:
        sv.scan([str(tmp_path / "nope"), str(tmp_path / "also-nope")])
    except RuntimeError as e:
        raised = "none of the requested roots exist" in str(e)
    assert raised

    # A root that is simply absent among others that are present is fine: the
    # defaults list many paths that only some machines have.
    real = tmp_path / "here"
    real.mkdir()
    (real / "svc.env").write_text(f"k = {FAKE_AWS_ID}\n")
    assert len(sv.scan([str(real), str(tmp_path / "missing")])) == 1

    assert sv.scan([]) == [], "no roots requested at all is not an error"


def test_concurrent_scans_do_not_clobber_each_others_failures(tmp_path: Path):
    """Failures used to live in a module global, so one scan clearing it while
    another was mid-flight lost the other's result. Each caller owns its list."""
    sandbox(tmp_path)
    good = tmp_path / "good"
    good.mkdir()
    (good / "s.env").write_text(f"k = {FAKE_AWS_ID}\n")
    bad = tmp_path / "bad"
    bad.mkdir()

    real_root = sv.scan_root

    def flaky(root: Path):
        if root.name == "bad":
            raise RuntimeError(f"gitleaks failed on {root}: boom")
        return real_root(root)

    sv.scan_root = flaky
    errors, seen = [], []

    def race():
        mine: list[str] = []
        try:
            sv.scan([str(good), str(bad)], failures=mine)
            seen.append(mine)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    try:
        threads = [threading.Thread(target=race) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sv.scan_root = real_root

    assert not errors, errors
    assert all(len(f) == 1 for f in seen), f"each scan sees exactly its own failure: {seen}"


MALFORMED_ACTIONS = [
    None, "string", 42, True, {"a": 1}, [None], ["x"], [42], [[]],
    [{}], [{"key": None}], [{"key": ""}], [{"key": "k"}],
    [{"action": "remove"}], [{"key": "k", "action": None}],
    [{"key": "k", "action": "rm -rf /"}], [{"key": 5, "action": "remove"}],
    [{"key": "ok", "action": "remove"}, None],
]


def test_every_malformed_action_payload_is_rejected_not_crashed(tmp_path: Path):
    """The apply endpoint takes JSON off the wire. One report was about
    {"actions": null}; the same shape of bug covered most of these."""
    sandbox(tmp_path)
    for bad in MALFORMED_ACTIONS:
        try:
            sv.apply_actions({}, bad)
        except ValueError:
            pass
        except Exception as e:  # noqa: BLE001
            raise AssertionError(f"{bad!r} raised {type(e).__name__}, expected ValueError") from None
        else:
            raise AssertionError(f"{bad!r} should not have been accepted")
        assert not sv.MUTATE.locked(), f"the lock leaked while rejecting {bad!r}"


def test_the_apply_endpoint_answers_400_on_a_malformed_payload(tmp_path: Path):
    sandbox(tmp_path)
    url = sv.serve([], [], apply_mode=True, open_browser=False)
    base, token = url.split("/?t=")

    for bad in ('{"actions": null}', '{"actions": "nope"}', '{"actions": [null]}',
                '{"actions": [{"key": "k", "action": "sudo"}]}', "{}"):
        req = urllib.request.Request(base + f"/api/apply?t={token}",
                                     data=bad.encode(), method="POST")
        code, body = send(req)
        assert code == 400, f"{bad} should be a 400, got {code} {body[:120]}"

    req = urllib.request.Request(base + f"/api/apply?t={token}",
                                 data=b'{"actions": []}', method="POST")
    assert send(req)[0] == 200, "an empty action list is valid and does nothing"


# --------------------------------------------------------------- guarantee 4: no network


def test_the_scanner_has_no_outbound_network_capability():
    """Still structural, not a flag. The scanner, the local server and the UI
    cannot make a request even if something asked them to: live verification lives
    in verify.py, which secret_vacuum.py imports only inside the one function that
    --verify live reaches."""
    source = Path(sv.__file__).read_text()
    for banned in ("import requests", "import urllib.request", "from urllib.request",
                   "import http.client", "import socket", "urlopen("):
        assert banned not in source, f"secret_vacuum.py must not reference {banned}"
    assert source.count("import verify") == 1, "verify must not become a module-level import"
    assert "    import verify" in source, "and it must stay inside the function"


def test_a_verifier_may_only_talk_to_the_issuer_of_the_credential():
    """A verifier that can be pointed anywhere is an exfiltration primitive."""
    import verify
    for rule, (host, url, _headers) in verify.VERIFIERS.items():
        assert url.startswith(f"https://{host}/"), f"{rule} targets {url}, not {host}"
    assert verify.destinations(["github-pat", "stripe-access-token", "nonexistent"]) == [
        "api.github.com", "api.stripe.com"]


def test_verification_is_off_unless_asked_for(tmp_path: Path):
    sandbox(tmp_path)
    (tmp_path / "a.env").write_text(f"K={FAKE_STRIPE}\n")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        sv.main(["scan", "--json", "--root", str(tmp_path)])
    doc = json.loads(out.getvalue())
    assert doc["findings"][0]["live"] == "", "a default scan must never have asked anyone"


def test_a_throttled_check_is_unknown_not_revoked():
    """429 says the provider would not answer, not that the key is dead. Reporting
    it as revoked tells someone a live credential is safe to leave alone."""
    import verify

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def throttled(_req, timeout=0):
        raise urllib.error.HTTPError("u", 429, "Too Many Requests", {}, None)

    def rejected(_req, timeout=0):
        raise urllib.error.HTTPError("u", 401, "Unauthorized", {}, None)

    def offline(_req, timeout=0):
        raise OSError("network is unreachable")

    assert verify.verify("github-pat", "x", opener=throttled)[0] == "unknown"
    assert verify.verify("github-pat", "x", opener=rejected)[0] == "revoked"
    assert verify.verify("github-pat", "x", opener=offline)[0] == "unknown"
    assert verify.verify("github-pat", "x", opener=lambda *a, **k: Resp())[0] == "live"
    assert verify.verify("no-such-rule", "x", opener=offline)[0] == "unknown"


def test_a_honeytoken_is_never_verified():
    """A canary exists so that any use raises an alarm. Verifying one IS the alarm,
    and the alarm would say this machine is compromised."""
    import verify
    # A canary is built to be indistinguishable from a real credential, so the
    # value is not the signal. The path is, and so is a registry the owner keeps.
    assert verify.is_canary("x", "/x/from-canarytokens.org/creds")
    assert verify.is_canary("x", "/home/d/.aws/honeytoken-profile")
    assert not verify.is_canary(FAKE_STRIPE, "/x/.env"), "an unknown value is treated as real"
    reg = {verify._sha8(FAKE_STRIPE)}
    assert verify.is_canary(FAKE_STRIPE, "/x/.env", reg), "the owner can mark one"


def test_offline_checks_separate_expired_from_plausible():
    import base64 as b64
    enc = lambda d: b64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    jwt = lambda exp: f"{enc({'alg': 'HS256'})}.{enc({'sub': 'a', 'exp': exp})}.c2ln"
    now = int(time.time())
    assert sv.offline_check(jwt(now - 86400))[0] == "expired"
    assert sv.offline_check(jwt(now + 86400))[0] == "live-shape"
    assert sv.offline_check(FAKE_AWS_ID)[0] == "live-shape"
    assert sv.offline_check("just some high entropy text here")[0] == "unknown"
    assert sv.offline_check("aaaa.bbbb.cccc")[0] == "malformed"


def test_a_live_credential_sorts_above_a_merely_present_one(tmp_path: Path):
    """The point of verification is triage order, not a badge."""
    dead = finding("/x/a.env", "sk_" + "live_dead000000000000000")
    alive = finding("/x/b.env", "sk_" + "live_alive00000000000000")
    alive.live = ("live", "accepted")
    dead.live = ("revoked", "rejected")
    order = [g.lead.live[0] for g in sv.group_findings([dead, alive])]
    assert order == ["live", "revoked"], order


# --------------------------------------------------------------- end to end, real gitleaks


def test_real_gitleaks_finds_a_planted_secret_and_the_round_trip_clears_it(tmp_path: Path):
    sandbox(tmp_path)
    root = tmp_path / "fixture"
    root.mkdir()
    (root / "config.env").write_text(f"aws_access_key_id = {FAKE_AWS_ID}\n")

    found = sv.scan([str(root)])
    assert found, "gitleaks should flag a plausible AWS key id"
    f = next(x for x in found if x.secret == FAKE_AWS_ID)
    assert f.rule == "aws-access-token" and not f.tracked

    act("remove", f)
    assert sv.scan([str(root)]) == [], "rescan is clean once the file is gone"

    sv.undo()
    assert len(sv.scan([str(root)])) == 1, "and the finding is back after undo"


def test_ignoring_a_finding_hides_it_from_the_next_scan(tmp_path: Path):
    sandbox(tmp_path)
    root = tmp_path / "fixture2"
    root.mkdir()
    (root / "app.env").write_text(f"stripe = {FAKE_STRIPE}\n")

    found = sv.scan([str(root)])
    assert found
    sv.add_ignore(found[0])
    assert sv.scan([str(root)]) == [], ("an ignored value must stay gone: the fingerprint "
                                        "stops gitleaks, the sv: digest stops our parsers")


def test_tracked_files_are_flagged_as_committed(tmp_path: Path):
    sandbox(tmp_path)
    repo = tmp_path / "repo2"
    repo.mkdir()
    run = lambda *a: subprocess.run(a, cwd=repo, capture_output=True, check=True)
    run("git", "init", "-q")
    run("git", "config", "user.email", "t@t.test")
    run("git", "config", "user.name", "t")
    (repo / "committed.env").write_text(f"key = {FAKE_STRIPE}\n")
    (repo / "loose.env").write_text(f"key2 = {FAKE_AWS_ID}\n")
    run("git", "add", "committed.env")
    run("git", "commit", "-q", "-m", "x")

    sv.clear_git_cache()
    by_name = {Path(f.path).name: f for f in sv.scan([str(repo)])}
    assert by_name["committed.env"].tracked is True
    assert by_name["loose.env"].tracked is False


def test_a_missing_binary_raises_instead_of_exiting_the_process():
    """_binary runs inside worker threads and inside request handlers. sys.exit
    there raises SystemExit, which the scan loop does not catch (it is not an
    Exception) and which kills the caller with a traceback instead of a message."""
    try:
        sv._binary("secret-vacuum-no-such-binary")
    except SystemExit:
        raise AssertionError("sys.exit from a worker thread does not exit cleanly")
    except FileNotFoundError as e:
        assert "not found on PATH" in str(e)
    else:
        raise AssertionError("a missing binary must fail")


def test_a_missing_scanner_reads_as_a_scan_failure(tmp_path: Path):
    """gitleaks absent must surface as the same loud scan failure as any other,
    never as an empty result and never as a SystemExit out of a worker."""
    sandbox(tmp_path)
    (tmp_path / "s.env").write_text(f"k = {FAKE_AWS_ID}\n")
    real_which = sv.shutil.which
    sv.shutil.which = lambda n: None if n == "gitleaks" else real_which(n)
    try:
        detail = ""
        try:
            sv.scan([str(tmp_path)])
        except SystemExit:
            raise AssertionError("a worker thread must not try to exit the process")
        except RuntimeError as e:
            detail = str(e)
        assert "gitleaks not found on PATH" in detail, detail
    finally:
        sv.shutil.which = real_which


def test_a_filesystem_error_in_a_route_answers_the_request():
    """Every route touches the filesystem. A handler that raises OSError without
    the guard drops the connection, so the UI shows nothing at all -- including
    after a partial apply that already moved files into the trash."""
    sent = {}

    class Stub:
        _guard = sv.Handler._guard

        def _json(self, payload, code=200):
            sent.update(payload=payload, code=code)

    def boom():
        raise PermissionError(13, "Permission denied")

    Stub()._guard(boom)
    assert sent["code"] == 500, sent
    assert "PermissionError" in sent["payload"]["error"], sent

    def bad_value():
        raise ValueError("not an OSError")

    Stub()._guard(bad_value)
    assert sent["code"] == 500 and "ValueError" in sent["payload"]["error"], sent


def test_an_unexpected_report_shape_is_a_scan_failure(tmp_path: Path):
    """group_findings indexes the report directly. If a future gitleaks renames a
    field, that must read as a scan failure, not a KeyError out of the CLI or a
    request dropped half way through."""
    sandbox(tmp_path)
    (tmp_path / "s.env").write_text(f"k = {FAKE_AWS_ID}\n")
    real_run = subprocess.run

    class Fake:
        returncode = 0
        stderr = ""
        stdout = json.dumps([{"Fingerprint": "f", "File": "x", "Description": "d",
                              "StartLine": 1, "EndLine": 1, "Secret": "s"}])

    def renamed(cmd, **kw):
        return Fake() if "gitleaks" in cmd[0] and "dir" in cmd else real_run(cmd, **kw)

    sv.subprocess.run = renamed
    try:
        detail = ""
        try:
            sv.scan([str(tmp_path)])
        except RuntimeError as e:
            detail = str(e)
        assert "missing RuleID" in detail, detail
    finally:
        sv.subprocess.run = real_run


def test_a_rescan_never_tears_a_snapshot(tmp_path: Path):
    """snapshot does real work between reading the findings and reading the failure
    list. Published as separate keys, a rescan lands in that window and the page
    shows one scan's findings beside another's failures: with the two-lookup shape
    this tears on roughly half of all snapshots, so a machine with roots that could
    not be read renders as fully scanned and clean."""
    sandbox(tmp_path)
    gens = [
        sv._scan_state(
            [finding(str(tmp_path / f"g{g}.env"), FAKE_AWS_ID, line=i) for i in range(1, 300)],
            [f"gen{g}"],
        )
        for g in (0, 1)
    ]

    class Stub:
        snapshot = sv.Handler.snapshot
        state = {"scan": gens[0], "roots": [str(tmp_path)], "apply": False,
                 "gitleaks": "test", "token": "t", "port": 1}

    stub, stop, torn = Stub(), [False], []

    def flip():
        i = 0
        while not stop[0]:
            stub.state["scan"] = gens[i % 2]
            i += 1

    writer = threading.Thread(target=flip, daemon=True)
    writer.start()
    try:
        for _ in range(60):
            snap = stub.snapshot()
            want = "gen0" if "g0.env" in snap["findings"][0]["paths"][0] else "gen1"
            if snap["failures"] != [want]:
                torn.append(snap["failures"])
    finally:
        stop[0] = True
        writer.join()
    assert not torn, torn[:3]


# ----------------------------------------------------- portability of the delete path


def test_a_trash_destination_never_escapes_its_batch(tmp_path: Path):
    """The old encoding stripped a leading slash, which does nothing to a Windows
    path. Joining a rooted path discards everything left of it, so the computed
    trash destination WAS the original file and the move was a no-op recorded as a
    success. Checked for every root shape, from a POSIX machine, because a Windows
    runner is not in the loop on every commit."""
    from pathlib import PurePosixPath, PureWindowsPath
    cases = [
        (PureWindowsPath, r"C:\Users\dev\project\.env"),
        (PureWindowsPath, r"D:\x\y.pem"),
        (PureWindowsPath, r"\\server\share\dev\.env"),
        (PurePosixPath, "/home/dev/project/.env"),
        (PurePosixPath, "/Users/dev/.aws/credentials"),
    ]
    for flavour, raw in cases:
        rel = sv.trash_rel(raw, flavour=flavour)
        assert not rel.is_absolute(), f"{raw} escaped the batch as {rel}"
        assert ".." not in rel.parts, f"{raw} could climb out of the batch"
        back = sv.trash_abs_pure(rel, windows=flavour is PureWindowsPath)
        assert back == flavour(raw), f"{raw} restored to {back}"


def test_posix_trash_layout_is_unchanged(tmp_path: Path):
    """Batches written by earlier versions still restore, so the encoding change
    cannot strand a file someone already moved to the trash."""
    from pathlib import PurePosixPath
    assert sv.trash_rel("/home/dev/x.env", flavour=PurePosixPath) == PurePosixPath("home/dev/x.env")


def test_history_files_are_redact_only_on_every_platform(tmp_path: Path):
    """The guard used to test for "/.bash_history" as a suffix, which no Windows
    path contains, so on Windows the whole-file delete was offered for a shell
    history. PowerShell history was never covered at all."""
    for raw in (r"C:\Users\dev\.bash_history", "/home/dev/.bash_history",
                r"C:\Users\d\AppData\Roaming\Microsoft\Windows\PowerShell"
                r"\PSReadLine\ConsoleHost_history.txt"):
        f = finding(raw, FAKE_STRIPE)
        assert not f.removable, f"{raw} must never be removable as a whole file"
        assert f.suggested == "redact"


def test_credential_files_are_recognised_with_either_separator(tmp_path: Path):
    for raw in (r"C:\Users\dev\project\.env", "/home/dev/project/.env",
                r"C:\Users\dev\.aws\credentials", r"C:\certs\server.pem"):
        assert finding(raw, FAKE_STRIPE).suggested == "remove", raw


def test_no_authors_home_directory_is_baked_into_the_tool(tmp_path: Path):
    """~/Documents/GitHub was hardcoded in the defaults: my folder, shipped in a
    public tool, so everyone else got a root that does not exist while their own
    code was never scanned."""
    src = Path(sv.__file__).read_text()
    assert str(Path.home()) not in src, "this machine's home directory is in the source"
    assert "Documents/GitHub" not in src, "one person's code folder is not a default"
    # Every curated root is relative to whatever home the tool runs as.
    for r in sv.QUICK_ROOTS:
        assert not r.startswith(("/", "~", "\\")) and ":" not in r, f"{r} is not portable"
    for p in sv.SPLIT:
        assert not p.startswith(("/", "~", "\\")) and "GitHub" not in p, f"{p} names someone's folder"
    assert all(Path(r).is_relative_to(Path.home()) for r in sv.default_roots())


# ----------------------------------------------------- suppression is visible


def test_a_context_filter_never_overrules_a_typed_rule(tmp_path: Path):
    """The bug this whole layer exists for. An S3 presigned URL is an expiring
    signature, so a filter suppressed it -- but the URL carries a real AKIA key id,
    and the typed aws-access-token hit for that id was suppressed along with it.
    The scan then reported the file clean."""
    url = "https://b.s3.amazonaws.com/k?X-Amz-Credential=" + FAKE_AWS_ID + "/20260101/us-east-1"
    akia = finding("/x/terraform.tfstate", FAKE_AWS_ID)
    akia.rule, akia.match = "aws-access-token", url
    signature = finding("/x/terraform.tfstate", "9f2c1a" * 10)
    signature.rule = "generic-api-key"
    signature.match = "X-Amz-" + "Signature=" + "9f2c1a" * 10

    kept, dropped = sv.partition([akia, signature])
    assert [f.rule for f in kept] == ["aws-access-token"], "the key id must survive"
    assert [f.suppressed_by for f in dropped] == ["presigned-url"]


def test_every_drop_is_counted_and_attributed(tmp_path: Path):
    """A scan that filtered everything and a scan that found nothing used to print
    exactly the same thing."""
    noise = [finding("/x/.env", v) for v in ("YOUR_TOKEN_HERE", "${SOME_VAR}", "xxxxxxxxxx")]
    real = finding("/x/.env", FAKE_STRIPE)
    kept, dropped = sv.partition(noise + [real])
    assert len(kept) == 1 and len(dropped) == 3
    rows = sv.suppression_summary(dropped)
    assert sum(r["count"] for r in rows) == 3
    assert all(r["reason"] and r["rule"] for r in rows), "a drop without a reason is invisible again"


def test_no_filter_reports_what_the_suppressors_would_drop(tmp_path: Path):
    sandbox(tmp_path)
    (tmp_path / ".env").write_text(f"K={FAKE_STRIPE}\n")
    kept, _ = sv.partition([finding("/x/.env", "YOUR_TOKEN_HERE")])
    assert not kept, "suppressed by default"
    saved = list(sv.SUPPRESSORS)
    sv.SUPPRESSORS.clear()
    try:
        kept, dropped = sv.partition([finding("/x/.env", "YOUR_TOKEN_HERE")])
        assert len(kept) == 1 and not dropped, "--no-filter must report everything"
    finally:
        sv.SUPPRESSORS[:] = saved


def test_the_ui_payload_carries_the_suppression_summary(tmp_path: Path):
    sandbox(tmp_path)
    dropped = [finding("/x/.env", "YOUR_TOKEN_HERE")]
    sv.partition(dropped)
    state = sv._scan_state([finding(str(tmp_path / "a.env"), FAKE_STRIPE)], [], dropped)
    assert state["suppressed"] and state["suppressed"][0]["count"] == 1


# ----------------------------------------------------- schema parsers


def test_terraform_state_secrets_are_found_where_patterns_cannot_see_them(tmp_path: Path):
    """State holds outputs and attributes in plaintext, frequently base64, which
    defeats entropy scoring. On a real state file gitleaks reported nothing."""
    tok = "ZXlKaGJHY2lPaUpJVXpJMU5" + "pSjkuZm9vYmFyYmF6cXV4"
    doc = {"resources": [{"instances": [{"attributes": {
        "token": tok * 4,
        "authentication_mode": "API_AND_CONFIG_MAP",
        "data": {"AB_JWT_SIGNATURE_SECRET": "c2lnbmluZ3Nl" + "Y3JldHZhbHVlaGVyZQ==",
                 "instance-admin-password": "Y29ycmVjdGhv" + "cnNlYmF0dGVyeQ=="},  # gitleaks:allow
        "region": "us-east-1", "bucket": "my-state-bucket"}}]}]}
    f = tmp_path / "terraform.tfstate"
    f.write_text(json.dumps(doc, indent=1))
    found = sv.parse_tfstate(f, f.read_text())
    names = {x.description.split(" in ")[0] for x in found}
    assert names == {"token", "AB_JWT_SIGNATURE_SECRET", "instance-admin-password"}, names
    assert "authentication_mode" not in names, "an enum constant is configuration, not a credential"


def test_terraform_state_is_reported_but_never_edited(tmp_path: Path):
    """A line-level replace leaves the JSON parseable and the state no longer
    describing reality, so the next apply destroys and recreates. Deleting the file
    is worse. Report it; the only honest action is rotation."""
    sandbox(tmp_path)
    state = tmp_path / "terraform.tfstate"
    state.write_text(json.dumps({"outputs": {"password": {"value": FAKE_STRIPE}}}))
    f = finding(str(state), FAKE_STRIPE)
    assert not f.editable and not f.removable
    assert f.suggested == "ignore"
    # and the grouped row the UI actually renders, which had its own default
    g = sv.group_findings([f])[0]
    assert not g.editable and g.suggested == "ignore", g.public()["suggested"]
    before = state.read_text()
    for action in ("remove", "redact"):
        out = act(action, f)
        assert not out["results"][0]["ok"]
        assert "rotate" in out["results"][0]["detail"]
    assert state.read_text() == before, "state must be untouched by either action"


def test_a_redaction_that_breaks_a_structured_file_is_rolled_back(tmp_path: Path):
    """Redaction is a line-level string replace. Inside a JSON document that can
    leave something that no longer parses, and a broken kubeconfig is a worse
    outcome than the redacted line was a good one."""
    sandbox(tmp_path)
    target = tmp_path / "app.json"
    # the value spans the quotes, so replacing it leaves an unterminated string
    target.write_text('{\n "k": "' + FAKE_STRIPE + '"\n}\n')
    original = target.read_text()
    f = finding(str(target), FAKE_STRIPE + '"', line=2)
    out = act("redact", f)
    assert target.read_text() == original, "the original must come back"
    assert not out["results"][0]["ok"]
    assert "broke the file" in out["results"][0]["detail"], out["results"][0]
    # A rolled-back edit must leave nothing behind claiming it happened, or undo
    # will later "restore" a file that was never changed over whatever is there.
    assert sv.batches() == [], "no batch should survive a fully rolled-back apply"
    assert sv.undo()["ok"] is False


def test_the_parse_check_matches_names_a_suffix_lookup_would_miss(tmp_path: Path):
    """A file called `.json` has no suffix, and terraform.tfstate.backup has
    `.backup`, so a suffix lookup skips the check on the files most worth it."""
    for name in ("app.json", ".json", "terraform.tfstate.backup", "terraform.tfstate"):
        broken = tmp_path / name
        broken.write_text("{ not json")
        assert sv._parse_error(broken), f"{name} should be checked"
        broken.write_text('{"ok": 1}')
        assert not sv._parse_error(broken), f"{name} parses now"
    plain = tmp_path / "notes.txt"
    plain.write_text("{ not json")
    assert not sv._parse_error(plain), "an unstructured file has no contract to break"


def test_docker_registry_auth_is_decoded(tmp_path: Path):
    """auths[].auth is base64 of user:password, not encryption. gitleaks sees one
    opaque blob."""
    import base64 as b64
    blob = b64.b64encode(b"AWS:hunter2hunter2hunter2").decode()
    f = tmp_path / "config.json"
    f.write_text(json.dumps({"auths": {"registry.example.com": {"auth": blob}}}))
    found = sv.parse_docker_config(f, f.read_text())
    assert len(found) == 1
    assert found[0].secret == "hunter2hunter2hunter2"
    assert "registry.example.com" in found[0].description


def test_kubeconfig_credentials_are_parsed(tmp_path: Path):
    f = tmp_path / "config"
    f.write_text(
        "apiVersion: v1\nusers:\n- name: admin\n  user:\n"
        "    token: abcdefghijklmnopqrstuvwxyz012345\n"
        "- name: certuser\n  user:\n    client-key-data: LS0tLS1CRUdJTiBQUklWQVRF\n")
    found = sv.parse_kubeconfig(f, f.read_text())
    kinds = {x.description.split(" for ")[0] for x in found}
    assert kinds == {"token", "client-key-data"}, kinds
    assert all(x.detector == "schema" for x in found)


def test_container_definitions_with_literal_secrets_are_found(tmp_path: Path):
    d = tmp_path / "Dockerfile"
    d.write_text("FROM alpine\nENV API_TOKEN=s3cretvalue0123456789\nENV APP_PORT=8080\n")
    found = sv.parse_container_env(d, d.read_text())
    assert [x.description.split(" set ")[0] for x in found] == ["API_TOKEN"]


def test_credential_file_assignments_beat_the_keyword_list(tmp_path: Path):
    """gitleaks' generic rule keys off the variable name, so cs= (a client secret)
    and setup_token= are invisible. In a .env the file name has already said what
    the values are -- but a key that announces it is public stays out."""
    f = tmp_path / ".env"
    f.write_text(
        "cid=abcdef0123456789abcdef\n"
        "cs=sUp3rS3cr3t" + "Cl13ntV4lu3\n"
        "setup_" + "token=pnu_0123456789abcdefghij\n"  # gitleaks:allow
        "VITE_SUPABASE_URL=https://xyz.supabase.co\n"
        "VITE_SUPABASE_ANON_" + "KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\n"  # gitleaks:allow
        "VITE_TURNSTILE_SITE_KEY=0x4AAAAAAADnPIDROlWd9Tm\n"
        "APP_NAME=my-application-name\n"
        "# comment=shouldnotmatch0123456\n")
    names = {x.description.split(" in ")[0] for x in sv.parse_assignments(f, f.read_text())}
    assert {"cs", "setup_token"} <= names, f"missed a real credential: {names}"
    assert not names & {"VITE_SUPABASE_URL", "VITE_SUPABASE_ANON_KEY",
                        "VITE_TURNSTILE_SITE_KEY", "APP_NAME", "comment"}, names


def test_a_parser_that_raises_never_loses_the_scan(tmp_path: Path):
    """A bug in one parser must not cost the findings from every other file."""
    bad = tmp_path / "terraform.tfstate"
    bad.write_text("{ this is not json at all")
    assert sv.parse_file(bad) == []
    good = tmp_path / ".env"
    good.write_text(f"TOKEN={FAKE_STRIPE}\n")
    assert sv.parse_file(good), "the next file still parses"


# ----------------------------------------------------- what cannot be deleted


def test_an_environment_variable_is_traced_back_to_the_file_that_set_it(tmp_path: Path):
    """An exported variable has no file to delete, so the actionable thing is the
    file that exported it. The variable with no file behind it is the whole reason
    this report exists."""
    rc = tmp_path / ".zshrc"
    secret = "sbp_" + "0123456789abcdef0123456789abcdef"
    rc.write_text(f"export SUPABASE_ACCESS_TOKEN={secret}\n")
    rows = sv.env_report(
        environ={"SUPABASE_ACCESS_TOKEN": secret,
                 "ORPHAN_API_KEY": "qQ7wE2rT5yU8iO1pA4sD6fG9hJ0kL3zX",  # gitleaks:allow
                 "HOME": "/home/dev", "SSH_AUTH_SOCK": "/private/tmp/agent.sock",
                 "BUILD_ID": "9f1c2e3a-4b5d-6e7f-8a9b-0c1d2e3f4a5b"},
        roots=[str(rc)])
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"SUPABASE_ACCESS_TOKEN", "ORPHAN_API_KEY"}, sorted(by_name)
    assert by_name["SUPABASE_ACCESS_TOKEN"]["sources"] == [sv.display_path(str(rc))]
    assert not by_name["ORPHAN_API_KEY"]["sources"]
    assert "unset ORPHAN_API_KEY" in by_name["ORPHAN_API_KEY"]["advice"]
    assert all(secret not in json.dumps(r) for r in rows), "the report never carries a value"


def test_the_report_only_surfaces_never_print_a_value(tmp_path: Path):
    """These three exist to tell you something is there. None of them may copy it
    out: that is exactly what the malware this defends against does."""
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        sv.print_report(
            sv.env_report(environ={"GH_TOKEN": secret}, roots=[]),
            [{"container": "api", "image": "app:1", "names": ["DB_PASSWORD"]}],
            [{"service": "com.example.thing", "items": 3}])
    body = out.getvalue()
    assert secret not in body
    assert "DB_PASSWORD" in body and "com.example.thing" in body
    assert "nothing to remove" in body, "the keystore is where a secret belongs"


def test_docker_and_keystore_absence_is_a_skip_not_a_failure(tmp_path: Path):
    """No daemon, or a platform with no supported keystore, must be silence."""
    real = sv.shutil.which
    sv.shutil.which = lambda n: None if n in ("docker", "security", "cmdkey") else real(n)
    try:
        assert sv.docker_report() == []
        assert sv.keystore_report() == []
    finally:
        sv.shutil.which = real


def test_the_keystore_is_never_asked_for_a_value():
    """security dump-keychain with -d prints the secrets themselves and prompts per
    item. Nothing here may ever reach for that."""
    src = Path(sv.__file__).read_text()
    assert "dump-keychain" in src, "the inventory should still exist"
    # -d turns an attribute listing into a dump of the secrets themselves, and
    # prompts for every item.
    after = src.split("dump-keychain", 1)[1][:60]
    assert '"-d"' not in after and "'-d'" not in after
    assert "find-generic-password" not in src, "that reads a value back"


def test_both_detectors_skip_exactly_the_same_trees(tmp_path: Path):
    """The parsers keeping their own copy of the skip list is how a downloaded
    plugin marketplace got parsed but not pattern-scanned, and how 41 findings from
    somebody else's catalogue reached the table. One list, read from the config
    gitleaks is handed."""
    sandbox(tmp_path)
    vendored = [
        "node_modules/pkg/.env", ".venv/lib/site-packages/x/.env",
        ".cursor/extensions/vendor-1.0/.envrc",
        ".claude/plugins/marketplaces/official/.claude-plugin/catalog.json",
        ".claude/plugins/cache/thing/1.0/tests/config.json",
        "dist/bundle.env", ".terraform/modules/m/terraform.tfstate",
    ]
    for rel in vendored:
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"TOKEN={FAKE_STRIPE}\n")
        assert sv.is_skipped(str(f)), f"{rel} is vendored and must be skipped by the parsers too"
    mine = tmp_path / "project" / ".env"
    mine.parent.mkdir(parents=True)
    mine.write_text(f"TOKEN={FAKE_STRIPE}\n")
    assert not sv.is_skipped(str(mine))

    # and the walk agrees with the predicate
    found = {f.path for f in sv.parse_roots([tmp_path])}
    assert found == {str(mine)}, sorted(found)


def test_the_skip_list_covers_windows_separators(tmp_path: Path):
    assert sv.is_skipped(r"C:\Users\dev\project\node_modules\pkg\.env")
    assert not sv.is_skipped(r"C:\Users\dev\project\.env")


def test_the_two_detectors_agree_on_what_one_file_is_called(tmp_path: Path):
    """gitleaks reports forward slashes and os.walk reports the host separator. On
    Windows the same file therefore arrived under two names, the (path, digest)
    dedupe never matched, and every finding in a parseable file was counted twice."""
    sandbox(tmp_path)
    env = tmp_path / "svc" / ".env"
    env.parent.mkdir()
    env.write_text(f"STRIPE_KEY={FAKE_STRIPE}\n")

    found = sv.scan([str(tmp_path)])
    hits = [f for f in found if f.secret == FAKE_STRIPE]
    assert len(hits) == 1, [f"{f.detector}:{f.path}" for f in hits]
    assert sv.group_findings(found)[0].public()["copies"] == 1

    mixed = str(env).replace("\\", "/")
    assert sv.norm_path(mixed) == sv.norm_path(str(env))


def test_a_gitleaksignore_in_the_working_directory_hides_nothing(tmp_path: Path):
    sandbox(tmp_path)  # no ~/.secret-vacuum/.gitleaksignore yet
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.sh").write_text(f"export STRIPE={FAKE_STRIPE}\n")
    first = sv.scan([str(tree)])
    assert first, "precondition: the planted value is found"
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / ".gitleaksignore").write_text("\n".join(f.fingerprint for f in first) + "\n")
    old = os.getcwd()
    os.chdir(cwd)
    try:
        assert sv.scan([str(tree)]), "a stray ignore file in the cwd must not hide findings"
    finally:
        os.chdir(old)


def test_a_root_level_gitleaksignore_is_reported(tmp_path: Path):
    sandbox(tmp_path)
    (tmp_path / ".gitleaksignore").write_text("# comment\na:b:1\nc:d:2\n")
    (tmp_path / "x.txt").write_text("nothing here\n")
    warnings: list[str] = []
    sv.scan([str(tmp_path)], warnings=warnings)
    assert len(warnings) == 1 and "2 entries" in warnings[0]


def test_an_escaped_jwt_is_judged_by_its_claims(tmp_path: Path):
    """A JWT at the end of a JSON-escaped string arrives with the escape's
    backslash; it must still be read, and an expired one dropped."""
    sandbox(tmp_path)
    token = _jwt(sub="a", exp=1600000000)
    (tmp_path / "state.json").write_text('{"blob": "{\\"token\\":\\"' + token + '\\"}"}\n')
    dropped: list[sv.Finding] = []
    kept = sv.scan([str(tmp_path)], suppressed=dropped)
    assert not [f for f in kept if f.rule == "jwt"]
    assert any(f.suppressed_by == "expired-jwt" and f.secret == token for f in dropped)


def test_private_keys_are_judged_by_structure(tmp_path: Path):
    """A whole key is reported; its truncated copy, the shape of a test fixture
    or a broken paste, is not a usable credential."""
    if not shutil.which("ssh-keygen"):
        return  # present on every CI image; skip quietly elsewhere
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key), "-C", "t"],
                   check=True, capture_output=True)
    pem = key.read_text()
    lines = pem.strip().splitlines()
    assert sv.offline_check(pem)[0] == "live-shape"
    assert sv.offline_check("\\n".join(lines))[0] == "live-shape", "JSON-escaped copy"
    assert sv.offline_check("\n".join(lines[:2] + lines[-1:]))[0] == "malformed"
    f = finding(str(key), "\n".join(lines[:2] + lines[-1:]), rule="private-key")
    assert sv.partition([f])[1][0].suppressed_by == "unusable-key"


def test_one_unwritable_file_does_not_abort_the_batch(tmp_path: Path):
    """A read-only file used to raise out of the apply: earlier edits stayed, no
    manifest was written, nothing was reported, and a backup copy of the secret
    was left in the trash."""
    sandbox(tmp_path)
    ok = tmp_path / "a.env"
    ok.write_text(f"K={FAKE_STRIPE}\n")
    ro = tmp_path / "b.json"
    ro.write_text('{"k": "%s"}\n' % FAKE_AWS_SECRET)
    ro.chmod(0o444)
    try:
        out = act("redact", finding(str(ok), FAKE_STRIPE), finding(str(ro), FAKE_AWS_SECRET))
    finally:
        ro.chmod(0o644)
    assert sorted(r["ok"] for r in out["results"]) == [False, True], "one outcome per secret"
    assert any("could not edit" in r["detail"] for r in out["results"])
    assert "removed by secret-vacuum" in ok.read_text() and FAKE_AWS_SECRET in ro.read_text()
    batch = sv.TRASH / out["batch"]
    assert (batch / "manifest.json").exists()
    assert not any(FAKE_AWS_SECRET in p.read_text(errors="ignore")
                   for p in (batch / "files").rglob("*") if p.is_file()), "no orphan backup"


def test_a_slack_webhook_is_checked_without_posting_anything():
    """The check sends a body that is not JSON, so a live hook refuses it and posts
    nothing. Slack's answer separates a live hook from a dead one."""
    import verify
    hook = "https://hooks.slack.com/services/" + "T0000/B0000/" + "x" * 24
    sent = []

    def answering(code, body):
        def opener(req, timeout=0):
            sent.append(req)
            raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(body))
        return opener

    assert verify.verify("slack-webhook-url", hook, opener=answering(400, b"invalid_payload"))[0] == "live"
    assert verify.verify("slack-webhook-url", hook, opener=answering(404, b"no_team"))[0] == "revoked"
    assert verify.verify("slack-webhook-url", hook, opener=answering(400, b"invalid_token"))[0] == "revoked"
    assert verify.verify("slack-webhook-url", hook, opener=answering(429, b""))[0] == "unknown"
    assert all(r.data and not r.data.startswith(b"{") for r in sent), "never a postable payload"
    n = len(sent)
    assert verify.verify("slack-webhook-url", "https://evil.example/services/x",
                         opener=answering(400, b"invalid_payload"))[0] == "unknown"
    assert len(sent) == n, "a URL outside the pinned prefix is never contacted"


def test_a_revoked_value_moves_to_the_suppressed_list():
    f = finding("/x/.env", FAKE_STRIPE)
    g = finding("/x/.env", FAKE_AWS_SECRET, line=2)
    dropped: list[sv.Finding] = []
    kept = sv.apply_live([f, g], dropped, {f.digest: ("revoked", "rejected (401)")})
    assert kept == [g] and dropped == [f] and f.suppressed_by == "revoked"


def test_one_locked_copy_does_not_lock_the_whole_row(tmp_path: Path):
    """A key copied into terraform state and into ~/.aws/credentials: the state
    copy is never edited, the credentials copy still can be, and the outcome
    names the one that was skipped."""
    sandbox(tmp_path)
    state = tmp_path / "terraform.tfstate"
    state.write_text('{"outputs": {"k": {"value": "%s"}}}\n' % FAKE_AWS_SECRET)
    creds = tmp_path / "credentials"
    creds.write_text(f"aws_secret_access_key = {FAKE_AWS_SECRET}\n")
    a, b = finding(str(state), FAKE_AWS_SECRET), finding(str(creds), FAKE_AWS_SECRET)
    g = sv.group_findings([a, b])[0]
    assert g.editable and g.public()["locked"].startswith("terraform")
    out = act("redact", a, b)["results"][0]
    assert out["ok"] is False and out["done"] == 1 and "terraform state" in out["detail"]
    assert FAKE_AWS_SECRET not in creds.read_text() and FAKE_AWS_SECRET in state.read_text()


def test_live_scan_json_stays_clean_and_lists_revoked(tmp_path: Path):
    """--verify live talks on stderr, so --json on stdout still parses, and a value
    the issuer rejected moves to the suppressed list."""
    import verify
    sandbox(tmp_path)
    (tmp_path / ".env").write_text(f"STRIPE_KEY={FAKE_STRIPE}\n")
    real = verify.verify
    verify.verify = lambda rule, value, **_: ("revoked", "rejected (401)")
    try:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            sv.main(["scan", "--json", "--verify", "live", "--root", str(tmp_path)])
    finally:
        verify.verify = real
    doc = json.loads(out.getvalue())
    assert not [f for f in doc["findings"] if f["rule"] == "stripe-access-token"]
    assert any(r["rule"] == "revoked" for r in doc["suppressed"])
    assert "audit log" in err.getvalue() and FAKE_STRIPE not in out.getvalue() + err.getvalue()


def test_the_plain_runner_sees_every_test():
    """CI runs this file directly. A test defined below the __main__ block is
    invisible to that runner while pytest still finds it."""
    import ast
    last = ast.parse(Path(__file__).read_text(encoding="utf-8")).body[-1]
    assert isinstance(last, ast.If) and "__main__" in ast.unparse(last.test)


def test_typed_secrets_in_session_logs_are_kept():
    f = finding("/u/.claude/projects/x/s.jsonl", "sk-" + "a1B2" * 12, rule="openai-api-key")
    assert sv.partition([f])[0] == [f]


# --------------------------------------------------------------- runner



# ------------------------------------------------------------------ rollout-ready (ENG-1539)

FAKE_PAT = "ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa"  # gitleaks:allow


def _big_file(path: Path, lines: int, tail: str) -> int:
    """`lines` filler lines then `tail` on its own line; returns tail's line number."""
    with open(path, "w") as fh:
        fh.write(("x" * 100 + "\n") * lines)
        fh.write(tail + "\n")
    return lines + 1


def test_large_file_is_scanned_in_chunks(tmp_path: Path):
    """gitleaks skips a file over 10 MB without a word at --log-level error. The
    chunked rescan must find a secret on the last line, at the right line."""
    sandbox(tmp_path)
    root = tmp_path / "root dir"  # gitleaks quotes a path with a space in its log
    root.mkdir()
    line = _big_file(root / "big.log", 110_000, f"token = {FAKE_PAT}")
    stats: dict = {}
    failures: list[str] = []
    found = sv.scan([str(root)], failures=failures, stats=stats)
    hit = [f for f in found if f.secret == FAKE_PAT]
    assert hit, "a secret in an 11 MB file is found"
    assert hit[0].start_line == line and hit[0].path == str(root / "big.log")
    assert stats["large_files"] == 1 and not failures


def test_large_file_secret_across_chunk_boundary(tmp_path: Path):
    sandbox(tmp_path)
    p = tmp_path / "f.txt"
    with open(p, "w") as fh:
        fh.write(("y" * 50 + "\n") * 30)
        fh.write(f"token = {FAKE_PAT}\n")
        fh.write(("y" * 50 + "\n") * 30)
    real = sv.CHUNK
    sv.CHUNK = 1500  # the token line straddles the first chunk's end
    try:
        hits, note = sv.scan_large(p)
    finally:
        sv.CHUNK = real
    assert not note
    assert [h["StartLine"] for h in hits if h["Secret"] == FAKE_PAT] == [31]


def test_file_over_max_large_is_a_failure(tmp_path: Path):
    sandbox(tmp_path)
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.env").write_text(f"aws_access_key_id = {FAKE_AWS_ID}\n")
    _big_file(root / "huge.log", 110_000, f"token = {FAKE_PAT}")
    real = sv.MAX_LARGE
    sv.MAX_LARGE = 1 << 20
    try:
        failures: list[str] = []
        found = sv.scan([str(root)], failures=failures)
        with contextlib.redirect_stdout(io.StringIO()):
            code = sv.main(["scan", "--json", "--root", str(root)])
    finally:
        sv.MAX_LARGE = real
    assert any("huge.log" in f and "not scanned" in f for f in failures)
    assert found, "the readable file's findings survive"
    assert code == 1, "a file that could not be scanned is not a clean exit"


def test_large_binary_is_counted_not_scanned(tmp_path: Path):
    """An executable over the limit has no text to scan: counted apart, not a
    failure, so a status line still reaches clean on a developer machine."""
    sandbox(tmp_path)
    root = tmp_path / "root"
    root.mkdir()
    with open(root / "tool", "wb") as fh:
        fh.write(b"\x7fELF\0" + b"\0" * (11 << 20))
    stats: dict = {}
    failures: list[str] = []
    sv.scan([str(root)], failures=failures, stats=stats)
    assert stats["large_binary"] == 1 and stats["large_files"] == 0 and not failures


def test_too_large_regex_matches_real_gitleaks_output(tmp_path: Path):
    _big_file(tmp_path / "big.log", 110_000, "nothing")
    r = subprocess.run([sv._binary("gitleaks"), "dir", str(tmp_path), "--no-banner",
                        "--log-level", "warn", "--no-color", "--exit-code", "0",
                        "--max-target-megabytes", "10",
                        "--report-format", "json", "--report-path", "-"],
                       capture_output=True, text=True)
    paths = [m.group(1).strip() for ln in r.stderr.splitlines() if (m := sv.TOO_LARGE.search(ln))]
    assert [sv._log_path(p) for p in paths] == [str(tmp_path / "big.log")], r.stderr[-400:]


def test_default_roots_split_and_deny(tmp_path: Path):
    """Home is split so the pool has work for every worker; denied and symlinked
    folders are not roots."""
    home = tmp_path / "home"
    for d in ("Library/Caches/x", "Library/Application Support/App", "Documents/GitHub/repo",
              "Documents/notes", ".ssh", "real"):
        (home / d).mkdir(parents=True)
    (home / ".zshrc").write_text("x\n")
    for d in ("Documents/GitHub/repo", "Documents/notes", "Library/Application Support/App"):
        (home / d / "f.txt").write_text("x\n")
    (home / "link").symlink_to(home / "real", target_is_directory=True)
    real_home = sv.Path.home
    sv.Path.home = staticmethod(lambda: home)
    try:
        roots = set(sv.default_roots())
    finally:
        sv.Path.home = real_home
    want = {home / "Library/Application Support/App", home / "Documents/GitHub/repo",
            home / "Documents/notes/f.txt", home / ".ssh", home / ".zshrc", home / "real"}
    assert {str(w) for w in want} <= roots
    assert str(home / "Library/Caches") not in roots and str(home / "Library") not in roots
    assert str(home / "link") not in roots, "a symlinked folder is not followed"
    assert not any("Caches" in r for r in roots)


def test_quick_roots_skip_transcripts():
    assert ".claude" not in sv.QUICK_ROOTS and ".cursor" not in sv.QUICK_ROOTS
    assert not any(r.startswith((".claude/projects", ".claude/file-history")) for r in sv.QUICK_ROOTS)
    assert ".claude/history.jsonl" in sv.QUICK_ROOTS, "pasted credentials live in prompt history"


def test_suppressed_copy_rejoins_real_group(tmp_path: Path):
    """The same value is a real finding in .env and a session-log hit in a
    transcript. The transcript copy joins the group instead of being hidden."""
    sandbox(tmp_path)
    root = tmp_path / "root"
    (root / ".claude/projects/p").mkdir(parents=True)
    value = "Qm7Lx2Np9" + "Rt4Vw8Zk3Hs6"
    (root / ".env").write_text(f"SERVICE_API_KEY={value}\n")
    (root / ".claude/projects/p/a.jsonl").write_text(f'{{"text": "api_key = {value}"}}\n')
    stats: dict = {}
    found = sv.scan([str(root)], stats=stats)
    groups = [g for g in sv.group_findings(found) if g.lead.secret == value]
    assert len(groups) == 1 and len(groups[0].members) == 2, [f.path for f in found]
    assert stats["rejoined"] == 1
    assert groups[0].public()["bundle"] == sv._home_rel(str(root / ".env")), \
        "an echoed transcript copy does not split a secret off its file's bundle"


def _editor_history(root: Path, original: Path, ids: list[str], body: str) -> Path:
    d = root / "Library/Application Support/Code/User/History/5938bae1"
    d.mkdir(parents=True)
    for i in ids:
        (d / i).write_text(body)
    (d / "entries.json").write_text(json.dumps({
        "version": 1, "resource": original.as_uri(),
        "entries": [{"id": i, "timestamp": n} for n, i in enumerate(ids)]}))
    return d


def test_editor_history_label(tmp_path: Path):
    d = _editor_history(tmp_path, sv.HOME / "proj/.env", ["1pIH"], "x\n")
    home_env = sv._home_rel(str(sv.HOME / "proj/.env"))
    assert sv.display_path(str(d / "1pIH")) == f"VS Code history of {home_env} (1pIH)"
    f = finding(str(d / "1pIH"), FAKE_STRIPE)
    assert f.suggested == "remove", "a snapshot is a whole old copy, so it goes"


def test_editor_history_remove_prunes_index_and_undo_restores(tmp_path: Path):
    sandbox(tmp_path)
    d = _editor_history(tmp_path, tmp_path / "proj/.env", ["1pIH", "33dR"],
                        f"STRIPE_KEY={FAKE_STRIPE}\n")
    (d / "33dR").write_text("NOTHING=here\n")
    before = (d / "entries.json").read_bytes()
    out = act("remove", finding(str(d / "1pIH"), FAKE_STRIPE))
    assert out["results"][0]["ok"], out
    assert not (d / "1pIH").exists() and (d / "33dR").exists()
    ids = [e["id"] for e in json.loads((d / "entries.json").read_text())["entries"]]
    assert ids == ["33dR"], "the index no longer points at the removed snapshot"
    assert sv.undo()["ok"]
    assert (d / "1pIH").read_text().startswith("STRIPE_KEY=")
    assert (d / "entries.json").read_bytes() == before, "undo restores the index byte for byte"


def test_bundle_field(tmp_path: Path):
    """Two values only in file A share a bundle; a value in A and B has none."""
    a, b = str(tmp_path / "a.env"), str(tmp_path / "b.env")
    v1, v2 = "Vv1" + "Q8x2Lm9Np4Rt", "Vv2" + "Z3k7Hs6Wq1Yu"
    groups = {g.lead.secret: g.public() for g in sv.group_findings([
        finding(a, v1), finding(a, v2, line=2), finding(a, FAKE_STRIPE, line=3),
        finding(b, FAKE_STRIPE)])}
    assert groups[v1]["bundle"] == groups[v2]["bundle"] == sv._home_rel(a)
    assert groups[v1]["bundle_display"] == sv.display_path(a)
    assert groups[FAKE_STRIPE]["bundle"] == ""


def test_editor_history_bundle_spans_versions(tmp_path: Path):
    d = _editor_history(tmp_path, sv.HOME / "proj/.env", ["1pIH", "33dR"], "x\n")
    g = sv.group_findings([finding(str(d / "1pIH"), FAKE_STRIPE),
                           finding(str(d / "33dR"), FAKE_STRIPE)])[0].public()
    home_env = sv._home_rel(str(sv.HOME / "proj/.env"))
    assert g["bundle_display"] == f"VS Code history of {home_env}" and g["editor_history"]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@x.com",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def test_history_finds_deleted_secret_and_locks_it(tmp_path: Path):
    sandbox(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "conf.py").write_text(f'TOKEN = "{FAKE_PAT}"\n')
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "add")
    (repo / "conf.py").write_text("TOKEN = None\n")
    _git(repo, "commit", "-qam", "remove")
    assert not sv.scan([str(repo)]), "the working tree is clean"
    groups = sv.group_findings(sv.scan([str(repo)], history=True))
    g = [g for g in groups if g.lead.secret == FAKE_PAT]
    assert len(g) == 1, [x.lead.rule for x in groups]
    pub = g[0].public()
    assert pub["in_history"] == 1 and pub["editable"] is False and pub["suggested"] == "ignore"
    assert "@" in pub["paths"][0] and "conf.py" in pub["paths"][0]


def test_history_dedupes_worktrees(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "a").write_text("a\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "a")
    _git(repo, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "wt")
    assert sv.repos_under([tmp_path]) == [repo]


def test_status_exit_codes_and_no_values(tmp_path: Path):
    sandbox(tmp_path)
    clean, dirty = tmp_path / "clean", tmp_path / "dirty"
    clean.mkdir()
    dirty.mkdir()
    (clean / "a.txt").write_text("nothing\n")
    (dirty / "creds.env").write_text(f"token = {FAKE_PAT}\n")

    def run(root: Path) -> tuple[int, str]:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = sv.main(["status", "--root", str(root)])
        return code, out.getvalue()

    code, out = run(clean)
    line = json.loads(out)
    assert code == 0 and line["open"] == 0 and line["failures"] == 0
    assert out.count("\n") == 1, "one line, nothing else"
    code, out = run(dirty)
    assert code == 3 and json.loads(out)["open"] == 1
    for leak in (FAKE_PAT, FAKE_PAT[:4], "creds.env", str(dirty)):
        assert leak not in out, f"status must not carry {leak!r}"

def main() -> int:
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        tmp_path = Path(tempfile.mkdtemp(prefix="sv-test-"))
        try:
            fn(tmp_path) if fn.__code__.co_argcount else fn()
            print(f"  ok    {name}")
        except Exception as e:  # noqa: BLE001
            failed.append(name)
            print(f"  FAIL  {name}\n        {type(e).__name__}: {e}")
        finally:
            sv.clear_git_cache()
            shutil.rmtree(tmp_path, ignore_errors=True)
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0




def test_findings_nobody_could_use_are_suppressed_and_named(tmp_path: Path):
    """Reviewing a real scan, half the list could not be used by anyone who stole
    it: expired tokens, Supabase's public anon key, git SHAs matched by a token
    rule, request ids. Each is dropped with a named reason, never silently."""
    far, past = 4102444800, 1600000000
    cache = tmp_path / "cache.json"
    cache.write_text('{"path":"p","reviewed_commit":"' + "0123abcd" * 5 + '"}\n')
    meta = tmp_path / "t.jsonl"
    meta.write_text('{"gitBranch":"HEAD","slug":"Zm9vYmFyYmF6cXV4"}\n')
    blob = tmp_path / "b.jsonl"
    blob.write_text("A1b2" * 40 + "Zm9vYmFyYmF6cXV4\n")
    mutex = tmp_path / "resources.json"
    mutex.write_text('{"mutex_key":"Zm9vYmFyYmF6cXV4"}\n')
    sts = tmp_path / "sts.txt"
    sts.write_text("ASIA" + "Q" * 16 + "\n")
    old = time.time() - 40 * 3600
    os.utime(sts, (old, old))
    cases = {
        "app-data": finding("/u/Library/Application Support/Comet/Default/Local Storage/leveldb/000003.log",
                            FAKE_STRIPE, rule="stripe-access-token"),
        "expired-aws-session": finding(str(sts), "ASIA" + "Q" * 16, rule="aws-access-token"),
        "generic-in-text": finding("/u/proj/logs/run.log", "Zm9vYmFyYmF6cXV4", rule="generic-api-key"),
        "session-log": finding("/u/.claude/projects/x/s.jsonl", "Zm9vYmFyYmF6cXV4", rule="generic-api-key"),
        "embedded-blob": finding(str(blob), "Zm9vYmFyYmF6cXV4", rule="generic-api-key"),
        "expired-jwt": finding("/x/auth.json", _jwt(exp=past)),
        "public-jwt": finding("/x/app.env", _jwt(role="anon", exp=far)),
        "public-env": finding("/x/.env", "pk" + "abcdef0123456789xyz", rule="generic-api-key",
                              match="VITE_SUPABASE_ANON_KEY=x"),
        "git-sha": finding(str(cache), "0123abcd" * 5, rule="sourcegraph-access-token"),
        "not-a-credential": finding(str(meta), "Zm9vYmFyYmF6cXV4", rule="generic-api-key"),
        "publishable-key": finding("/x/.env", "sb_publishable_" + "abcdef0123456789"),
        "example-file": finding("/x/.env.example", "acct" + "12345678", rule="generic-api-key"),
    }
    kept, dropped = sv.partition(list(cases.values()))
    assert not kept, [f.path for f in kept]
    assert {f.suppressed_by for f in dropped} == set(cases)
    # an identifier or hash under a key-like name is not a credential either
    hashed = finding(str(mutex), "Zm9vYmFyYmF6cXV4", rule="generic-api-key")
    assert sv.partition([hashed])[1][0].suppressed_by == "not-a-credential"


def test_a_jwt_that_still_grants_access_is_kept(tmp_path: Path):
    """A Supabase service_role key is a JWT too, and the most dangerous thing in
    the repo. Being a JWT is never the reason to drop one."""
    svc = finding("/x/.env", _jwt(role="service_role", iss="supabase", exp=4102444800))
    noexp = finding("/x/.env", _jwt(role="USER", scope="MCP"))
    notes = tmp_path / "notes"
    notes.write_text("token: " + "0123abcd" * 5 + "\n")
    sha_in_prose = finding(str(notes), "0123abcd" * 5, rule="sourcegraph-access-token")
    fresh = tmp_path / "fresh.txt"
    fresh.write_text("ASIA" + "Q" * 16 + "\n")  # touched now: may still be live
    sts_new = finding(str(fresh), "ASIA" + "Q" * 16, rule="aws-access-token")
    stale = tmp_path / "stale.txt"
    stale.write_text(FAKE_AWS_ID + "\n")
    os.utime(stale, (time.time() - 90 * 86400,) * 2)
    akia_old = finding(str(stale), FAKE_AWS_ID, rule="aws-access-token")  # long-lived key
    typed_in_log = finding("/u/proj/logs/run.log", "ghp_" + "a1B2" * 9, rule="github-pat")
    project_db = finding("/u/Documents/proj/databases/.env", "Zm9vYmFyYmF6cXV4", rule="generic-api-key")
    keep = [svc, noexp, sha_in_prose, sts_new, akia_old, typed_in_log, project_db]
    kept, _ = sv.partition(keep)
    assert kept == keep


def test_app_data_is_never_edited(tmp_path: Path):
    """An app's own database is reported, never edited: a line replace inside
    LevelDB corrupts the profile, and signing out is the real fix."""
    sandbox(tmp_path)
    store = tmp_path / "Library/Application Support/Chrome/Default/Local Storage/leveldb/000003.log"
    store.parent.mkdir(parents=True)
    store.write_bytes(b"\x00\x01key=" + FAKE_STRIPE.encode() + b"\x02\n")
    before = store.read_bytes()
    f = finding(str(store), FAKE_STRIPE, rule="stripe-access-token")
    assert f.editable is False and f.suggested == "ignore"
    out = act("redact", f)
    assert out["results"][0]["ok"] is False and "sign out" in out["results"][0]["detail"]
    assert store.read_bytes() == before


if __name__ == "__main__":
    sys.exit(main())
