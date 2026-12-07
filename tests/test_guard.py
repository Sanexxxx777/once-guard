import json
import os
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from once_guard import cli, guard
from once_guard.cli import install_snippet, main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CMD = "ssh host1 ./transfer.sh --amount 10"
T0 = 1_000_000.0
FAIL255 = "Exit code 255\nConnection to host1 closed by remote host."


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ONCE_GUARD_HOME", str(tmp_path / "og"))
    return tmp_path / "og"


# ------------------------------------------------------------------ helpers

def match(cmd):
    norm = guard.normalise(cmd)[0]
    if hasattr(guard, "match_patterns"):
        return guard.match_patterns(guard.load_config(), norm)
    m = guard.match_pattern(guard.load_config(), norm)  # first version of the guard
    return dict(m, key_text=None) if m else None


def pre(cmd, now=T0, session="sess1", tuid=None, timeout=None):
    p = {"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": session, "cwd": "/w"}
    if timeout:
        p["tool_input"]["timeout"] = timeout
    if tuid:
        p["tool_use_id"] = tuid
    return guard.decide_pre(p, now)


def post_ok(cmd, now=T0 + 1, stdout="x", stderr="", tuid=None, **resp):
    p = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": cmd},
         "tool_response": dict({"stdout": stdout, "stderr": stderr, "interrupted": False,
                                "isImage": False}, **resp)}
    if tuid:
        p["tool_use_id"] = tuid
    return guard.record_post(p, now)


def post_fail(cmd, error, now=T0 + 1, interrupt=False, tuid=None):
    p = {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
         "tool_input": {"command": cmd}, "error": error, "is_interrupt": interrupt}
    if tuid:
        p["tool_use_id"] = tuid
    return guard.record_post(p, now)


def key_of_cmd(cmd):
    norm = guard.normalise(cmd)[0]
    return guard.key_of(norm, match(cmd)["key_text"])


def tok(cmd):
    """Ack token for the CURRENT ledger record of cmd (old code: key prefix)."""
    key = key_of_cmd(cmd)
    if hasattr(guard, "token_for"):
        return guard.token_for(key, guard.load_state()[key])
    return key[:8]


def acked(cmd):
    return "ONCE_GUARD_ACK=%s %s" % (tok(cmd), cmd)


# ------------------------------------------------------------------ patterns

@pytest.mark.parametrize("c", [
    "ssh prod 'python transfer.py'", "pm2 restart bot", "pm2 restart", "kubectl apply -f x.yaml",
    "terraform apply -auto-approve", "curl -s -X POST https://x/api",
    "curl https://x -H 'a: b' -X DELETE", "git push origin main --force",
    # misses found by review
    "curl -s https://api.x/v1/orders -d '{\"side\":\"buy\"}'", "curl --request POST https://api.x/v1/orders",
    "curl -X post https://x", "curl --json '{}' https://api.x/v1/transfer",
    "curl --data-raw x https://y", "curl -X patch https://x",
    "ssh h python3 transfer_funds.py --amt 5", "ssh h ./withdrawal.sh", "ssh h ./transfers.sh",
    "ssh -o ConnectTimeout=10 -p 2222 root@h ./send.sh", "ssh h 'python3 deposit.py 5'",
    "git push -f origin main", "git push origin +main", "git push --force-with-lease",
    "git -C repo push -f", "kubectl -n prod apply -f x.yaml", "kubectl --context x delete pod a",
    "terraform -chdir=infra apply", "pm2  restart x", "timeout 60 ssh h ./send.sh",
])
def test_pattern_matches(c):
    assert match(c), c


@pytest.mark.parametrize("c", [
    "ls -la", "pm2 list", "git push origin main", "git push -u origin main", "curl https://x",
    "curl -D headers.txt https://x", "ssh prod uptime", "kubectl get pods", "kubectl -n x get pods",
    "terraform plan", "git status", "pm2 logs bot",
    # read-only remote commands that merely mention a money word
    "ssh h tail -50 /var/log/transfer.log", "ssh h cat transfer.log", "ssh h grep send app.log",
    "ssh h 'journalctl -u transfer'", "ssh h pm2 logs sender", "ssh h ls /srv/transfers",
])
def test_pattern_no_match(c):
    assert match(c) is None, c


def test_unmatched_command_leaves_no_record(home):
    assert pre("ls -la") is None
    assert not (home / "ledger.jsonl").exists()


def test_regex_does_not_blow_up_on_long_input():
    t = time.time()
    match("ssh h " + "-o X=1 " * 200 + "x" * 5000)
    match("kubectl " + "-n a " * 500 + "get")
    assert time.time() - t < 2


def test_combined_patterns_use_longest_window_and_strict_clean(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps({"patterns": [
        {"name": "deploy", "regex": r"\.sh\b", "window_sec": 60, "fail_is_clean": True},
        {"name": "money", "regex": "transfer", "window_sec": 300, "fail_is_clean": False}]}))
    m = match(CMD)
    assert m["window_sec"] == 300 and m["fail_is_clean"] is False
    pre(CMD)
    assert post_fail(CMD, "Exit code 1\npartial") == "done_failed"  # not clean: one pattern disagrees
    assert pre(CMD, T0 + 2)


# ------------------------------------------------------------------ pre/post state machine

def test_started_then_pre_denies_after_the_in_flight_window():
    assert pre(CMD) is None
    reason = pre(CMD, T0 + 200)  # default timeout 120 s + 30 s grace are over
    assert "Its outcome is unknown" in reason and "ONCE_GUARD_ACK=" + tok(CMD) in reason


def test_whitespace_does_not_change_key():
    assert pre(CMD) is None
    assert pre("ssh \t host1  ./transfer.sh  --amount 10 ", T0 + 1)


def test_done_ok_duplicate_within_window_then_allowed_after():
    pre(CMD)
    assert post_ok(CMD) == "done_ok"
    assert "already succeeded" in pre(CMD, T0 + 100)
    assert pre(CMD, T0 + 301) is None  # window_sec is 300


@pytest.mark.parametrize("error", [FAIL255, "Command timed out after 2m 0s", "Exit code 137\nKilled"])
def test_uncertain_outcomes_are_denied(error):
    pre(CMD)
    assert post_fail(CMD, error) == "uncertain"
    assert "unknown" in pre(CMD, T0 + 400)  # no window for unknown outcomes


def test_interrupt_is_uncertain():
    pre(CMD)
    assert post_fail(CMD, "aborted", interrupt=True) == "uncertain"
    assert pre(CMD, T0 + 2)


def test_interrupted_flag_in_tool_response_is_uncertain():
    pre(CMD)
    assert post_ok(CMD, interrupted=True) == "uncertain"


def test_other_nonzero_is_failed_and_still_blocks():
    pre(CMD)
    assert post_fail(CMD, "Exit code 1\nboom") == "done_failed"
    assert "failed with exit 1" in pre(CMD, T0 + 2)


def test_fail_is_clean_allows_retry(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps({"patterns": [
        {"name": "x", "regex": "deploy\\.sh", "window_sec": 300, "fail_is_clean": True}]}))
    pre("./deploy.sh prod")
    assert post_fail("./deploy.sh prod", "Exit code 2\nprecheck failed") == "done_failed_clean"
    assert pre("./deploy.sh prod", T0 + 2) is None
    post_fail("./deploy.sh prod", "Exit code 255\n", T0 + 3)  # a lost connection is never clean
    assert pre("./deploy.sh prod", T0 + 4)


def test_stale_started_is_uncertain_in_status():
    pre(CMD)
    assert guard.status_rows(T0 + 100)[0]["state"] == "started"
    assert guard.status_rows(T0 + 601)[0]["state"] == "uncertain (stale)"
    assert pre(CMD, T0 + 601)


# ------------------------------------------------------------------ BLOCKER 1: ack token

def test_ack_allows_once_and_is_recorded(home):
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert pre("ONCE_GUARD_ACK=deadbeef " + CMD, T0 + 5)  # a made-up token does not count
    assert pre(acked(CMD), T0 + 6) is None
    events = [json.loads(x)["event"] for x in (home / "ledger.jsonl").read_text().splitlines()]
    assert "ack" in events and "denied" in events


def test_ack_token_changes_with_every_record():
    pre(CMD)
    post_fail(CMD, FAIL255)
    t1 = tok(CMD)
    assert pre(acked(CMD), T0 + 2) is None
    assert tok(CMD) != t1


def test_reack_after_second_255_is_denied():
    """Review case 1: the same acked string must not work again after a new unknown result."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    a = acked(CMD)
    assert pre(a, T0 + 2) is None
    post_fail(a, FAIL255, T0 + 3)
    reason = pre(a, T0 + 4)
    assert reason and "ONCE_GUARD_ACK=" + tok(CMD) in reason  # shows the NEW token
    assert "ONCE_GUARD_ACK=" + a.split()[0].split("=")[1] not in reason
    assert pre(acked(CMD), T0 + 5) is None  # the fresh token works


def test_acked_string_after_done_ok_within_window_is_denied():
    """Review case 2."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    a = acked(CMD)
    assert pre(a, T0 + 2) is None
    assert post_ok(a, T0 + 3) == "done_ok"
    assert "already succeeded" in pre(a, T0 + 10)
    assert "already succeeded" in pre(a, T0 + 20)


def test_old_ack_from_other_session_does_not_open_second_run():
    """Review case 3."""
    pre(CMD, session="sessA")
    post_fail(CMD, FAIL255)
    stale = acked(CMD)  # token of the uncertain record
    assert pre(CMD, T0 + 10, session="sessA") is not None  # denied, state unchanged
    assert pre(stale, T0 + 20, session="sessB") is None  # consumes it: run in flight
    assert pre(stale, T0 + 30, session="sessC")  # same string again: now invalid


def test_acked_in_flight_run_cannot_be_reacked_when_stale():
    """Review case 10."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    a = acked(CMD)
    assert pre(a, T0 + 2) is None
    assert pre(a, T0 + 300)
    assert pre(a, T0 + 603)  # run is now stale/unknown, but the old token is dead


def test_valid_token_is_found_anywhere_in_the_command():
    pre(CMD)
    post_fail(CMD, FAIL255)
    t = tok(CMD)
    assert pre("export ONCE_GUARD_ACK=%s; %s" % (t, CMD), T0 + 2) is None
    post_fail(CMD, FAIL255, T0 + 3)
    t = tok(CMD)
    assert pre("cd /srv && ONCE_GUARD_ACK=%s %s" % (t, CMD), T0 + 4) is None


@pytest.mark.parametrize("bad", ["ONCE_GUARD_ACK=1e13789 ", "ONCE_GUARD_ACK=zzzzzzzz ", "ONCE_GUARD_ACK= ",
                                 "export ONCE_GUARD_ACK=nope; ", "cd ~ && ONCE_GUARD_ACK=0000000a "])
def test_malformed_ack_is_denied_with_current_token(bad):
    """Review case 4: a bad token must not look like a new key."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    reason = pre(bad + CMD, T0 + 5)
    assert reason and "ONCE_GUARD_ACK=" + tok(CMD) in reason


def test_post_with_ack_prefix_updates_same_key():
    pre(CMD)
    post_fail(CMD, FAIL255)
    a = acked(CMD)
    pre(a, T0 + 6)
    assert post_ok(a, T0 + 7) == "done_ok"
    assert len(guard.load_state()) == 1


def test_new_started_record_does_not_inherit_old_exit():
    pre(CMD)
    post_fail(CMD, "Exit code 255\n")
    pre(acked(CMD), T0 + 5)
    rec = guard.load_state()[key_of_cmd(CMD)]
    assert rec["state"] == "started" and rec["exit"] is None and rec["note"] == ""


# ------------------------------------------------------------------ BLOCKER 2: pipes, lists, transport text

@pytest.mark.parametrize("c", [
    "ssh host1 ./transfer.sh --amount 10 2>&1 | tail -5",
    "ssh host1 ./transfer.sh --amount 10; echo rc=$?",
    "ssh host1 ./transfer.sh --amount 10 || true",
    "ssh host1 ./transfer.sh --amount 10 &",
    "ssh host1 ./transfer.sh --amount 10 | tee out.log",
    "ssh host1 ./transfer.sh --amount 10\necho done",
    "ssh host1 ./transfer.sh --amount 10 ; echo \"a;b\"",
    "curl -X POST https://x/y | jq .",
])
def test_hidden_exit_status_is_never_done_ok(c):
    pre(c)
    assert post_ok(c, stdout="all fine") == "uncertain"
    assert "hidden by pipe" in guard.load_state()[key_of_cmd(c)]["note"]


@pytest.mark.parametrize("c", [
    "ssh host1 ./transfer.sh --amount 10",
    "ssh host1 ./transfer.sh --amount 10 2>&1",
    "ssh host1 ./transfer.sh --amount 10 &> out.log",
    "ssh host1 ./transfer.sh --amount 10 && echo ok",
    "ssh host1 ./transfer.sh --amount 10;",
    "echo a | cat; ssh host1 ./transfer.sh --amount 10",  # before the matched span
    "ssh host1 './transfer.sh --amount 10'",
])
def test_visible_exit_status_can_be_done_ok(c):
    pre(c)
    assert post_ok(c) == "done_ok"


@pytest.mark.parametrize("text", [
    "Connection to host1 closed by remote host.", "Connection reset by peer", "write: Broken pipe",
    "client_loop: send disconnect: Broken pipe", "ssh: connect to host h port 22: Operation timed out",
    "Timeout, server h not responding.", "Connection timed out", "kex_exchange_identification: read",
    "packet_write_wait: Connection to host port 22: Broken pipe"])
@pytest.mark.parametrize("where", ["stdout", "stderr"])
def test_ssh_transport_error_in_output_is_uncertain(text, where):
    pre(CMD)
    assert post_ok(CMD, **{where: text}) == "uncertain"
    assert pre(CMD, T0 + 400)  # no window for unknown outcomes


def test_probe_s6_pipe_masked_255_is_not_free_after_window():
    p = "ssh host1 ./transfer.sh --amount 10 2>&1 | tail -5"
    pre(p)
    assert post_ok(p, stdout="Connection to host1 closed by remote host.\n") == "uncertain"
    assert pre(p, T0 + 10)
    assert pre(p, T0 + 302)  # still denied after the 300 s window


# ------------------------------------------------------------------ BLOCKER 3: auto-backgrounded

def test_auto_backgrounded_command_is_not_done_ok():
    pre(CMD)
    st = post_ok(CMD, stdout="Command did not complete within its 120s timeout and was moved to the background (ID: b1)",
                 backgroundTaskId="b1")
    assert st == "uncertain"
    assert pre(CMD, T0 + 121 + 301)  # not free after the window


@pytest.mark.parametrize("resp", [{"backgroundTaskId": "b9"}, {"isBackgrounded": True},
                                  {"stdout": "was moved to the background (ID: z)"}])
def test_background_signals(resp):
    pre(CMD)
    assert post_ok(CMD, **resp) == "uncertain"


def test_falsy_background_key_is_ignored():
    pre(CMD)
    assert post_ok(CMD, backgroundTaskId=None, isBackgrounded=False) == "done_ok"


def test_run_in_background_flag():
    r = guard.record_post({"tool_name": "Bash", "tool_input": {"command": CMD, "run_in_background": True},
                           "tool_response": {"stdout": "", "stderr": "", "interrupted": False}}, T0)
    assert r == "uncertain"


# ------------------------------------------------------------------ key group (item 4)

@pytest.mark.parametrize("variant", [
    "ssh -o ConnectTimeout=10 host1 ./transfer.sh --amount 10",
    "ssh -o ServerAliveInterval=15 -p 2222 host1 ./transfer.sh --amount 10",
    "ssh host1 ./transfer.sh --amount 10 2>&1 | tail -20",
    "timeout 120 ssh host1 ./transfer.sh --amount 10",
    "ssh host1 './transfer.sh --amount 10'",
    'ssh host1 "./transfer.sh --amount 10"',
    "ssh root@host1 ./transfer.sh --amount 10",
    "cd /w && ssh host1 ./transfer.sh --amount 10 > /dev/null",
])
def test_honest_retry_variants_hit_the_same_key(variant):
    """Review case 5."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert pre(variant, T0 + 5), variant


def test_different_host_or_amount_is_a_different_key():
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert pre("ssh host2 ./transfer.sh --amount 10", T0 + 5) is None
    assert pre("ssh host1 ./transfer.sh --amount 11", T0 + 6) is None


def test_example_pattern_without_group_hashes_whole_command():
    pre("pm2 restart bot")
    assert pre("pm2 restart bot2", T0 + 1) is None
    assert pre("pm2 restart bot", T0 + 2)


# ------------------------------------------------------------------ ack stripping / normalise

def test_normalise_strips_every_ack_occurrence():
    n, acks = guard.normalise("export ONCE_GUARD_ACK=aa11bb22; cd x && ONCE_GUARD_ACK=cc33dd44 ssh h send")
    assert "ONCE_GUARD_ACK" not in n and acks == ["aa11bb22", "cc33dd44"]
    assert guard.normalise("ssh h send")[0] == "ssh h send"


# ------------------------------------------------------------------ Post additionalContext (item 4)

def run_hook(kind, payload, home, raw=None, env=None):
    e = dict(os.environ, ONCE_GUARD_HOME=str(home), PYTHONPATH=ROOT)
    e.update(env or {})
    return subprocess.run([sys.executable, "-m", "once_guard", kind], cwd="/",
                          input=raw if raw is not None else json.dumps(payload),
                          capture_output=True, text=True, env=e)


def test_post_emits_additional_context_when_unknown(home):
    base = {"session_id": "s", "cwd": "/w", "tool_name": "Bash", "tool_input": {"command": CMD},
            "tool_use_id": "t1"}
    run_hook("pre", dict(base, hook_event_name="PreToolUse"), home)
    r = run_hook("post", dict(base, hook_event_name="PostToolUseFailure", error=FAIL255,
                              is_interrupt=False), home)
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUseFailure"
    assert "outcome of this command is unknown" in out["additionalContext"]
    assert "Do not re-run it or any variant" in out["additionalContext"]


def test_post_emits_context_for_hidden_status_on_post_tool_use(home):
    p = "ssh host1 ./transfer.sh --amount 10 | tail"
    base = {"tool_name": "Bash", "tool_input": {"command": p}}
    run_hook("pre", base, home)
    r = run_hook("post", dict(base, hook_event_name="PostToolUse",
                              tool_response={"stdout": "", "stderr": "", "interrupted": False}), home)
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUse" and "hidden by pipe" in out["additionalContext"]


def test_post_silent_on_clean_success(home):
    base = {"tool_name": "Bash", "tool_input": {"command": CMD}}
    run_hook("pre", base, home)
    r = run_hook("post", dict(base, tool_response={"stdout": "", "stderr": "", "interrupted": False}), home)
    assert r.stdout == "" and r.returncode == 0


# ------------------------------------------------------------------ fail open, loudly (item 6)

@pytest.mark.parametrize("kind", ["pre", "post"])
@pytest.mark.parametrize("raw", ["", "not json", "[1,2]"])
def test_malformed_stdin_fails_open_loudly(kind, raw, home):
    r = run_hook(kind, None, home, raw=raw)
    assert r.returncode == 0
    assert json.loads(r.stdout)["systemMessage"].startswith("once-guard is OFF for this call:")
    assert "once-guard warning" in r.stderr


@pytest.mark.parametrize("kind", ["pre", "post"])
def test_odd_but_valid_payloads_are_ignored_quietly(kind, home):
    for p in ({"tool_name": "Bash", "tool_input": 5}, {"tool_name": "Bash"}, {}):
        r = run_hook(kind, p, home)
        assert r.returncode == 0 and r.stdout == "" and r.stderr == ""


def test_broken_config_fails_open_loudly(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text("{nope")
    r = run_hook("pre", {"tool_name": "Bash", "tool_input": {"command": CMD}}, home)
    assert r.returncode == 0 and "OFF for this call" in json.loads(r.stdout)["systemMessage"]


def test_fail_closed_denies_on_internal_error(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps({"fail_closed": True, "patterns": [
        {"name": "bad", "regex": "(unclosed"}]}))
    r = run_hook("pre", {"tool_name": "Bash", "tool_input": {"command": CMD}}, home)
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert r.returncode == 0 and out["permissionDecision"] == "deny"
    assert "fail_closed" in out["permissionDecisionReason"]
    # post never denies, it only says so
    r = run_hook("post", {"tool_name": "Bash", "tool_input": {"command": CMD}}, home)
    assert "systemMessage" in json.loads(r.stdout)


@pytest.mark.parametrize("junk", ["", "{not json", "[1, 2]"])
def test_corrupt_state_is_moved_aside_and_rebuilt_from_ledger(home, junk):
    """Review case 9: a corrupt state.json used to disable the guard silently, forever."""
    pre(CMD)
    post_fail(CMD, FAIL255)
    (home / "state.json").write_text(junk)
    reason = pre(CMD, T0 + 5)
    assert reason and "unknown" in reason  # the 255 survived through the ledger
    assert list(home.glob("state.json.corrupt-*"))
    assert json.loads((home / "state.json").read_text())  # rebuilt, valid


def test_lock_timeout_raises_and_hook_says_so(home, monkeypatch):
    import fcntl
    home.mkdir(parents=True)
    fd = os.open(str(home / "lock"), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        monkeypatch.setattr(guard, "LOCK_TIMEOUT_SEC", 0.2)
        with pytest.raises(TimeoutError):
            pre(CMD)
    finally:
        os.close(fd)
    assert pre(CMD) is None  # lock free again


# ------------------------------------------------------------------ install (item 7)

def test_install_snippet_is_valid_and_isolated():
    d = json.loads(install_snippet())["hooks"]
    assert set(d) == {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
    assert " -I -m once_guard pre" in d["PreToolUse"][0]["hooks"][0]["command"]


def test_install_refuses_when_package_is_not_importable_under_isolated_mode(monkeypatch, capsys):
    monkeypatch.setattr(cli, "importable_isolated", lambda: False)
    assert main(["install"]) == 1
    cap = capsys.readouterr()
    assert cap.out == "" and "venv" in cap.err and "pipx" in cap.err and "--user" in cap.err


def test_install_prints_snippet_when_importable(monkeypatch, capsys):
    monkeypatch.setattr(cli, "importable_isolated", lambda: True)
    assert main(["install"]) == 0
    assert "PostToolUseFailure" in capsys.readouterr().out


def test_importable_isolated_checks_the_real_interpreter(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 1)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    assert cli.importable_isolated() is False
    assert seen["argv"][:3] == [sys.executable, "-I", "-c"]


# ------------------------------------------------------------------ masking (item 10)

def test_masking_planted_secrets_absent_from_ledger(home):
    secrets = ["s3cr3tPLANTED", "ghp_PLANTEDtoken0123456789", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Ng==",
               "deadbeefdeadbeefdeadbeefdeadbeef00112233", "hunter2pw"]
    cmd = ("ssh h ./send.sh API_KEY=%s --token %s -H 'Authorization: Bearer %s' "
           "--password=%s sig=%s" % (secrets[0], secrets[1], secrets[2], secrets[4], secrets[3]))
    pre(cmd)
    post_ok(cmd)
    blob = (home / "ledger.jsonl").read_text() + (home / "state.json").read_text()
    for s in secrets:
        assert s not in blob, s
    assert "ssh h ./send.sh" in blob  # the rest stays readable


@pytest.mark.parametrize("c", [
    "curl -X POST https://x/login -d '{\"password\":\"hunter2pw\"}'",
    "curl -X POST https://x/login -d '{\"token\": \"hunter2pw\"}'",
    "curl -X POST -d \"{\\\"secret\\\":\\\"hunter2pw\\\"}\" https://x",
    "curl -X POST -u admin:hunter2pw https://x",
    "curl -X POST --user admin:hunter2pw https://x",
    "curl -X POST https://admin:hunter2pw@x.example/api",
    "ssh h sshpass -p hunter2pw ssh y send",
    "ssh h sshpass -p 'hunter2pw' ssh y send",
    "ssh h ./send.sh --pass hunter2pw",
    "ssh h ./send.sh --passphrase=hunter2pw",
    "ssh h ./send.sh MyB64/Secret+Key/WithSlashes0123456789abcdEF==",
    "ssh h ./send.sh a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0uVwXyZ/Ab",
])
def test_masking_review_cases(c):
    out = guard.preview(" ".join(c.split()))
    assert "hunter2pw" not in out and "MyB64" not in out and "a1B2c3D4" not in out, out
    assert "***" in out


def test_masking_keeps_user_name_and_real_paths_readable():
    assert "admin:***" in guard.preview("curl -X POST -u admin:hunter2pw https://x")
    p = "ssh h /srv/app/releases/20261207_abcdef0123456789abcd/send"
    assert "***" not in guard.preview(p)
    assert "***" not in guard.preview("ssh h ./send.sh /var/lib/service/data/2026-12-07/run_000123456789")
    assert guard.mask("x" * 40) == "x" * 40


def test_slashy_random_string_that_is_not_a_path_is_masked():
    s = "Ab3/Cd4/Ef5/Gh6/Ij7/Kl8/Mn9/Op0/Qr1/St2"
    assert guard.mask("ssh h ./send.sh " + s).endswith("***")


def test_preview_truncated():
    assert len(guard.preview("ssh h send " + "a b " * 200)) <= 200


def test_mask_leak_rate_on_random_base64_secrets():
    """README quotes this measurement. 3 sizes x 5000 bare random secrets as a plain argument."""
    rnd = random.Random(20261207)
    leaks = 0
    for n in (32, 48, 64):
        for _ in range(5000):
            import base64
            s = base64.b64encode(rnd.randbytes(n)).decode()
            if s in guard.preview("ssh h ./send.sh " + s, 10000):
                leaks += 1
    assert leaks == 0, "%d of 15000 leaked" % leaks


# ------------------------------------------------------------------ retention, tool_use_id, perms (item 11)

def test_unknown_states_are_never_pruned_but_old_successes_are():
    pre(CMD)
    post_fail(CMD, FAIL255)
    pre("pm2 restart a", T0)
    post_ok("pm2 restart a", T0 + 1)
    later = T0 + 31 * 86400
    pre("pm2 restart b", later)  # any write triggers pruning
    st = guard.load_state()
    assert key_of_cmd(CMD) in st and st[key_of_cmd(CMD)]["state"] == "uncertain"
    assert key_of_cmd("pm2 restart a") not in st
    assert pre(CMD, later + 1)  # still denied 31 days later


def test_late_post_from_older_run_does_not_close_the_run_in_flight():
    pre(CMD, tuid="A")
    post_fail(CMD, FAIL255, T0 + 1, tuid="A")
    assert pre(acked(CMD), T0 + 2, tuid="B") is None  # B is in flight
    assert post_ok(CMD, T0 + 3, tuid="A") == "started"  # late result of A: ignored
    assert guard.load_state()[key_of_cmd(CMD)]["state"] == "started"
    assert post_ok(CMD, T0 + 4, tuid="B") == "done_ok"
    events = [json.loads(x)["event"] for x in open(os.path.join(guard.home_dir(), "ledger.jsonl"))]
    assert "late_post" in events


def test_post_without_ids_still_updates():
    pre(CMD)
    assert post_ok(CMD) == "done_ok"


def test_state_and_ledger_are_private_files(home):
    pre(CMD)
    post_ok(CMD)
    for name in ("state.json", "ledger.jsonl", "lock"):
        assert os.stat(home / name).st_mode & 0o777 == 0o600, name
    assert not list(home.glob("state.json.tmp.*"))


# ------------------------------------------------------------------ CLI (item 12) and misc

def test_resolve(capsys):
    pre(CMD)
    post_fail(CMD, FAIL255)
    k8 = key_of_cmd(CMD)[:8]
    assert main(["resolve", k8, "--failed-clean"]) == 0
    assert pre(CMD, T0 + 5) is None
    post_ok(CMD, T0 + 6)
    post_fail(CMD, FAIL255, T0 + 7)
    main(["resolve", k8, "--ok"])
    assert guard.load_state()[key_of_cmd(CMD)]["state"] == "done_ok"
    assert main(["resolve", "00000000", "--ok"]) == 1


@pytest.mark.parametrize("bad", ["", " ", "a", "abc", "zzzzzzzz"])
def test_resolve_refuses_empty_or_short_prefix(bad, capsys):
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert main(["resolve", bad, "--ok"]) == 1
    assert guard.load_state()[key_of_cmd(CMD)]["state"] == "uncertain"


def test_config_list_form_and_default(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps([{"name": "n", "regex": "^foo"}]))
    assert match("foo bar")["window_sec"] == 300
    assert match("pm2 restart x") is None


def test_example_config_equals_defaults():
    with open(os.path.join(ROOT, "config.example.json")) as f:
        assert json.load(f) == guard.DEFAULT_CONFIG


def test_non_bash_tool_ignored():
    assert guard.decide_pre({"tool_name": "Edit", "tool_input": {"command": CMD}}, T0) is None
    assert guard.record_post({"tool_name": "Read", "tool_input": {}}, T0) is None


def test_cli_test_and_status(capsys):
    assert main(["test", "ls"]) == 0
    assert "not guarded" in capsys.readouterr().out
    base = {"tool_name": "Bash", "tool_input": {"command": CMD}}
    guard.decide_pre(base)  # real clock
    main(["test", CMD])
    assert "may still be running" in capsys.readouterr().out
    guard.record_post(dict(base, hook_event_name="PostToolUseFailure", error=FAIL255))
    main(["test", CMD])
    out = capsys.readouterr().out
    assert "DENY" in out and "ONCE_GUARD_ACK=" + tok(CMD) in out
    main(["status"])
    assert "uncertain" in capsys.readouterr().out


# ------------------------------------------------------------------ subprocess: real hook entry

def test_hook_deny_json_shape(home):
    p = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s", "cwd": "/w",
         "tool_input": {"command": CMD}}
    assert run_hook("pre", p, home).stdout == ""
    out = json.loads(run_hook("pre", p, home).stdout)["hookSpecificOutput"]  # second call: in flight
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "deny"
    assert "may still be running" in out["permissionDecisionReason"]
    run_hook("post", dict(p, hook_event_name="PostToolUseFailure", error=FAIL255), home)
    out = json.loads(run_hook("pre", p, home).stdout)["hookSpecificOutput"]
    assert "ONCE_GUARD_ACK=" in out["permissionDecisionReason"]


def test_concurrent_same_command_only_one_allowed(home):
    p = {"tool_name": "Bash", "tool_input": {"command": CMD}, "session_id": "s"}
    with ThreadPoolExecutor(8) as ex:
        outs = list(ex.map(lambda _: run_hook("pre", p, home).stdout, range(8)))
    assert sum(1 for o in outs if o == "") == 1
    assert sum(1 for o in outs if "deny" in o) == 7


def test_concurrent_writers_keep_ledger_valid(home):
    def work(i):
        c = "pm2 restart bot%d" % i
        p = {"tool_name": "Bash", "tool_input": {"command": c}, "session_id": "s"}
        run_hook("pre", p, home)
        return run_hook("post", dict(p, tool_response={"stdout": "", "stderr": "", "interrupted": False}), home)
    with ThreadPoolExecutor(8) as ex:
        results = list(ex.map(work, range(24)))
    assert all(r.returncode == 0 and r.stderr == "" and r.stdout == "" for r in results)
    lines = (home / "ledger.jsonl").read_text().splitlines()
    assert len(lines) == 48
    for line in lines:
        json.loads(line)
    state = json.load(open(home / "state.json"))
    assert len(state) == 24 and all(v["state"] == "done_ok" for v in state.values())


# ================================================================== round 3

# ------------------------------------------------------------------ blocker: multi-step remote commands

MULTI_STEP = [
    "ssh h1 'cd /root/app && python3 xfer.py deposit 50'",
    "ssh h 'cd /srv && ./transfer.sh --amount 10'",
    "ssh h 'cd /srv; ./transfer.sh --amount 10'",
    'ssh h "source .env; python3 send.py 10"',
    "ssh h 'set -e\ncd /srv/app\n./transfer.sh --amount 10\n'",
    "ssh h bash -s <<'EOF'\ncd /srv/app\n./transfer.sh --amount 10\nEOF",
    'ssh h "echo 10 | ./send.sh"',
    "ssh h 'tail -1 log; ./withdraw.sh 5'",
    "ssh h 'ls /x && ./transfer.sh 5'",
    'ssh h "export K=1 && ./deposit.sh"',
    "ssh h 'python3 - <<EOF\nimport x; x.transfer(10)\nEOF'",
]


@pytest.mark.parametrize("c", MULTI_STEP)
def test_multi_step_remote_commands_are_guarded(c):
    """Review round 2: the precise pattern missed 11 of 12 of these."""
    assert match(c), c
    pre(c)
    post_fail(c, FAIL255)
    assert "unknown" in pre(c, T0 + 5)


@pytest.mark.parametrize("c", [
    "ssh h 'cd /srv && ./transfer.sh --amount 10'",
    'ssh h "cd /srv && ./transfer.sh --amount 10"',
    "ssh root@h 'cd /srv && ./transfer.sh --amount 10' 2>&1 | tail",
])
def test_quoted_compound_remote_command_has_a_stable_key(c):
    base = "ssh h 'cd /srv && ./transfer.sh --amount 10'"
    pre(base)
    post_fail(base, FAIL255)
    assert pre(c, T0 + 5), c


def test_multiline_script_key_ignores_a_trailing_newline():
    a, b = "ssh h 'set -e\n./transfer.sh 5\n'", "ssh h 'set -e\n./transfer.sh 5'"
    assert key_of_cmd(a) == key_of_cmd(b)


def test_loose_fallback_guards_what_the_precise_pattern_cannot_parse():
    c = "ssh h bash -s <<'EOF'\ncd /srv/app\n./transfer.sh --amount 10\nEOF"
    assert match(c)["key_text"] is None  # whole-command hash
    c2 = "ssh h echo it's ./transfer.sh 5"  # unbalanced quote
    assert match(c2)


def test_read_only_skip_applies_only_to_one_simple_command():
    assert match("ssh h tail -50 /var/log/transfer.log") is None
    assert match("ssh h 'tail -50 /var/log/transfer.log'") is None
    assert match("ssh h tail -1 log; ./withdraw.sh 5") is None  # the second command runs locally
    assert match("ssh h 'tail -1 log; ./withdraw.sh 5'")
    assert match("ssh h 'ls /x && ./transfer.sh 5'")


@pytest.mark.parametrize("c", ["ssh -B en0 h ./transfer.sh 5", "ssh -P tag h ./transfer.sh 5",
                               "ssh -B en0 -P t -p 22 -o X=1 h ./transfer.sh 5", "ssh h 2>&1 ./transfer.sh 5",
                               "ssh h -- ./transfer.sh 5", "ssh h sudo -u bot ./transfer.sh 5"])
def test_ssh_option_forms_match(c):
    assert match(c), c


def test_ssh_option_with_argument_does_not_change_the_key():
    assert key_of_cmd("ssh -B en0 -P t h ./transfer.sh 5") == key_of_cmd("ssh h ./transfer.sh 5")


# ------------------------------------------------------------------ curl / git pattern fixes

@pytest.mark.parametrize("c", ["curl -sd '{}' https://x/y", "curl -sSd @f https://x", "curl -X POST https://x",
                               "curl -sX POST https://x", "curl -XPOST https://x"])
def test_curl_forms_match(c):
    assert match(c), c


@pytest.mark.parametrize("c", ["curl -s https://x | jq . ; date -d yesterday",
                               "curl -s https://x && date -d yesterday", "curl -x proxy:8080 https://x",
                               "curl -H 'x: -d y' https://x", "curl https://x | grep -d foo"])
def test_curl_data_flag_must_belong_to_the_curl_invocation(c):
    assert match(c) is None, c


# ------------------------------------------------------------------ pipe scan start (item 2)

@pytest.mark.parametrize("c", [
    "ssh h ./transfer.sh 5 | curl -s -X POST -d @- https://log",
    "ssh h ./transfer.sh 5 2>/dev/null | tail -1; pm2 restart notifier",
])
def test_scan_starts_at_the_earliest_match_end(c):
    pre(c)
    assert post_ok(c) == "uncertain"
    assert "hidden by pipe" in guard.load_state()[key_of_cmd(c)]["note"]


# ------------------------------------------------------------------ more hidden exit forms (item 3)

@pytest.mark.parametrize("c", [
    'echo "$(ssh h ./transfer.sh 5)"', "echo `ssh h ./transfer.sh 5`", "! ssh h ./transfer.sh 5",
    "out=$(ssh h ./transfer.sh 5) && echo $out", "ssh -f h ./transfer.sh 5", "ssh -fN h ./transfer.sh 5",
    "ssh -tf h ./transfer.sh 5", "(ssh h ./transfer.sh 5)", "cd /w && ! ssh h ./transfer.sh 5",
    "ssh h './send.sh C:\\' | tail -2",
])
def test_hidden_exit_forms_are_uncertain(c):
    pre(c)
    assert post_ok(c) == "uncertain"


@pytest.mark.parametrize("c", ["ssh -F cfg h ./transfer.sh 5", "ssh -o Foo=f -p 22 h ./transfer.sh 5",
                               "ssh h ./transfer.sh -f 5", "echo $(date) ; ssh h ./transfer.sh 5",
                               "ssh -t h ./transfer.sh 5"])
def test_forms_that_do_not_hide_the_exit_status(c):
    pre(c)
    assert post_ok(c) == "done_ok"


@pytest.mark.parametrize("text", ["TIMED OUT", "Read from remote host h: Operation timed out",
                                  "Connection closed by host port 22",
                                  "ssh_dispatch_run_fatal: Connection to host port 22: x",
                                  "ssh: Could not resolve hostname h: Name or service not known",
                                  "Read from remote host h: Connection reset by peer",
                                  "Timeout, server h not responding."])
def test_more_transport_errors(text):
    pre(CMD)
    assert post_ok(CMD, stderr=text) == "uncertain"


@pytest.mark.parametrize("text", ["Connection to host1 closed.", "ConnectTimeout=10 applied",
                                  "class RequestTimeout is ok", "Timeout: 30"])
def test_normal_output_is_not_a_transport_error(text):
    """`ssh -t` ends with 'Connection to h closed.'; identifiers may contain Timeout."""
    pre(CMD)
    assert post_ok(CMD, stdout=text) == "done_ok"


# ------------------------------------------------------------------ failures are checked too (item 4)

def clean_cfg(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps({"patterns": [
        {"name": "deploy", "regex": r"deploy\.sh", "window_sec": 60, "fail_is_clean": True}]}))


def test_clean_failure_with_hidden_exit_is_uncertain(home):
    clean_cfg(home)
    c = "./deploy.sh prod 2>&1 | grep -q DONE"
    pre(c)
    assert post_fail(c, "Exit code 1\n") == "uncertain"
    assert pre(c, T0 + 2)


def test_clean_failure_with_transport_text_is_uncertain(home):
    clean_cfg(home)
    c = "ssh h ./deploy.sh prod"
    pre(c)
    assert post_fail(c, "Exit code 1\nConnection to h closed by remote host.") == "uncertain"


def test_plain_clean_failure_is_still_clean(home):
    clean_cfg(home)
    pre("./deploy.sh prod")
    assert post_fail("./deploy.sh prod", "Exit code 2\nprecheck failed") == "done_failed_clean"


# ------------------------------------------------------------------ in-flight window (item 5)

def test_second_run_while_first_is_in_flight_is_denied_without_token(home):
    assert pre(CMD) is None
    r = pre(CMD, T0 + 60, session="other")
    assert "may still be running" in r and "ONCE_GUARD_ACK" not in r
    assert "retry after" in r and guard.iso(T0 + 150) in r
    # an ack does not open it either
    assert "may still be running" in pre("ONCE_GUARD_ACK=00000000 " + CMD, T0 + 61)
    assert "ONCE_GUARD_ACK=" in pre(CMD, T0 + 151)  # after timeout + grace: acknowledgeable


def test_in_flight_window_follows_tool_timeout_and_is_capped():
    assert pre(CMD, timeout=300000) is None
    assert "may still be running" in pre(CMD, T0 + 329)
    assert "ONCE_GUARD_ACK=" in pre(CMD, T0 + 331)


def test_in_flight_window_cap_is_600_s():
    assert pre(CMD, timeout=9_000_000) is None
    assert "may still be running" in pre(CMD, T0 + 629)
    assert "ONCE_GUARD_ACK=" in pre(CMD, T0 + 631)


def test_acked_run_is_also_protected_while_in_flight():
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert pre(acked(CMD), T0 + 2) is None
    assert "may still be running" in pre(CMD, T0 + 3, session="other")


def test_in_flight_record_does_not_leak_into_the_next_record():
    pre(CMD)
    post_fail(CMD, FAIL255)
    assert guard.load_state()[key_of_cmd(CMD)]["inflight_until"] is None


# ------------------------------------------------------------------ same tool_use_id twice (item 6)

def test_same_tool_use_id_at_pre_twice_is_not_a_retry(home):
    assert pre(CMD, tuid="X") is None
    assert pre(CMD, T0 + 0.01, tuid="X") is None  # hook registered twice
    events = [json.loads(x)["event"] for x in (home / "ledger.jsonl").read_text().splitlines()]
    assert events == ["started"]
    assert "may still be running" in pre(CMD, T0 + 1, tuid="Y")  # a different call is a retry


# ------------------------------------------------------------------ config errors (item 7)

def test_fail_closed_bad_regex_says_how_to_recover(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text(json.dumps({"fail_closed": True, "patterns": [
        {"name": "bad", "regex": "(unclosed"}]}))
    r = run_hook("pre", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, home)
    reason = json.loads(r.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert str(home / "config.json") in reason and "once-guard test" in reason
    assert "fail_closed to false" in reason


def test_unparseable_config_with_fail_closed_true_in_text_denies(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text('{"fail_closed": true, "patterns": [oops')
    r = run_hook("pre", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, home)
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_unparseable_config_without_fail_closed_fails_open_loudly(home):
    home.mkdir(parents=True)
    (home / "config.json").write_text('{"fail_closed": false, "patterns": [oops')
    r = run_hook("pre", {"tool_name": "Bash", "tool_input": {"command": "ls"}}, home)
    assert "OFF for this call" in json.loads(r.stdout)["systemMessage"]


# ------------------------------------------------------------------ state validation (item 8)

@pytest.mark.parametrize("bad", [{"k": {"ts": 5.0}}, {"k": {"state": "done_ok"}}, {"k": 5}, {"k": {"state": 3, "ts": 1}}])
def test_invalid_state_record_means_corrupt_file(home, bad):
    pre(CMD)
    post_fail(CMD, FAIL255)
    state = json.loads((home / "state.json").read_text())
    state.update(bad)
    (home / "state.json").write_text(json.dumps(state))
    assert "unknown" in pre(CMD, T0 + 5)  # rebuilt from the ledger
    assert list(home.glob("state.json.corrupt-*"))


# ------------------------------------------------------------------ masking (item 11)

@pytest.mark.parametrize("c", [
    "ssh h ./send.sh --seed 'abandon ability able about above absent'",
    "ssh h ./send.sh MNEMONIC='abandon ability able about above absent'",
    "ssh h PRIVKEY=0xabc123 ./send.sh", "ssh h ./send.sh --priv hunter2pw",
    "curl -X POST -d 'pin=4821&amount=5' https://bank", "ssh h ./send.sh --pin 4821", "ssh h PIN=4821 ./send.sh",
])
def test_more_secret_names_are_masked(c):
    out = guard.preview(c)
    for secret in ("abandon", "0xabc123", "hunter2pw", "4821"):
        assert secret not in out, out


def test_words_that_merely_contain_pin_are_not_masked():
    assert "***" not in guard.preview("ssh h ./send.sh --mapping x --spinner y")


def test_header_values_in_quotes_keep_the_closing_quote():
    out = guard.preview("curl -X POST -H 'X-MBX-APIKEY: abcdef' -H 'Authorization: Bearer tok123' https://x")
    assert "abcdef" not in out and "tok123" not in out
    assert out.count("'") == 4, out


# ------------------------------------------------------------------ speed (item 12)

@pytest.mark.parametrize("c", [
    " ".join(["ssh"] * 4000), " ".join(["ssh h x"] * 2000), "ssh " + "-b x " * 3000 + "h ls",
    "ssh h " + "a " * 8000, " ".join(["curl"] * 3000), " ".join(["git push"] * 1500),
    "kubectl " + "-n a " * 3000 + "get", "ssh h " + "'a' " * 4000, "ssh h " + "'a b" * 3000,
])
def test_regex_speed_on_a_16kb_line(c):
    n = guard.normalise(c)[0]
    best = 9.0
    for _ in range(3):
        t = time.perf_counter()
        guard.match_patterns(guard.DEFAULT_CONFIG, n)
        best = min(best, time.perf_counter() - t)
    assert best < 0.1, "%.3fs" % best
