"""Hook entry points (`pre`, `post`) and the human CLI."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import List, Optional

from . import guard


def _out(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj))


def run_hook(kind: str) -> int:
    """Return 0 on any internal error (fail open), but say so loudly.

    The hook JSON `systemMessage` field is shown to the user; stderr is the
    fallback. With "fail_closed": true in the config, `pre` denies instead.
    """
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise ValueError("stdin JSON is not an object")
        if kind == "pre":
            reason = guard.decide_pre(payload)
            if reason:
                _out({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}})
        else:
            res = guard.process_post(payload)
            if res and res["context"]:
                event = payload.get("hook_event_name")
                if event not in ("PostToolUse", "PostToolUseFailure"):
                    event = "PostToolUseFailure" if "error" in payload else "PostToolUse"
                _out({"hookSpecificOutput": {"hookEventName": event,
                                             "additionalContext": res["context"]}})
    except Exception as exc:  # noqa: BLE001 - fail open on purpose, but loudly
        err = "%s: %s" % (type(exc).__name__, exc)
        sys.stderr.write("once-guard warning: %s (guard not applied)\n" % err)
        if kind == "pre" and guard.fail_closed():
            _out({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "once-guard internal error and fail_closed is on: %s. To recover: fix %s "
                    "(check each regex with `once-guard test \"<command>\"`) or set fail_closed to false. "
                    "Until then every Bash call is blocked." % (err, guard.config_path()))}})
        else:
            _out({"systemMessage": "once-guard is OFF for this call: " + err})
    return 0


def install_snippet() -> str:
    py = sys.executable or "python3"
    hook = lambda sub: {"type": "command", "command": "%s -I -m once_guard %s" % (py, sub)}  # noqa: E731
    return json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [hook("pre")]}],
        "PostToolUse": [{"matcher": "Bash", "hooks": [hook("post")]}],
        "PostToolUseFailure": [{"matcher": "Bash", "hooks": [hook("post")]}],
    }}, indent=2)


def importable_isolated() -> bool:
    """The hooks run `python -I -m once_guard`; -I hides user site-packages and PYTHONPATH."""
    r = subprocess.run([sys.executable, "-I", "-c", "import once_guard"],
                       capture_output=True, cwd="/")
    return r.returncode == 0


def cmd_test(command: str) -> int:
    cfg = guard.load_config()
    norm, _ = guard.normalise(command)
    pat = guard.match_patterns(cfg, norm)
    if pat is None:
        print("no match: this command is not guarded")
        return 0
    key = guard.key_of(norm, pat["key_text"])
    print("match: %s (window %ds, fail_is_clean=%s)" % (pat["name"], pat["window_sec"], pat["fail_is_clean"]))
    print("key8: %s" % key[:8])
    with guard.locked():
        rec = guard.load_state().get(key)
    now = time.time()
    eff = guard.effective_state(rec, now, cfg["stale_after_sec"])
    blocked = eff in guard.UNKNOWN_STATES or (eff == "done_ok" and now - rec["ts"] < pat["window_sec"])
    print("ledger state: %s" % eff)
    if rec and rec["state"] == "started" and now < (rec.get("inflight_until") or 0):
        verdict = "DENY (may still be running, no token until %s)" % guard.iso(rec["inflight_until"])
    elif blocked:
        verdict = "DENY (needs ONCE_GUARD_ACK=%s)" % guard.token_for(key, rec)
    else:
        verdict = "allow and record `started`"
    print("would: %s" % verdict)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("pre", "post"):
        return run_hook(argv[0])
    ap = argparse.ArgumentParser(prog="once-guard", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="recent guarded runs and their states")
    r = sub.add_parser("resolve", help="record the outcome you verified by hand")
    r.add_argument("key8")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--ok", action="store_true", help="it did run and succeeded")
    g.add_argument("--failed-clean", action="store_true", help="it did not run, safe to retry")
    t = sub.add_parser("test", help="show what the guard would do with a command")
    t.add_argument("command")
    sub.add_parser("install", help="print the hooks JSON for settings.json (does not edit it)")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        rows = guard.status_rows()
        if not rows:
            print("ledger is empty")
        for x in rows:
            print("%-8s  %-18s  %-20s  %-16s  %s" % (x["key8"], x["state"], x["iso"], x["name"], x["preview"]))
    elif a.cmd == "resolve":
        try:
            key = guard.resolve(a.key8, "ok" if a.ok else "failed-clean")
        except KeyError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
        print("marked %s as %s" % (key[:8], "done_ok" if a.ok else "done_failed_clean"))
    elif a.cmd == "test":
        return cmd_test(a.command)
    elif a.cmd == "install":
        if not importable_isolated():
            print("error: `%s -I -c 'import once_guard'` fails, so the hooks would not start.\n"
                  "The hooks run with -I, which ignores user site-packages and PYTHONPATH.\n"
                  "Install into a venv (python3 -m venv ~/.once-guard-venv && "
                  "~/.once-guard-venv/bin/pip install .) or with pipx, then run `once-guard install` "
                  "from that environment's Python. `pip install --user` does not work."
                  % sys.executable, file=sys.stderr)
            return 1
        print(install_snippet())
    return 0
