"""Core logic: config, normalising, masking, ledger, decisions. Stdlib only."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple

# --- pattern building blocks. Everything is bounded or deterministic so a long
# line cannot make the regex engine backtrack for long (see the speed test).
_VERB = r"(?:transfer|withdraw|deposit|send)"
# ssh options that take an argument (man ssh): -B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -P -p -Q -R -S -W -w
_SSH_OPTS = r"(?:\s+-[BbcDEeFIiJLlmOoPpQRSWw]\s+\S+|\s+-(?![BbcDEeFIiJLlmOoPpQRSWw]\s)\S+)*"
# one element of a remote command: a quoted string or a char that is not a shell separator
_EL = r"""(?:'[^']*'|"(?:[^"\\]|\\.)*"|(?!\s+\d*>)[^|;&>'"])"""
_VQ = (r"""(?:'[^']*?\b""" + _VERB + r"""\w*[^']*'|"(?:[^"\\]|\\.)*?\b""" + _VERB
       + r"""\w*(?:[^"\\]|\\.)*")""")
_REDIR = r"(?:\d*>>?&?\S*|&>\S+|<\S+)"
_RO = r"(?:tail|cat|less|grep|head|ls|journalctl|pm2 logs)"
# the remote command is ONE simple read-only command (so `ssh h 'tail x; ./send.sh'` is not skipped)
_BODY = r"""\b[^;&|'"]*"""
_RO_SIMPLE = ("(?:'" + _RO + _BODY + "'|\"" + _RO + _BODY + "\"|" + _RO + _BODY
              + r")(?=\s*(?:$|[|;&>]|\d*>))")
# Named group `key`: only this text (host + remote command) is hashed, so
# `2>&1 | tail`, `-o ConnectTimeout=10`, `user@` and quoting do not change the key.
_SSH_MONEY = (r"\bssh\b" + _SSH_OPTS + r"\s+(?P<key>\S+(?:\s+" + _REDIR + r")*\s+(?!" + _RO_SIMPLE + r")"
              + _EL + r"{0,120}?(?:\b" + _VERB + r"\w*|" + _VQ + r")" + _EL + r"{0,300})")
# Fallback with no key group: anything the precise pattern misses (heredocs, `;` in the
# remote command, unbalanced quotes) is still guarded, by a hash of the whole command.
# Anchored at the start so a long line is scanned once (only the first ssh matters).
# The options are matched inside a lookahead and then repeated by back-reference: this
# cannot be backtracked into (Python 3.9 has no atomic groups).
_SSH_LOOSE = (r"\A(?:(?!\bssh\b)[\s\S])*(?P<at>\bssh\b)(?=(?P<o>" + _SSH_OPTS + r"))(?P=o)\s+\S+\s+(?!" + _RO_SIMPLE
              + r")[\s\S]*?\b" + _VERB + r"\w*")
_ARGS = r"(?:\s+[^\s|;&'\"]+){0,6}?"  # a few plain words, never across a separator or quote
_CURL_METHOD = r"\s-[A-Za-z]*X[\s=]*(?i:post|put|patch|delete)\b|\s--request[\s=]*(?i:post|put|patch|delete)\b"
_CURL_DATA = r"\s(?:-[A-Za-z]*d|--data(?:-[a-z]+)*|--json|-F|--form|-T|--upload-file)(?![A-Za-z-])"

DEFAULT_CONFIG: Dict[str, Any] = {
    "stale_after_sec": 600,
    "fail_closed": False,
    "patterns": [
        {"name": "ssh-money-verb", "regex": _SSH_MONEY, "window_sec": 300, "fail_is_clean": False},
        {"name": "ssh-money-loose", "regex": _SSH_LOOSE, "window_sec": 300, "fail_is_clean": False},
        {"name": "pm2-restart", "regex": r"\bpm2\s+(?:restart|reload)\b",
         "window_sec": 120, "fail_is_clean": False},
        {"name": "kubectl-mutate", "regex": r"\bkubectl\b" + _ARGS + r"\s+(?:apply|delete)\b",
         "window_sec": 120, "fail_is_clean": False},
        {"name": "terraform-apply", "regex": r"\bterraform\b" + _ARGS + r"\s+(?:apply|destroy)\b",
         "window_sec": 300, "fail_is_clean": False},
        {"name": "http-mutate",
         "regex": r"\bcurl\b(?=" + _EL + r"{0,120}?(?:" + _CURL_METHOD + "|" + _CURL_DATA + "))",
         "window_sec": 120, "fail_is_clean": False},
        {"name": "git-force-push",
         "regex": (r"\bgit\b" + _ARGS + r"\s+push\b" + _EL + r"{0,80}?"
                   r"(?:\s(?:-[A-Za-z]*f[A-Za-z]*|--force\S*)(?=\s|$)|\s\+\S)"),
         "window_sec": 120, "fail_is_clean": False},
    ],
}

RETENTION_SEC = 30 * 86400
LOCK_TIMEOUT_SEC = 5.0
RETAINED_STATES = ("done_ok", "done_failed_clean")  # only these are ever pruned
# States that mean "we do not know what happened".
UNKNOWN_STATES = ("started", "uncertain", "done_failed")
_ACK_RE = re.compile(r"(?:\bexport\s+)?\bONCE_GUARD_ACK=([^\s;&|]*)\s*(?:(?:;|&&)\s*)?")
_TRANSPORT_RE = re.compile(
    r"Connection to [^\n]*? closed by remote host|Connection closed by|Connection reset|Broken pipe|"
    r"client_loop: send disconnect|ssh: connect to host|\bTimeout,\s*server|server [^\n]* not responding|"
    r"timed out|kex_exchange_identification|ssh_dispatch_run_fatal|Could not resolve hostname|"
    r"Read from remote host|packet_write_wait", re.I)
INFLIGHT_GRACE_SEC = 30
DEFAULT_TOOL_TIMEOUT_MS = 120000
MAX_TOOL_TIMEOUT_MS = 600000


def home_dir() -> str:
    return os.environ.get("ONCE_GUARD_HOME") or os.path.join(os.path.expanduser("~"), ".once-guard")


def _path(name: str) -> str:
    return os.path.join(home_dir(), name)


def config_path() -> str:
    return _path("config.json")


# ---------------------------------------------------------------- config

def load_config() -> Dict[str, Any]:
    p = _path("config.json")
    if not os.path.exists(p):
        return DEFAULT_CONFIG
    with open(p, encoding="utf-8") as f:
        raw = json.load(f)
    if isinstance(raw, list):
        raw = {"patterns": raw}
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(raw)
    return cfg


def fail_closed() -> bool:
    """True if config.json says fail_closed.

    A config that does not parse counts as fail_closed only if its raw text
    contains `"fail_closed": true`; otherwise the guard fails open (loudly).
    """
    try:
        return bool(load_config().get("fail_closed"))
    except Exception:  # noqa: BLE001
        try:
            with open(config_path(), encoding="utf-8", errors="replace") as f:
                return re.search(r'"fail_closed"\s*:\s*true', f.read()) is not None
        except OSError:
            return False


def match_patterns(cfg: Dict[str, Any], norm: str) -> Optional[Dict[str, Any]]:
    """Combine every matching pattern: longest window, clean only if all agree.

    `start`/`end` are the smallest start and end over all matches, used to decide
    which part of the command can hide its exit status. A pattern may mark where the
    guarded command begins with a named group `at`.
    """
    hits = []
    for pat in cfg["patterns"]:
        m = re.search(pat["regex"], norm)
        if m:
            hits.append((pat, m))
    if not hits:
        return None
    key_text = None
    for pat, m in hits:
        if "key" in m.re.groupindex and m.group("key") is not None:
            key_text = "%s|%s" % (pat.get("name", ""), _clean_group(m.group("key")))
            break
    starts = [m.start("at") if "at" in m.re.groupindex and m.group("at") is not None else m.start()
              for _, m in hits]
    return {"name": "+".join(p.get("name", p["regex"]) for p, _ in hits),
            "window_sec": max(int(p.get("window_sec", 300)) for p, _ in hits),
            "fail_is_clean": all(bool(p.get("fail_is_clean", False)) for p, _ in hits),
            "key_text": key_text,
            "start": min(starts), "starts": starts,
            "end": min(m.end() for _, m in hits)}


def _clean_group(text: str) -> str:
    text = text.replace("'", "").replace('"', "")
    return " ".join(re.sub(r"^\S*@", "", text.strip()).split()).rstrip("; ")


# ------------------------------------------------- normalise, key, masking

def normalise(command: str) -> Tuple[str, List[str]]:
    """Return (normalised command, ack tokens found).

    Every ONCE_GUARD_ACK=... is removed, wherever it sits, so a retry with a
    token hashes like the original. Newlines become `;` (they separate
    commands), whitespace runs collapse to one space.
    """
    acks = [m.group(1).lower() for m in _ACK_RE.finditer(command)]
    command = _ACK_RE.sub("", command)
    command = command.replace("\\\n", " ")
    command = re.sub(r"\s*\n\s*", " ; ", command)
    return " ".join(command.split()), acks


def key_of(norm: str, key_text: Optional[str] = None) -> str:
    return hashlib.sha256((key_text if key_text is not None else norm).encode("utf-8")).hexdigest()


def token_for(key: str, rec: Dict[str, Any]) -> str:
    """Ack token for one record. Every new record changes it, so a token is single use."""
    raw = "%s|%r|%s" % (key, rec["ts"], rec["state"])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]


_SSH_ARG_LETTERS = "BbcDEeFIiJLlmOoPpQRSWw"


def ssh_backgrounds(text: str) -> bool:
    """True if the ssh command at the start of `text` has -f (goes to the background)."""
    toks = text.split()
    i = 1
    while i < len(toks) and toks[i].startswith("-") and len(toks[i]) > 1:
        t = toks[i]
        if re.fullmatch(r"-[A-Za-z]+", t):
            for j, ch in enumerate(t[1:]):
                if ch == "f":
                    return True
                if ch in _SSH_ARG_LETTERS:
                    if j == len(t) - 2:
                        i += 1  # the option's argument is the next word
                    break
        i += 1
    return False


def hides_exit_status(norm: str, pat: Dict[str, Any]) -> bool:
    """True if the exit status of the guarded command may not reach Claude Code.

    That is the case when, after the matched span, an unquoted `|`, `;`, `||` or `&`
    follows; when the match sits inside `$(...)`, backticks or a subshell; when it is
    negated with a leading `!`; or when it is `ssh -f`.
    """
    start, end = pat["start"], pat["end"]
    if any(ssh_backgrounds(norm[x:]) for x in pat.get("starts", []) if norm[x:x + 3] == "ssh"):
        return True
    quote = None
    depth, bt, seg = 0, False, 0
    i, n = 0, len(norm)
    checked = False
    while i < n:
        if not checked and i >= start:
            checked = True
            if depth > 0 or bt or norm[seg:start].lstrip().startswith("!"):
                return True
        c = norm[i]
        nxt = norm[i + 1] if i + 1 < n else ""
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == '"':
            if c == '"':
                quote = None
            elif c == "`":
                bt = not bt
            elif c == "$" and nxt == "(":
                depth += 1
                i += 1
            elif c == ")" and depth:
                depth -= 1
        elif c in "'\"":
            quote = c
        elif c == "`":
            bt = not bt
        elif c == "$" and nxt == "(":
            depth += 1
            i += 1
        elif c == "(":
            depth += 1
            seg = i + 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c in ";|&":
            hit = i >= end
            if c == "|":
                if hit:
                    return True
                seg = i + 1
            elif c == ";":
                if hit and norm[i + 1:].strip(" ;"):
                    return True
                seg = i + 1
            else:  # &
                if nxt == "&":
                    i += 1
                    seg = i + 1
                elif (norm[i - 1] if i else "") in "<>" or nxt == ">":
                    pass  # redirect such as 2>&1 or &>file
                else:
                    if hit:
                        return True
                    seg = i + 1
        i += 1
    return False


_SECRET_WORD = (r"(?:key|token|secret|pass(?:w\w*|phrase)?|pwd|auth|credential|signature|seed|mnemonic|priv"
                r"|(?<![A-Za-z])pin(?![A-Za-z]))")
# a bare value stops before a quote, so the closing quote of `-H 'X-Api-Key: abc'` survives
_VALUE = r"""(?:"[^"]*"|'[^']*'|\\"[^"\\]*\\"|[^\s;&|'"]+)"""
# NAME=value, NAME: value and "name":"value" where NAME contains a secret-looking word
_KV_RE = re.compile(r"(?i)(\b[\w.-]*" + _SECRET_WORD + r"[\w.-]*[\\\"']*\s*[=:]\s*)" + _VALUE)
# --flag value / --flag=value
_FLAG_RE = re.compile(r"(?i)(--?[\w-]*" + _SECRET_WORD + r"[\w-]*(?:\s+|=))" + _VALUE)
_BEARER_RE = re.compile(r"""(?i)\b(bearer\s+)[^\s'"]+""")
_USER_RE = re.compile(r"(\s(?:-u|--user|--proxy-user)(?:\s+|=)['\"]?[^\s:'\"]+:)[^\s'\"]+")
_URL_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)[^\s/@]+(@)")
_SSHPASS_RE = re.compile(r"(\bsshpass\b[^|;&]*?\s-p\s*)" + _VALUE)
_LONG_RE = re.compile(r"[A-Za-z0-9+/_=-]{32,}")


def _pathlike(s: str) -> bool:
    if not s.startswith(("/", "~/", "./", "../")) or "+" in s or "=" in s:
        return False
    segs = [x for x in s.split("/") if x]
    # a random base64 segment mixes upper case, lower case and digits
    return not any(len(x) >= 8 and re.search(r"[A-Z]", x) and re.search(r"[a-z]", x)
                   and re.search(r"\d", x) for x in segs)


def _mask_long(m: "re.Match[str]") -> str:
    s = m.group(0)
    if _pathlike(s) or re.fullmatch(r"[a-z-]+|[A-Z-]+", s):
        return s
    return "***"


def mask(text: str) -> str:
    text = _BEARER_RE.sub(r"\1***", text)
    text = _SSHPASS_RE.sub(r"\1***", text)
    text = _URL_RE.sub(r"\1***\2", text)
    text = _USER_RE.sub(r"\1***", text)
    text = _FLAG_RE.sub(r"\1***", text)
    text = _KV_RE.sub(r"\1***", text)
    return _LONG_RE.sub(_mask_long, text)


def preview(norm: str, limit: int = 200) -> str:
    s = mask(norm)
    return s if len(s) <= limit else s[: limit - 3] + "..."


# ------------------------------------------------------------- ledger

@contextlib.contextmanager
def locked() -> Iterator[None]:
    os.makedirs(home_dir(), mode=0o700, exist_ok=True)
    fd = os.open(_path("lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + LOCK_TIMEOUT_SEC
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except (BlockingIOError, PermissionError):
                if time.monotonic() >= deadline:
                    raise TimeoutError("ledger lock busy for %.0fs" % LOCK_TIMEOUT_SEC)
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)  # closing releases the flock


def _rebuild_from_ledger() -> Dict[str, Dict[str, Any]]:
    state: Dict[str, Dict[str, Any]] = {}
    try:
        with open(_path("ledger.jsonl"), encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if isinstance(e, dict) and e.get("key") and e.get("state"):
                    state[e["key"]] = {k: v for k, v in e.items() if k not in ("event", "key")}
    except FileNotFoundError:
        pass
    return state


def load_state(now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """Read state.json. A corrupt file is moved aside and rebuilt from the ledger."""
    try:
        with open(_path("state.json"), encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and all(
                isinstance(v, dict) and isinstance(v.get("state"), str)
                and isinstance(v.get("ts"), (int, float)) for v in data.values()):
            return data
        raise ValueError("state.json is not a map of valid records")
    except FileNotFoundError:
        return {}
    except ValueError:
        now = time.time() if now is None else now
        os.replace(_path("state.json"), _path("state.json.corrupt-%d" % now))
        state = _rebuild_from_ledger()
        save_state(state, now)
        return state


def save_state(state: Dict[str, Dict[str, Any]], now: float) -> None:
    state = {k: v for k, v in state.items()
             if v.get("state") not in RETAINED_STATES or now - v.get("ts", 0) < RETENTION_SEC}
    tmp = _path("state.json.tmp.%d" % os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(state, indent=1, sort_keys=True).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, _path("state.json"))


def append_ledger(event: Dict[str, Any]) -> None:
    fd = os.open(_path("ledger.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (json.dumps(event, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(ts))


def effective_state(rec: Optional[Dict[str, Any]], now: float, stale_after: float) -> str:
    if not rec:
        return "none"
    st = rec["state"]
    if st == "started" and now - rec["ts"] > stale_after:
        return "uncertain"
    return st


def _record(state: Dict[str, Dict[str, Any]], key: str, event: str, now: float, **fields: Any) -> None:
    entry = dict(state.get(key, {}))
    entry.update(exit=None, note="", inflight_until=None)  # nothing carries over from the last run
    entry.update(fields)
    entry.update({"state": event, "ts": now, "iso": iso(now)})
    state[key] = entry
    append_ledger(dict(entry, event=event, key=key))


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _command(payload: Dict[str, Any]) -> Optional[str]:
    cmd = _as_dict(payload.get("tool_input")).get("command")
    return cmd if payload.get("tool_name") == "Bash" and isinstance(cmd, str) else None


# --------------------------------------------------------------- Pre

def deny_message(key: str, rec: Dict[str, Any], eff: str, now: float, window: int) -> str:
    tok = token_for(key, rec)
    when = iso(rec["ts"])
    if eff == "done_ok":
        return ("once-guard: this exact command already succeeded at %s (%ds ago, window %ds). "
                "This looks like an accidental re-run. To run it again on purpose, prefix the "
                "command with ONCE_GUARD_ACK=%s" % (when, now - rec["ts"], window, tok))
    why = {"started": "started, but no result was recorded",
           "uncertain": "ended with an unknown result (%s)" % (rec.get("note") or "lost or killed"),
           "done_failed": "failed with exit %s and may have partly run" % rec.get("exit")}[eff]
    return ("once-guard: this exact command %s at %s. Its outcome is unknown. "
            "Verify on the target first (balance, order list, process state). "
            "To run it again on purpose, prefix the command with ONCE_GUARD_ACK=%s. "
            "The token works once." % (why, when, tok))


def decide_pre(payload: Dict[str, Any], now: Optional[float] = None) -> Optional[str]:
    """Return a deny reason, or None to allow. Writes the `started` record."""
    now = time.time() if now is None else now
    cmd = _command(payload)
    if cmd is None:
        return None
    cfg = load_config()
    norm, acks = normalise(cmd)
    pat = match_patterns(cfg, norm)
    if pat is None:
        return None
    key = key_of(norm, pat["key_text"])
    tuid = payload.get("tool_use_id")
    timeout_ms = _as_dict(payload.get("tool_input")).get("timeout")
    if not isinstance(timeout_ms, (int, float)) or timeout_ms <= 0:
        timeout_ms = DEFAULT_TOOL_TIMEOUT_MS
    timeout_ms = min(timeout_ms, MAX_TOOL_TIMEOUT_MS)
    meta = {"name": pat["name"], "session_id": payload.get("session_id"), "cwd": payload.get("cwd"),
            "preview": preview(norm), "tool_use_id": tuid,
            "inflight_until": now + timeout_ms / 1000.0 + INFLIGHT_GRACE_SEC}
    with locked():
        state = load_state(now)
        rec = state.get(key)
        if rec and rec["state"] == "started":
            if tuid and rec.get("tool_use_id") == tuid:
                return None  # the same call seen twice (hook registered twice): not a retry
            until = rec.get("inflight_until") or 0
            if now < until:
                # Possibly still running. No token: acking a live run would start a second one.
                append_ledger({"event": "denied", "key": key, "ts": now, "iso": iso(now),
                               "over": "inflight", "session_id": payload.get("session_id")})
                return ("once-guard: this exact command may still be running (started %s). "
                        "Do not start it again. Check the target, or retry after %s."
                        % (iso(rec["ts"]), iso(until)))
        eff = effective_state(rec, now, cfg["stale_after_sec"])
        blocked = eff in UNKNOWN_STATES or (eff == "done_ok" and now - rec["ts"] < pat["window_sec"])
        via_ack = False
        if blocked:
            if token_for(key, rec) in acks:  # token of the CURRENT record only
                via_ack = True
                append_ledger({"event": "ack", "key": key, "ts": now, "iso": iso(now),
                               "over": eff, "session_id": payload.get("session_id")})
            else:
                append_ledger({"event": "denied", "key": key, "ts": now, "iso": iso(now),
                               "over": eff, "session_id": payload.get("session_id"),
                               "bad_ack": bool(acks)})
                return deny_message(key, rec, eff, now, pat["window_sec"])
        _record(state, key, "started", now, via_ack=via_ack, **meta)
        save_state(state, now)
    return None


# -------------------------------------------------------------- Post

def classify(payload: Dict[str, Any], hidden: bool = False) -> Tuple[str, Optional[int], str]:
    """Return (outcome, exit code, note). outcome: ok | uncertain | failed.

    Claude Code sends a successful Bash call to PostToolUse with tool_response
    {stdout, stderr, interrupted, ...} and a non-zero exit to PostToolUseFailure
    with `error` = "Exit code N\\n<output>". Both shapes are handled.
    """
    ti = _as_dict(payload.get("tool_input"))
    resp = payload.get("tool_response")
    err = payload.get("error")
    if ti.get("run_in_background"):
        return "uncertain", None, "background command, outcome not observed"
    if isinstance(resp, dict):
        if any("background" in str(k).lower() and v for k, v in resp.items()):
            return "uncertain", None, "moved to the background"
    out_text = ""
    if isinstance(resp, dict):
        out_text = "%s\n%s" % (resp.get("stdout") or "", resp.get("stderr") or "")
    elif isinstance(resp, str):
        out_text = resp
    if isinstance(err, str):
        out_text += "\n" + err
    if "moved to the background" in out_text:
        return "uncertain", None, "moved to the background"
    text = err if isinstance(err, str) else resp if isinstance(resp, str) else None
    if payload.get("is_interrupt"):
        return "uncertain", None, "interrupted"
    if isinstance(resp, dict):
        for k in ("exitCode", "exit_code", "returnCode", "returncode"):
            if isinstance(resp.get(k), int):
                return _finish(_by_code(resp[k]), out_text, hidden)
        if resp.get("interrupted"):
            return "uncertain", None, "interrupted"
        if payload.get("hook_event_name") != "PostToolUseFailure":
            return _finish(("ok", 0, ""), out_text, hidden)
        text = text or ""
    if text is None:
        return "uncertain", None, "failure without details" if err is not None else "no tool_response"
    if re.search(r"timed out", text[:300], re.I):
        return "uncertain", None, "timeout"
    m = re.match(r"\s*Exit code (-?\d+)", text)
    if m:
        return _finish(_by_code(int(m.group(1))), out_text, hidden)
    return "uncertain", None, "no exit code in failure text"


def _finish(res: Tuple[str, Optional[int], str], out_text: str, hidden: bool) -> Tuple[str, Optional[int], str]:
    """Neither a success nor a plain failure is trusted when the output or the command shape
    hides what really happened (a clean failure must not let a transfer run twice)."""
    if res[0] == "uncertain":
        return res
    if _TRANSPORT_RE.search(out_text):
        return "uncertain", res[1], "ssh transport error in the output"
    if hidden:
        return "uncertain", res[1], "exit status hidden by pipe/list"
    return res


def _by_code(code: int) -> Tuple[str, Optional[int], str]:
    if code == 0:
        return "ok", 0, ""
    if code == 255:
        return "uncertain", code, "exit 255 (ssh connection error)"
    if code == 124 or code < 0 or code >= 128:
        return "uncertain", code, "timeout or killed by signal"
    return "failed", code, ""


def process_post(payload: Dict[str, Any], now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Write the outcome record.

    Return None for a command we do not guard, else {"state", "note", "context"};
    `context` is a message for the agent when the outcome is unknown.
    """
    now = time.time() if now is None else now
    cmd = _command(payload)
    if cmd is None:
        return None
    cfg = load_config()
    norm, _ = normalise(cmd)
    pat = match_patterns(cfg, norm)
    if pat is None:
        return None
    key = key_of(norm, pat["key_text"])
    outcome, code, note = classify(payload, hides_exit_status(norm, pat))
    if outcome == "ok":
        new = "done_ok"
    elif outcome == "uncertain":
        new = "uncertain"
    else:
        new = "done_failed_clean" if pat["fail_is_clean"] else "done_failed"
    tuid = payload.get("tool_use_id")
    with locked():
        state = load_state(now)
        rec = state.get(key)
        if (rec and rec["state"] == "started" and tuid and rec.get("tool_use_id")
                and rec["tool_use_id"] != tuid):
            # a late result from an older run must not close the run that is in flight
            append_ledger({"event": "late_post", "key": key, "ts": now, "iso": iso(now),
                           "would_be": new, "exit": code, "tool_use_id": tuid})
            return {"state": rec["state"], "note": "late result ignored", "context": None}
        _record(state, key, new, now, exit=code, note=note, name=pat["name"], via_ack=False,
                preview=preview(norm), session_id=payload.get("session_id"),
                cwd=payload.get("cwd"), tool_use_id=tuid)
        save_state(state, now)
    context = None
    if new in UNKNOWN_STATES:
        shown = note or ("exit %s, may have partly run" % code)
        context = ("once-guard: outcome of this command is unknown (%s). Do not re-run it or any "
                   "variant (other flags, host alias, pipes) before verifying on the target." % shown)
    return {"state": new, "note": note, "context": context}


def record_post(payload: Dict[str, Any], now: Optional[float] = None) -> Optional[str]:
    res = process_post(payload, now)
    return res["state"] if res else None


# ---------------------------------------------------------- CLI helpers

def resolve(prefix: str, outcome: str, now: Optional[float] = None) -> str:
    now = time.time() if now is None else now
    prefix = prefix.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{4,64}", prefix):
        raise KeyError("key prefix must be 4 to 64 hex characters")
    new = {"ok": "done_ok", "failed-clean": "done_failed_clean"}[outcome]
    with locked():
        state = load_state(now)
        hits = [k for k in state if k.startswith(prefix)]
        if len(hits) != 1:
            raise KeyError("no match" if not hits else "ambiguous prefix")
        _record(state, hits[0], new, now, note="resolved by hand", via_ack=False)
        save_state(state, now)
    return hits[0]


def status_rows(now: Optional[float] = None, limit: int = 20) -> List[Dict[str, Any]]:
    now = time.time() if now is None else now
    cfg = load_config()
    with locked():
        state = load_state(now)
    rows = []
    for k, v in sorted(state.items(), key=lambda kv: -kv[1].get("ts", 0))[:limit]:
        eff = effective_state(v, now, cfg["stale_after_sec"])
        shown = eff if eff == v["state"] else "%s (stale)" % eff
        rows.append({"key8": k[:8], "state": shown, "iso": v.get("iso", ""),
                     "name": v.get("name", ""), "preview": v.get("preview", "")})
    return rows
