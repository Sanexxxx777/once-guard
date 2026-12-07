# once-guard

A pair of Claude Code hooks for the Bash tool. It refuses to run a risky command a second time when it does not know what happened the first time.

## Why

An agent runs `ssh prod ./transfer.sh --amount 10`. The connection drops and ssh exits with 255. The agent cannot tell if the transfer ran. Its default is to try again. If the first run had gone through, the money moves twice.

Allow and deny lists judge the command. They do not look at what happened to it last time. once-guard keeps that history.

## How it works

Before a Bash call, the PreToolUse hook checks the command against your risky patterns. If it matches, the guard looks up the command in a local ledger.

- No record: the command is allowed and a `started` record is written.
- Last record is `started` and the run may still be going (see "In flight" below): the command is denied, with no token.
- Last record is `started` (past that window), `uncertain` or a non-clean failure: the command is denied. The reason tells the agent to check the real state first (balance, order list, process list).
- Last record is `done_ok` and it is still inside the pattern's window: the command is denied as a duplicate.

After the call, the PostToolUse hook writes the outcome. When the outcome is unknown, it also adds a note to the agent's context: do not re-run this command or any variant before verifying on the target.

| What happened | Recorded as |
|---|---|
| exit 0 | `done_ok` |
| exit 255, exit 124, killed by a signal (128 or more), timeout, interrupt | `uncertain` |
| a success or a failure, but ssh transport text in the output (`Connection to ... closed by remote host`, `Connection closed by`, `Connection reset`, `Broken pipe`, `client_loop: send disconnect`, `ssh: connect to host`, `Timeout, server ... not responding`, `timed out`, `kex_exchange_identification`, `ssh_dispatch_run_fatal`, `Could not resolve hostname`, `Read from remote host`; case does not matter) | `uncertain` |
| a success or a failure, but the exit status may be hidden: an unquoted `\|`, `;`, `\|\|` or `&` follows the matched command, or the command sits inside `$(...)`, backticks or a subshell, or is negated with `!`, or is `ssh -f` | `uncertain` ("exit status hidden by pipe/list") |
| moved to the background by Claude Code, or `run_in_background` | `uncertain` |
| other non-zero exit | `done_failed`, treated like `uncertain` |
| other non-zero exit, and the pattern has `fail_is_clean: true` | `done_failed_clean`, safe to retry |

The plain line `Connection to host closed.` (what `ssh -t` prints on a normal exit) is not an error. A word like `Timeout` inside an identifier (`ConnectTimeout`) is not either.

The pipe rule exists because `ssh host ./send.sh 2>&1 | tail` exits 0 even when ssh exits 255. A command written that way is never recorded as a success.

A failure that is marked clean (`fail_is_clean`) goes through the same two checks. A clean failure with a hidden exit or transport text is `uncertain`, never `done_failed_clean`.

### In flight

At PreToolUse the guard stores the call's `timeout` (default 120 seconds, capped at 600) plus 30 seconds. While a `started` record is younger than that, a second run of the same command is denied with no token ("may still be running, retry after <time>"). Even the token of an earlier denial does not help. After that time the record can be acknowledged as described below. The same `tool_use_id` seen twice at PreToolUse (a hook registered twice) is one call, not a retry.

A `started` record with no outcome after `stale_after_sec` (default 600) counts as `uncertain`. This covers a session that died mid-command. Unknown states are never pruned from the ledger. Old successes are dropped after 30 days.

A late result from an older run (different `tool_use_id`) is logged but does not close the run that is in flight.

### The ack token

To run a denied command on purpose, put the token from the denial message in front of it:

    ONCE_GUARD_ACK=4536c057 ssh prod ./transfer.sh --amount 10

The token is made from the key and the current ledger record. It does not depend on the session: any session that holds the token of the record that is current right now can use it. Every new record (started, uncertain, done) gives a new token, so one token allows one run. Once the run it allowed has started, that token is dead. If that run also ends unknown, the next denial shows a new one. A token from an older denial or an earlier record does not work, whichever session it came from. The token can sit anywhere in the command (after `export`, after `cd x &&`). It is removed before the command is hashed.

## Install

Python 3.9 or newer, standard library only. Linux and macOS. Windows is not supported (the ledger uses `fcntl`).

The hooks run `python -I -m once_guard`. The `-I` flag ignores user site-packages and `PYTHONPATH`. So `pip install --user` does not work. Install into a venv or with pipx:

    python3 -m venv ~/.once-guard-venv
    ~/.once-guard-venv/bin/pip install .
    ~/.once-guard-venv/bin/once-guard install

or

    pipx install .
    once-guard install

`once-guard install` first checks that `python -I -c "import once_guard"` works for the Python it runs under. If it does not, it refuses and says why. Otherwise it prints the hooks JSON. Merge it into your `settings.json` yourself. The tool never edits your settings. The snippet registers three hooks, all with matcher `Bash`:

- `PreToolUse` runs `<python> -I -m once_guard pre`
- `PostToolUse` runs `<python> -I -m once_guard post` (the command exited 0)
- `PostToolUseFailure` runs `<python> -I -m once_guard post` (non-zero exit, timeout)

Claude Code sends a failed Bash call to `PostToolUseFailure`, not to `PostToolUse`. Without the third hook, a failed run would stay `started` and be treated as unknown. That is safe, but less precise.

The hook handler field `onFailure` (documented for Claude Code 2.1.295 and later) accepts `"block"`. If you add it to the `PreToolUse` entry, a hook process that crashes outright, for example because the interpreter is gone, blocks the call instead of letting it through. once-guard does not set it for you.

## Config

`~/.once-guard/config.json`. Without it, the built-in patterns are used. `config.example.json` shows the format.

    {
      "stale_after_sec": 600,
      "fail_closed": false,
      "patterns": [
        {"name": "pm2-restart", "regex": "\\bpm2\\s+(?:restart|reload)\\b",
         "window_sec": 120, "fail_is_clean": false}
      ]
    }

- `regex` is a Python regex, searched in the command after whitespace is collapsed. A newline counts as `;`. Patterns must stay cheap: the built-ins are bounded so a 16 KB line is matched in well under 100 ms. A pattern of your own with nested open-ended repeats can be slow.
- `window_sec` is how long after a success the same command counts as a duplicate.
- `fail_is_clean` is for commands with a dry pre-check, where a non-zero exit means nothing ran. A lost connection or a timeout is never clean.
- All patterns that match are combined: the longest window wins, and a failure is clean only if every matching pattern says so.
- A pattern may have a named group `(?P<key>...)`. Then only the text of that group is hashed (quotes removed, `user@` removed). The built-in ssh pattern uses it for the host plus the remote command. So `ssh -o ConnectTimeout=10 root@host cmd 2>&1 | tail` and `ssh host 'cmd'` share one key. Without the group, the whole normalised command is hashed.
- `fail_closed: true` makes the PreToolUse hook deny the call when the guard itself fails. The denial names the config file and how to recover (fix the regex, check it with `once-guard test "<command>"`, or set `fail_closed` to false). While it is on, every Bash call is blocked until the config works again. If `config.json` cannot be parsed at all, the guard reads the raw text: it counts as `fail_closed` only if the text contains `"fail_closed": true`. Otherwise it fails open, loudly. The default is fail open.

Built-in patterns:

- `ssh` with a remote command containing transfer, withdraw, deposit or send (also `transfer_funds.py`, `withdrawal.sh`). This is two patterns. The precise one reads the ssh options (`-o X`, `-B x`, `-P x`, `-p 22`, and so on), the host and the remote command, quote-aware: `ssh h 'cd /srv && ./transfer.sh 5'` matches, and its key is the host plus the remote command. The loose one has no key group and hashes the whole command. It catches what the precise one cannot parse: heredocs, `;` outside quotes, unbalanced quotes, or a long remote command (the verb must come within about 120 characters of plain text). The read-only skip (`tail`, `cat`, `less`, `grep`, `head`, `ls`, `journalctl`, `pm2 logs`) applies only when the remote command is ONE simple read-only command. `ssh h tail -50 transfer.log` is skipped. `ssh h 'tail -1 log; ./withdraw.sh 5'` is not.
- `pm2 restart|reload`
- `kubectl ... apply|delete`
- `terraform ... apply|destroy`
- `curl` with `-X`/`--request` POST, PUT, PATCH or DELETE (method in any case; `-x` is curl's proxy flag and is ignored), or with `-d` (also inside a cluster such as `-sd`), `--data*`, `--json`, `-F`, `--form`, `-T`, `--upload-file`. The flag must belong to the curl invocation: the scan stops at the first unquoted `|`, `;` or `&`, so `curl x | jq . ; date -d yesterday` does not match.
- `git push` with `-f` (also in a cluster), `--force*` or a `+ref`

The directory can be moved with the `ONCE_GUARD_HOME` environment variable.

## Commands

    once-guard status                    recent guarded runs and their states
    once-guard test "<command>"          would it match, and what would happen
    once-guard resolve <key> --ok        you checked: it ran and succeeded
    once-guard resolve <key> --failed-clean   you checked: it did not run, retry is safe
    once-guard install                   check the install, print the hooks JSON

`<key>` is the first 4 to 64 hex characters of the key shown by `status`.

## When the guard breaks

The guard fails open, but not quietly. On any internal error (bad stdin, broken config, ledger lock busy for 5 seconds) it prints `{"systemMessage": "once-guard is OFF for this call: <error>"}` so Claude Code shows it to you, writes the same to stderr, and exits 0. With `fail_closed: true` the PreToolUse hook denies instead.

A corrupt `state.json` is moved to `state.json.corrupt-<time>` and rebuilt from `ledger.jsonl`.

## Privacy

The ledger stores the full SHA-256 of the key and a preview of at most 200 characters. Nothing leaves the machine. Files are created with mode 600, and the state file is flushed to disk before it replaces the old one.

In the preview, these are replaced with `***`:

- values after names that contain key, token, secret, pass, pwd, auth, credential, signature, seed, mnemonic, priv, or the word pin (`API_KEY=x`, `"password": "x"`, `--token x`, `--passphrase=x`, `--seed 'a b c'`, `PIN=1234`; `mapping` is left alone). A quoted header such as `-H 'X-Api-Key: abc'` keeps its closing quote.
- `Bearer` values, `-u user:pw`, `--user user:pw`, `scheme://user:pw@host`, `sshpass -p x`
- any run of 32 or more characters from `[A-Za-z0-9+/_=-]`, unless it is only lower case letters and hyphens (or only upper case), or it starts with `/`, `~/`, `./` or `../` and looks like a path (no segment of 8 or more characters that mixes upper case, lower case and digits)

Masking is a regex pass. It is not complete, and this is what it does not catch:

- A secret with no keyword in front of it and fewer than 32 characters. Measured the same way as the table below: 16-byte base64 secrets (24 characters) leaked 99.9 percent of the time, and 8-byte and 12-byte hex secrets (16 and 24 characters) leaked 100 percent.
- Secrets in forms the rules do not know.

Measured on random secrets passed as a plain argument (`ssh h ./send.sh <secret>`), 20,000 each, with the shipped rules:

| Secret | Length | Leaked |
|---|---|---|
| base64, 24 bytes | 32 chars | 0.01 percent (2 of 20,000) |
| base64 and base64url, 32, 48 and 64 bytes | 44 to 88 chars | 0 of 20,000, in every size |
| hex, 16, 20 and 32 bytes | 32, 40, 64 chars | 0 of 20,000, in every size |

The leaks at 32 characters come from random strings that start with `/` and pass as a path. The test suite repeats the 32, 48 and 64 byte measurement with 5,000 secrets each and a fixed seed. Do not rely on masking. Keep real secrets out of command lines.

## What it does not do

- It is not a sandbox. It is not a security boundary.
- A regex can be bypassed. An agent that rewrites the command (a wrapper script, `bash -c`, a different tool, a changed argument such as `--amount=10` instead of `--amount 10`) gets a different key or no match. This tool guards against honest retries, not against an adversary.
- The agent can run `once-guard resolve <key> --ok` or `--failed-clean` itself, or edit the ledger. For the same reason it is not a control against a hostile agent. If that matters, deny `once-guard` and the ledger directory in your permission rules.
- It cannot see what happened on the target. After `resolve`, the ledger only knows what you told it.
- Claude Code runs a `Bash` PreToolUse hook for commands started with the Monitor tool too, but a `Bash` PostToolUse hook does not run for Monitor. A guarded command started through Monitor stays `started`. The documentation says the hook then gets a Bash call, so the guard cannot tell it apart. Use `resolve` for such a record.
- If another PreToolUse hook or a permission prompt refuses the call after once-guard allowed it, no result arrives and the record stays `started`. The next try shows a denial with a token. Use `resolve --failed-clean` if you know it did not run.
- It does not parse shell fully. The pipe and list rule uses a simple quote-aware scan. It can say `uncertain` for a command that was fine (for example an unquoted `&` in a URL). It errs towards asking you to verify.
- A heredoc is such a case. A newline outside quotes is a command separator, so `ssh h bash -s <<'EOF' ... EOF` is always recorded as `uncertain`, even when it worked. The ssh exit status of a heredoc is in fact visible, but the guard cannot tell it from `ssh h cmd` followed by more commands. Confirm and use `resolve --ok`.
- Different arguments are different keys. `--amount=10` and `--amount 10`, a wrapper script, or another alias of the same host are not unified.

## Credit

The idea comes from the approvals design in [n8n-io/nod](https://github.com/n8n-io/nod) (`src/server/approvals.ts`, Apache-2.0): an action left in `executing` at restart becomes `uncertain`, and `uncertain` is never retried on its own. once-guard applies that rule to a different surface, Claude Code Bash hooks. It shares no code with nod.

## License

MIT. Copyright 2026 Aleksandr Shulgin.

Author: Aleksandr Shulgin ([@Aleksandr_NFA](https://t.me/Aleksandr_NFA), [github.com/Sanexxxx777](https://github.com/Sanexxxx777)).
