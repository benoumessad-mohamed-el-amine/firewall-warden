# Daemon, audit log and native fast hook

## Daemon (`warden-serve`)

The daemon is optional. It's a long-running process that:

- loads the classifier and policy **once**, instead of on every hook call
- **hot-reloads** the policy when the file changes
- streams a **hash-chained audit log** straight to disk, with a tail checkpoint (see below)
- tracks **cross-call taint** per connection (disable with `--no-taint` or `WARDEN_NO_TAINT=1`)
- optionally hosts the **LLM judge** (`WARDEN_JUDGE_ENDPOINT`, see [taint-and-judge.md](taint-and-judge.md#optional-llm-judge))

```bash
warden-serve
```

| Setting | Default | Override |
|---|---|---|
| Policy | `~/.warden/config.json` | `WARDEN_CONFIG` |
| Audit log | `~/.warden/audit.jsonl` | `WARDEN_AUDIT` |
| Socket / discovery file | platform default | `WARDEN_SOCKET` / `WARDEN_INFO` |

Starting a second daemon while one is running is a no-op: it sees the live PID and exits.

**Access control.** The main socket requires a **capability token**, which is written to a discovery file with mode `0600`. Only your user can read it, so only your user can talk to the daemon. That stops other local processes from using your judge credentials or writing to your audit log.

**Fallback.** The Claude Code hook tries the daemon first. If the daemon isn't running or authentication fails, the hook checks the call in-process. Screening still happens either way. It's just slower.

## Audit log

Every verdict can be recorded as one JSON line, chained to the previous line by SHA-256:

```json
{"ts":"…","tool":"shell","input":{…},"tier":"black","decision":"block","why":[…],"prev":"<hash of previous entry>","hash":"<sha256(prev + record)>"}
```

| Writer | Where | Checkpoint |
|---|---|---|
| Daemon | `~/.warden/audit.jsonl`, appended live | yes (`audit.jsonl.chk`, mode `0600`) |
| MCP proxy `--audit <file>` | appended live | yes |
| Library `AuditLog` | in memory. Call `audit.verify()`, or `audit.flush(path)` to append to a file. | no |
| Library `ChainedFileAudit(path, { checkpoint: true })` | appended live | yes |

Check a log with:

```bash
warden verify                     # ~/.warden/audit.jsonl (or $WARDEN_AUDIT)
warden verify --audit ./audit.jsonl
```

Exit code `0` means intact. `2` means tampered (with the failing entry index), truncated, or rolled back.

**What the chain proves.** Editing any record, or deleting one from the middle, breaks the chain. Lines that were never chained (legacy entries or other writers) are skipped and counted, not treated as tampering.

**What it doesn't prove on its own.** Deleting the most recent entries leaves a valid shorter chain. The checkpoint sidecar (`<log>.chk`, holding the head hash and the entry count) catches this, and `verify` uses it automatically when it exists. But anyone who can write the log's directory can rewrite the checkpoint too. For real assurance, copy checkpoints to storage the agent's user can't write, and pass them to `verifyAuditFile(path, { head, count })` from `firewall-warden/audit`.

## Native fast hook

A Node hook pays Node's startup and module-load cost on every tool call (about 78 ms on the reference machine). [`native/warden-fast`](../native/README.md) is a tiny compiled Go client (stdlib only, single static binary). It pipes the hook's stdin to the daemon over loopback and prints the daemon's answer. That's **about 4.3× faster, saving roughly 60 ms per call**, and all the decision logic stays in the daemon.

```bash
cd native && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o warden-fast .
warden-serve &
# then point your PreToolUse hook command at native/warden-fast
```

The fast-hook listener is bound to `127.0.0.1` only and has no token. Any process running as your user can reach it, but such a process could already edit your policy or kill the daemon. If the daemon is unreachable, `warden-fast` falls back to the Node hook (`WARDEN_FALLBACK_HOOK`, run with `WARDEN_NODE`). Build, benchmark and smoke-test instructions are in [native/README.md](../native/README.md).
