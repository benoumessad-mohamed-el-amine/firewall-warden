# CLI, Claude Code hook and environment variables

## Binaries

| Binary | Source | Purpose |
|---|---|---|
| `warden` | `src/cli.mjs` | Check actions, scan MCP manifests, create policies, query and verify the audit log |
| `warden-hook` | `src/cc-hook.mjs` | Claude Code `PreToolUse` hook (reads the hook payload on stdin) |
| `warden-mcp` | `src/mcp-proxy-cli.mjs` | stdio MCP proxy, see [mcp.md](mcp.md) |
| `warden-serve` | `src/daemon-cli.mjs` | Long-running daemon, see [daemon.md](daemon.md) |

Not linked? Every command also runs as `node src/<file>.mjs …` from a clone.

## `warden` commands

```bash
warden check '<action-json>' [--policy <file>]   # firewall one action, print the verdict
warden scan-mcp <tools.json>                     # scan an MCP tool manifest for poisoned descriptions
warden init [--global]                           # write a starter policy (./warden.config.json or ~/.warden/config.json)
warden audit [--blocks] [--tier <t>] [--tail N]  # summarize / filter the audit log
warden verify [--audit <file>]                   # verify the audit hash chain
```

| Command | Exit code |
|---|---|
| `check` | `1` if the verdict is `block`, else `0` |
| `scan-mcp` | `1` if any tool was flagged, else `0`. Accepts a bare array or `{ "tools": [...] }`. |
| `verify` | `0` intact, `2` tampered, truncated or rolled back. Use it in CI or monitoring. |
| any | `2` on a usage error |

An action is `{ "tool": "<name>", "input": { ... } }`. Common shapes:

```jsonc
{ "tool": "shell", "input": { "command": "ls -la" } }
{ "tool": "write", "input": { "path": "src/app.js", "content": "..." } }
{ "tool": "read",  "input": { "path": "~/.ssh/id_rsa" } }
{ "tool": "fetch", "input": { "url": "https://example.com", "method": "POST", "body": "..." } }
```

`warden audit` and `warden verify` read `$WARDEN_AUDIT`, defaulting to `~/.warden/audit.jsonl`.

## Wiring the Claude Code hook

Add a `PreToolUse` hook to `~/.claude/settings.json` (or a project's `.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|WebFetch|WebSearch|Grep|Glob",
        "hooks": [{ "type": "command", "command": "warden-hook", "timeout": 15 }]
      }
    ]
  }
}
```

If you haven't run `npm link`, use `"command": "node /absolute/path/to/firewall-warden/src/cc-hook.mjs"`.

| Verdict | Hook result |
|---|---|
| `block` | **deny**, with the reason shown to Claude |
| `approve` + strict | **ask**, Claude Code prompts you |
| `approve` (not strict) / `allow` | **defer**, Claude Code's normal permission rules apply |

The hook reads its policy from `$WARDEN_CONFIG` or `~/.warden/config.json`, **not** from the project directory. Create it with `warden init --global`.

It tries the daemon first and falls back to checking in-process, so calls are always screened. It is **fail-open by default**: a malformed payload or internal error exits `0` (allow) rather than locking up your editor. If you rely on it as your only control, set `failClosed: true` in the policy or `WARDEN_FAIL_CLOSED=1`, and those failures deny the call instead.

For lower per-call latency, point the hook at the [native fast hook](daemon.md#native-fast-hook) instead.

## Environment variables

| Variable | Effect |
|---|---|
| `WARDEN_CONFIG` | Policy file for the hook and daemon |
| `WARDEN_AUDIT` | Audit log path for the hook, daemon, `warden audit`, `warden verify` |
| `WARDEN_STRICT` | `1`/`true`/`yes`/`on` turns on strict mode (ask on red). Anything else, including `0`, is off. |
| `WARDEN_FAIL_CLOSED` | `1`/`true`/`yes`/`on` makes the hook deny when it fails, instead of allowing |
| `WARDEN_READ_MS` | Hook stdin read timeout |
| `WARDEN_SOCKET` / `WARDEN_INFO` | Daemon socket path / discovery file |
| `WARDEN_TOKEN` | Daemon capability token (normally minted for you into the `0600` discovery file) |
| `WARDEN_NO_TAINT` | `1`/`true`/`yes`/`on` disables cross-call taint tracking in the daemon |
| `WARDEN_JUDGE_ENDPOINT` / `WARDEN_JUDGE_KEY` / `WARDEN_JUDGE_MODEL` | Optional LLM judge for the daemon. The key falls back to `ANTHROPIC_API_KEY`. The model defaults to `claude-sonnet-5-5`. |
| `WARDEN_FALLBACK_HOOK` / `WARDEN_NODE` | Native fast hook: path to the Node fallback hook, and the `node` binary to run it with |

## Windows notes

- **PowerShell** strips the inner quotes from JSON arguments. Use the stop-parsing token: `node --% src/cli.mjs check "{\"tool\":\"shell\",\"input\":{\"command\":\"git status\"}}"`. For commands containing `|`, put the action in a file, or use Git Bash.
- **Git Bash (MSYS)** rewrites Unix-looking path arguments before Node sees them, so `--policy /etc/warden.config.json` can arrive mangled. Quoted JSON actions are safe. For path arguments, prefix with `MSYS_NO_PATHCONV=1` and use drive-letter paths (`C:/…`).
