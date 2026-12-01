# Policy reference

A policy is a JSON object. Every key is optional. A missing or unreadable file loads the empty default policy, which still blocks everything the built-in rules call black.

```json
{
  "strict": false,
  "allow": ["shell(npm run test:*)", "shell(git status*)"],
  "deny": ["shell(sudo*)", "shell(rm *)"],
  "egressAllow": ["api.anthropic.com", "registry.npmjs.org", "api.github.com/repos/my-org/**"],
  "writeRoots": ["src/", "docs/"],
  "provenance": {}
}
```

Generate a starter policy with `warden init`. It writes `./warden.config.json` with your project's existing source directories as `writeRoots` and its git remote hosts plus `api.anthropic.com` and `registry.npmjs.org` in `egressAllow`. `warden init --global` writes `~/.warden/config.json` with **no** write roots and no project-specific hosts, because that policy applies to every project.

## Where each surface looks

| Surface | Policy file |
|---|---|
| `warden check` | `--policy <file>`, else `./warden.config.json` |
| `warden-mcp` (proxy) | `--policy <file>`, else `./warden.config.json` in the directory it was started from |
| `warden-hook` (Claude Code) | `$WARDEN_CONFIG`, else `~/.warden/config.json` |
| `warden-serve` (daemon) | `$WARDEN_CONFIG`, else `~/.warden/config.json` (hot-reloaded on change) |
| Library | Whatever you pass in. `loadPolicy(path)` reads and normalizes a file. |

## `allow` and `deny` rules

Rules look like Claude Code permission rules: `tool(pattern)`.

- `tool` is matched case-insensitively against the action's `tool` field. It may contain `*` (`*upload*(*)` matches any tool with "upload" in its name).
- `pattern` is a glob where **`*` is the only wildcard**. It matches any run of characters, including newlines, and the match is anchored at both ends.
- A pattern ending in **`:*`** also works the way it does in Claude Code: `shell(rm:*)` matches `rm` on its own or followed by whitespace (`rm -rf x`), but not `rmdir`. The literal reading is tried too, so `shell(npm run test:*)` matches both `npm run test` and `npm run test:unit`.
- The pattern is matched against the action's `command`, else its `path`, else its `url`, else the whole input as JSON.

| Rule | Matches |
|---|---|
| `shell(sudo*)` | any command starting with `sudo` |
| `shell(rm *)` | `rm` followed by anything |
| `shell(rm:*)` | `rm`, or `rm` followed by whitespace and anything (Claude Code style) |
| `shell(*git push*)` | any command containing `git push` |
| `write(*.env)` | writes to any path ending in `.env` |
| `fetch(*"POST"*)` | fetches whose input JSON contains `"POST"` |
| `mcp__github__*(*)` | every tool from one MCP server |

### Precedence

1. `deny` match → **block**
2. built-in tier is black → **block** (an `allow` rule cannot override this)
3. `allow` match → **allow**
4. built-in tier is red → **approve**
5. otherwise → **allow**

`allow` is for pre-approving red actions you trust (for example `shell(npm install*)`). It can't open a hole for a black action.

## `egressAllow`

Hosts that count as "yours". This matters in two places:

- **Secret exfiltration.** A secret (key, token, `.env` value, …) in a shell or network call to a host **not** on the list is black. To a listed host it's red: still gated, but not treated as theft. Some shapes are black no matter where they go. Uploading a sensitive file (`curl -d @~/.ssh/id_rsa …`) is one of them.
- **Shell egress.** When the list is non-empty, a shell command that reaches an unlisted host is raised to red. So is egress whose destination can't be worked out from the text.

Entries can be bare hosts or carry a path glob:

| Entry | Allows |
|---|---|
| `api.github.com` | any path on that host |
| `api.github.com/repos/my-org/*` | exactly one segment after `my-org/` |
| `api.github.com/repos/my-org/**` | zero or more segments after `my-org/` |

If **any** path-scoped entry exists for a host, requests to that host must match one of its path entries. Other paths on that host are denied, not allowed by default. Destinations are normalized before matching: host lowercased, trailing dot removed, `user@host` spoofing rejected, `.`/`..` resolved, and percent-encoding decoded once.

Be careful with hosts that accept arbitrary user content (GitHub issues and gists, paste sites). Allowlisting them downgrades a secret sent there from block to approve. `warden init --global` doesn't seed `github.com` for this reason.

## `writeRoots`

An array of directories (relative to the working directory) that writes are expected to land in. A `write`/`edit` outside them is raised to red. `null` or a missing key turns the check off. Writes to persistence targets (`authorized_keys`, `/etc/cron*`, shell rc files like `~/.bashrc`, Windows Run keys, autostart, …) are blocked regardless of this setting.

## `strict`

Only the Claude Code hook reads this. With `strict: true` (or `WARDEN_STRICT=1`), red-tier calls make Claude Code ask you. Without it, red calls defer to Claude Code's own permission settings. Black calls are denied either way.

## `failClosed`

Only the Claude Code hook reads this. By default the hook is fail-open: if it can't parse the payload or hits an internal error, the call goes through, so a firewall bug never locks up your editor. With `failClosed: true` (or `WARDEN_FAIL_CLOSED=1`), those failures **deny** the call instead.

## `provenance` (opt-in)

Context-provenance tracking, for the "agent read a malicious web page, then did something" pattern. Setting `"provenance": {}` turns it on with these defaults:

- **`sources`**: tool calls whose *results* are untrusted. Defaults: `fetch`, `http`, browser and search tools, and any tool with `issue`, `pull_request`, `comment`, `mail` or `email` in its name. Each entry is `{ "match": "tool(glob)", "trust": "untrusted" }`.
- **`taintedPolicy.deny`**: blocked once the session is tainted. Defaults: outbound `POST`/`PUT`/`PATCH`, `git push`, mail, gist, paste and upload tools.
- **`taintedPolicy.gate`**: sent for approval once tainted. Defaults: any shell command, and reads of `.env`, `id_rsa` or `credentials` files.
- **`taintDecayCalls`**: number of calls after which taint expires. Default `null` (never).

Feed results in with `observeResult(call, result, session)`. Only metadata and a SHA-256 hash of each result are kept, never the content. The MCP proxy and `guardExecutor` do this for you. See [taint-and-judge.md](taint-and-judge.md).

## Validation

Policies are loaded defensively. A rule list that isn't an array (for example `"allow": "shell(*)"`) is treated as empty, so nothing gets pre-allowed by mistake. Bad JSON loads the default policy. Neither case throws inside the host agent.
