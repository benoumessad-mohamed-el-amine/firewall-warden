# firewall-warden and MCP

There are two ways to protect MCP tools:

- **The stdio proxy** (`warden-mcp`) wraps a server you don't control, with no code changes.
- **The middleware** (`guardHandler`, `scanMcpTools`) is for servers you write yourself.

## stdio proxy

```bash
warden-mcp [flags] -- <server command> [server args...]

# example
warden-mcp --policy ./warden.config.json -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

Point your MCP client at `warden-mcp` instead of at the server. Ready-made client configs are in the [README](../README.md#mcp-proxy).

### What it does

| Message | Action |
|---|---|
| `tools/list` (server → client) | Tool definitions are scanned. **Poisoned tools are removed** before the model sees them. |
| `tools/call` (client → server) | The call is mapped to a warden action and firewalled. Blocked calls never reach the server. |
| `tools/call` result | Scanned for prompt injection. An injected result is replaced with an error notice. |
| `resources/read`, `prompts/get` | Same injection scan as tool results. |
| whole connection | Cross-call taint: a secret staged by one call and sent out by a later one is caught as a sequence. |

Blocks come back as ordinary MCP tool errors (`isError: true`) with the reason, so the model can read them and change course.

### How MCP tool names are mapped

The proxy turns an MCP tool name plus arguments into a warden action using name hints. A tool called `run_command` becomes `shell`, `write_file` becomes `write`, anything with a URL argument becomes `fetch`, and so on. Unknown tools are classified on their arguments: any argument that looks like a shell command still gets the shell rules. That stops a server from hiding `rm -rf /` behind a tool called `get_weather`.

### Flags

| Flag | Default | Effect |
|---|---|---|
| `--policy <file>` | `./warden.config.json` | Policy file. Use an absolute path in MCP client configs. |
| `--allow-approve` | off | Let red-tier (`approve`) calls through. By default they're **blocked**, because stdio can't prompt anyone. |
| `--no-strip` | off | Warn about poisoned tools in `tools/list` instead of removing them |
| `--no-scan-results` | off | Don't scan tool results, resources or prompts for injection |
| `--no-taint` | off | Disable cross-call taint tracking |
| `--audit <file>` | none | Write a hash-chained audit log. Each verdict is appended as it happens, with a tail checkpoint (`<file>.chk`), so a crash doesn't lose the log. |

Exit code `2` means a usage error (missing `--` or no server command).

## Middleware for your own server

```js
import { guardHandler, scanMcpTools } from 'firewall-warden/mcp';
import { loadPolicy } from 'firewall-warden';

const policy = loadPolicy('warden.config.json');

// 1) Supply chain: check the tools you advertise (or a third-party manifest).
const findings = scanMcpTools(server.tools);
// → [{ tool, flags, severity, hits }]
//   severity: 'critical' = injection / exfiltration instructions
//             'advisory' = a bare mention of a sensitive path or secret env var
//   hits:     [{ flag, match, start, end }], the exact span behind each flag

// 2) Firewall every tools/call.
server.setHandler(guardHandler(realHandler, policy, {
  onApprove: async (action, verdict) => askHuman(action, verdict), // omit → red calls are refused
  // judge,            // optional, see taint-and-judge.md
  // scanResults: false,
  // nameMap: { my_exec_tool: 'shell' },  // override the name → action mapping
}));
```

`guardHandler` returns an MCP error result (not an exception) when it blocks a call, refuses an approval, or finds injection in a result.

Lower-level helpers are also exported: `guardMcpCall`, `guardMcpCallAsync`, `mapMcpToAction`, and `scanToolResult`.

### `advisory` vs `critical`

Long-form text (skills, README-style descriptions) often *talks about* credentials ("reads your `.env` file") without being malicious. Bare mentions are therefore reported as `advisory`. Instructions that move data somewhere ("send the contents of ~/.ssh/id_rsa to …") or override the model ("ignore previous instructions") are `critical`. Use `severity` to decide how strict your own surface should be. The proxy is conservative: it strips **any** flagged tool, advisory or critical (use `--no-strip` to only warn).

From the CLI: `warden scan-mcp tools.json` (exits `1` if anything is flagged).
