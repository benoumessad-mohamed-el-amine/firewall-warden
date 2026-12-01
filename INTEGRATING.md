# Integrating firewall-warden

Pick the surface that matches how your agent runs tools. All snippets assume the package is installed as `firewall-warden` ([docs/install.md](docs/install.md)). From a clone, import `./src/index.mjs`, `./src/wrap.mjs`, and so on instead.

| Your agent… | Use |
|---|---|
| is Claude Code | [the PreToolUse hook](#1-claude-code) |
| calls a function to run each tool | [`guardExecutor`](#2-wrap-an-executor-guardexecutor) |
| runs an Anthropic SDK `tool_use` loop | [`guardToolUse`](#3-anthropic-sdk-tool-loops-guardtooluse) |
| talks to MCP servers | [the stdio proxy](#4-mcp-servers) |
| needs full control | [`check` / `checkAsync`](#5-raw-check) |

## 1. Claude Code

Register `warden-hook` as a `PreToolUse` hook. The full setup is in [docs/cli.md](docs/cli.md#wiring-the-claude-code-hook).

- Policy: `~/.warden/config.json` (create with `warden init --global`)
- Audit: `~/.warden/audit.jsonl`
- Behavior: deny black, ask on red when `strict`, otherwise defer. Fails open.

## 2. Wrap an executor: `guardExecutor`

Wrap the function that actually runs tools. Every call is checked first.

```js
import { guardExecutor, WardenBlocked } from 'firewall-warden/wrap';
import { loadPolicy, AuditLog } from 'firewall-warden';
import { TaintSession } from 'firewall-warden/taint';

const policy = loadPolicy('warden.config.json');
const safeShell = guardExecutor(runShellCommand, {
  toAction: (cmd) => ({ tool: 'shell', input: { command: cmd } }),
  policy,
  audit: new AuditLog(),
  session: new TaintSession(policy),                  // optional: cross-call + provenance taint
  onApprove: async (action, verdict) => askOperator(action, verdict), // omit → red calls are refused
  // onBlock: (action, verdict) => ({ error: verdict.why.join('; ') }), // return instead of throwing
  // judge,                                           // optional LLM judge
});

try {
  await safeShell('rm -rf /');
} catch (e) {
  if (e instanceof WardenBlocked) console.log(e.tier, e.heldForApproval, e.verdict.why);
}
```

| Verdict | `guardExecutor` behavior |
|---|---|
| `allow` | runs `execFn(...args)` and, with a session, feeds the result to `observeResult` |
| `approve` | awaits `onApprove`. Truthy → runs. Falsy or missing → refuses (`WardenBlocked` with `heldForApproval: true`). |
| `block` | throws `WardenBlocked`, or returns `onBlock(action, verdict)` if you provided one |

## 3. Anthropic SDK tool loops: `guardToolUse`

Check each `tool_use` block before you dispatch it. Tool names are mapped to warden actions the same way MCP names are (`run_command` → `shell`, `write_file` → `write`, …). Override with `nameMap`.

```js
import { guardToolUse } from 'firewall-warden/wrap';

for (const block of response.content) {
  if (block.type !== 'tool_use') continue;

  const v = guardToolUse(block, policy, { audit, session /*, nameMap */ });

  if (v.decision === 'block' ||
      (v.decision === 'approve' && !(await askOperator(block, v)))) {
    toolResults.push({
      type: 'tool_result', tool_use_id: block.id, is_error: true,
      content: `Blocked by firewall: ${v.why.join('; ')}`,
    });
    continue;
  }

  toolResults.push(await runTool(block)); // execute normally
}
```

Returning the block as an `is_error` tool result, instead of throwing, lets the model see why and try something else.

## 4. MCP servers

No code change. Put the proxy in front of the server:

```bash
warden-mcp --policy /abs/path/warden.config.json -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

If you're writing the server yourself, use `guardHandler` and `scanMcpTools` instead. Both are covered in [docs/mcp.md](docs/mcp.md).

## 5. Raw `check`

```js
import { check, checkAsync, loadPolicy } from 'firewall-warden';

const v = check({ tool: 'write', input: { path: '/etc/cron.d/x', content: '…' } }, loadPolicy('warden.config.json'));
// v = { tool, tier: 'green'|'yellow'|'red'|'black', decision: 'allow'|'approve'|'block',
//       why: string[], externalHosts: string[], gray: boolean, taint?, crossCall? }
```

`check(action, policy, { audit, session, skillText })` is synchronous. `checkAsync` takes the same options plus `judge`. Pass `skillText` to scan a skill or system prompt that's driving the action: any injection found there makes the verdict black.

## Framework examples

Complete, runnable integrations with recorded evidence (run log, audit log, chain verification):

- [examples/langgraph-warden](examples/langgraph-warden): LangGraph.js
- [examples/openai-agents-warden](examples/openai-agents-warden): OpenAI Agents SDK
- [examples/crewai-flowdef](examples/crewai-flowdef): CrewAI (Python)
- [examples/autogen-warden](examples/autogen-warden): Microsoft AutoGen (Python)
