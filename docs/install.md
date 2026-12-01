# Installing firewall-warden

Requires **Node.js 20+**. There are no runtime dependencies and no build step.

It is **not published to the npm registry**. Install it from GitHub or from a local clone.

## Option 1: clone and link (recommended)

```bash
git clone https://github.com/benoumessad-mohamed-el-amine/firewall-warden.git
cd firewall-warden
npm test        # confirm it works on your machine
npm link        # puts warden, warden-hook, warden-mcp, warden-serve on your PATH
```

You can read every line you're trusting before you run it. `git pull` updates it in place.

## Option 2: global install from GitHub

```bash
npm install -g github:benoumessad-mohamed-el-amine/firewall-warden
```

Pin a commit or tag for reproducible installs (`github:benoumessad-mohamed-el-amine/firewall-warden#<sha>`). Git installs carry no signed provenance. You're trusting the fetch, so pinning is worth it.

## Option 3: no install (`npx`)

Run a single binary straight from GitHub. This is handy in MCP client configs:

```bash
npx -y -p github:benoumessad-mohamed-el-amine/firewall-warden warden-mcp -- <your MCP server command>
```

The `-p` matters. The package has several binaries and none is named after the package, so `npx` needs to be told which one to run.

## As a library dependency

```jsonc
// package.json
"dependencies": {
  "firewall-warden": "github:benoumessad-mohamed-el-amine/firewall-warden"
  // or, in a monorepo: "firewall-warden": "file:../firewall-warden"
}
```

```js
import { check } from 'firewall-warden';
import { guardExecutor } from 'firewall-warden/wrap';
import { guardHandler, scanMcpTools } from 'firewall-warden/mcp';
import { TaintSession } from 'firewall-warden/taint';
```

Subpath exports: `firewall-warden`, `/mcp`, `/wrap`, `/taint`, `/judge`, `/audit`, `/scan`, `/daemon`, `/client`. Each ships TypeScript declarations (`.d.mts`).

## After installing

1. Create a policy: `warden init` in your project (or `warden init --global`). See [policy.md](policy.md).
2. Pick a surface: the [Claude Code hook](cli.md#wiring-the-claude-code-hook), the [MCP proxy](mcp.md), or the [library](../INTEGRATING.md).
3. Optionally run the [daemon](daemon.md) for a shared audit log and faster hooks.

## Why not the npm registry?

The source contains detection signatures (reverse-shell strings, exfiltration pipelines, injection phrases) in plain, readable form. Registry malware scanners can flag that content. Keeping the signatures readable is deliberate: a security tool should be auditable, not obfuscated to get past a scanner. Installing from GitHub (ideally pinned to a commit) avoids the problem.
