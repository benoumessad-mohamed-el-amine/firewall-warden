# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in firewall-warden, please report it privately through GitHub Private Vulnerability Reporting at:
https://github.com/benoumessad-mohamed-el-amine/firewall-warden/security/advisories/new

Please do not open a public issue for an unpatched security vulnerability. Reports will be acknowledged within 48 hours, and patches will be published with attribution.

## Scope and Threat Model

firewall-warden is a deterministic, offline firewall designed to screen AI agent tool calls before execution. It acts as an enforcement layer against common tool abuse patterns without placing an LLM in the evaluation path.

### What firewall-warden protects against

- Deterministic command semantics: Known structural attack patterns in shell execution (such as download-and-execute pipelines, reverse shells, LOLBins, credential dumping, and catastrophic deletions).
- Secret exfiltration pipelines: Commands combining sensitive file reads or environment secrets with outbound network transmission.
- Untrusted tool definitions: Prompt-injection payloads embedded within MCP tool descriptions during `tools/list`.
- Path traversal and write containment: Restricting file write tools to designated write roots and blocking writes to known persistence targets (such as cron, shell profile/rc files, and system autostart configurations).
- SSRF vectors: Outbound requests to cloud metadata endpoints (e.g. 169.254.169.254) and unallowed external endpoints when `egressAllow` is configured.
- Cross-call taint: Multi-step exfiltration flows where a secret is accessed in one call and sent externally in a subsequent call within the same session.

### What is outside of scope / What firewall-warden does not protect against

- Open-ended semantic prompt injection: warden relies on deterministic structural patterns and signatures; it does not claim to detect all novel, natural-language semantic adversarial prompt injections.
- Opaque binaries: If an agent executes a pre-staged binary (such as a compiled executable or library), warden classifies only the command invocation string and arguments, not the binary internal code or runtime payload. A binary-reputation feed is required for binary inspection.
- Unmonitored protocol streams: Network egress enforcement targets HTTP, HTTPS, and URL-aware network clients in command position (such as `curl`, `wget`, `git`, and PowerShell transfer cmdlets). Raw socket utilities or protocol tools without URL parameters (such as raw `nc` or tunnels) are not dynamically constrained by `egressAllow` unless covered by explicit policy deny rules.
- Local host compromise and audit log tampering: The SHA-256 hash chain detects edits to any recorded entry and deletions from the middle of the log. Tail truncation and rollback are detected only when a checkpoint is available: the daemon maintains a `0600` `<log>.chk` sidecar automatically, and `verifyAuditFile()` accepts an out-of-band `{ head, count }`. An attacker who can write both the log and its checkpoint can rewrite both. Store checkpoints on separate-trust storage if you need that guarantee.
- Fail-open hook (default): The Claude Code hook (`warden-hook`) exits 0 (allow) on a malformed payload or internal error, so a firewall fault never locks up the editor. Set `failClosed: true` in the policy or `WARDEN_FAIL_CLOSED=1` to deny on failure instead. The library wrappers (`guardExecutor`, `guardHandler`) and the MCP proxy fail closed on approval-tier calls.
- Same-user processes: Anything running as the same OS user can edit the policy file, unregister the hook, stop the daemon, or reach the loopback fast-hook port. firewall-warden constrains the agent's tool calls, not other software on the machine.

### Data handling

The deterministic path makes no network calls. The optional LLM judge (off by default) sends the action under review to the endpoint you configure. Provenance tracking stores only tool name, sequence number and a SHA-256 hash of untrusted results, never their content.

## Supported Versions

Security fixes are applied to the latest commit on the default branch. There are no maintained release branches.
