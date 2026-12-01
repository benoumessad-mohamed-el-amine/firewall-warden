# Why deterministic

An autonomous agent turns model output into real actions on your machine and your accounts. The 2026 OpenClaw incidents showed how that fails in practice. There was a one-click RCE ([CVE-2026-25253](https://nvd.nist.gov/vuln/detail/CVE-2026-25253)), and a poisoned skills marketplace shipped hundreds of credential stealers. The common thread is that nothing sat between "the model decided to do X" and "X happened". firewall-warden is built to be that layer.

## Why not an LLM guard?

| | LLM-based guard | Deterministic guard |
|---|---|---|
| Can the screened content attack the guard? | Yes, through prompt injection in what it reads | No. Rules don't follow instructions. |
| Same input, same answer? | Not guaranteed | Always |
| Regression-testable? | Hard | Yes: 400+ tests in CI, frozen corpora |
| Latency / cost per call | Network round-trip + tokens | ~74 µs median, free, offline |
| Explains itself? | A generated rationale | The exact rules that fired (`why`) |

The trade-off is real. Rules only catch the shapes they encode, so warden won't recognize a novel attack built from primitives outside its ruleset. See [Limitations](../README.md#limitations).

## Where a model *is* allowed

There's one probabilistic component: the optional [LLM judge](taint-and-judge.md#optional-llm-judge). It's constrained by construction:

- It's **off** unless you configure it.
- It only sees **gray** calls: ones the rules gated, or that *smell* obfuscated.
- It can **raise** risk, never lower it. A deterministic block is final.

Without a judge, gray-smelling calls keep their deterministic verdict, so you get no false blocks. With one, they get deobfuscated and can be blocked.

## How the numbers are produced

- **Unit and regression tests**: `npm test` (400+ tests, `node --test`)
- **Primary corpus**: 298 samples in 25 families, scored by `npm run bench`
- **Arena**: every rival firewall runs through the same stdin/stdout protocol (`npm run arena`, [arena/README.md](../arena/README.md))
- **Third-party corpora**: Atomic Red Team and tldr-pages (`npm run arena:thirdparty`, [results](../arena/THIRD-PARTY-RESULTS.md))
- **Adversarial batteries**: `bench/edgecases.mjs`, `bench/stress.mjs`, `bench/stress2.mjs`, `bench/maxstress.mjs`, `bench/mcp-redteam.mjs`
- **ReDoS guard**: `npm run bench:redos` runs every pattern against adversarial input at a 16 KB cap, inside a hard latency budget
- **Fuzzer**: `npm run fuzz` (Jazzer.js, also run weekly in CI), covering the classifier, egress parsing, injection scanning and MCP scanning

Obfuscated commands (`X=rm; $X`, `${IFS}` padding, brace expansion, hex and base64-encoded payloads) are **resolved deterministically** where that's safe, and routed to the judge as gray where it isn't.

```bash
npm run demo    # OpenClaw-class attacks + benign operations through the firewall
npm test
npm run bench
npm run arena
```
