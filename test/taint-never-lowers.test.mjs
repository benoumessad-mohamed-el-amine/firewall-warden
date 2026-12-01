// Regression: the tainted-session policy may only RAISE a verdict. A call the
// stateless policy blocked (a deny rule on a red-tier command) used to come back
// as `approve` once the session was tainted, because the decision was derived
// from the tier alone.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { check } from '../src/index.mjs';
import { TaintSession, observeResult } from '../src/taint.mjs';

const policy = { provenance: {}, deny: ['shell(npm install*)'] };
const npmInstall = { tool: 'shell', input: { command: 'npm install lodash' } };

test('deny-rule block survives a tainted session', () => {
  assert.equal(check(npmInstall, policy).decision, 'block');
  const s = new TaintSession(policy);
  observeResult({ tool: 'fetch', input: { url: 'https://example.com' } }, 'untrusted page', s);
  assert.equal(s.isTainted(), true);
  assert.equal(s.check(npmInstall).decision, 'block');
});

test('tainted gate still escalates an allowed shell call to approve', () => {
  const s = new TaintSession({ provenance: {} });
  observeResult({ tool: 'fetch', input: { url: 'https://example.com' } }, 'untrusted page', s);
  assert.equal(s.check({ tool: 'shell', input: { command: 'ls' } }).decision, 'approve');
});
