// Regression cover for configuration footguns: Claude Code style `prefix:*`
// rules, boolean env parsing, the hook's opt-in fail-closed mode, and the MCP
// proxy streaming its audit log instead of buffering it until exit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { matchRule, envFlag } from '../src/policy.mjs';
import { decide } from '../src/index.mjs';
import { inspectClientLine } from '../src/mcp-proxy.mjs';
import { ChainedFileAudit, verifyAuditFile } from '../src/audit.mjs';

const sh = (command) => ({ tool: 'shell', input: { command } });
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

test('prefix:* rules use Claude Code semantics (word prefix)', () => {
  assert.equal(matchRule('shell(rm:*)', sh('rm -rf build')), true);
  assert.equal(matchRule('shell(rm:*)', sh('rm')), true);
  assert.equal(matchRule('shell(rm:*)', sh('rmdir build')), false, 'prefix must end at a word boundary');
  assert.equal(matchRule('shell(git push:*)', sh('git push origin main')), true);
});

test('prefix:* still matches literal colons (npm run test:*)', () => {
  assert.equal(matchRule('shell(npm run test:*)', sh('npm run test:unit')), true);
  assert.equal(matchRule('shell(npm run test:*)', sh('npm run test')), true);
});

test('a prefix:* deny rule now blocks', () => {
  assert.equal(decide(sh('rm -rf build'), { deny: ['shell(rm:*)'] }).decision, 'block');
});

test('envFlag: only 1/true/yes/on are true', () => {
  for (const v of ['1', 'true', 'TRUE', 'yes', 'on', ' 1 ']) assert.equal(envFlag('X', { X: v }), true, v);
  for (const v of ['0', 'false', 'no', 'off', '', 'banana', undefined]) assert.equal(envFlag('X', { X: v }), false, String(v));
});

const runHook = (stdin, env = {}) => spawnSync(process.execPath, [path.join(ROOT, 'src', 'cc-hook.mjs')], {
  input: stdin, encoding: 'utf8',
  env: { ...process.env, WARDEN_CONFIG: path.join(os.tmpdir(), 'warden-none.json'), WARDEN_AUDIT: path.join(os.tmpdir(), 'warden-hook-test.jsonl'), WARDEN_SOCKET: path.join(os.tmpdir(), 'warden-no-daemon.sock'), WARDEN_INFO: path.join(os.tmpdir(), 'warden-no-daemon.json'), WARDEN_FAIL_CLOSED: '', ...env },
});

test('hook: malformed payload is fail-open by default', () => {
  const r = runHook('{not json');
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
});

test('hook: WARDEN_FAIL_CLOSED=1 denies a malformed payload', () => {
  const r = runHook('{not json', { WARDEN_FAIL_CLOSED: '1' });
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, 'deny');
});

test('hook: WARDEN_FAIL_CLOSED=0 stays fail-open', () => {
  assert.equal(runHook('{not json', { WARDEN_FAIL_CLOSED: '0' }).stdout, '');
});

test('proxy audit: records reach disk immediately (no exit flush needed)', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'warden-proxy-audit-')), 'audit.jsonl');
  const audit = new ChainedFileAudit(file, { checkpoint: true });
  const state = { pending: {}, pendingCalls: {} };
  const req = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'run_command', arguments: { command: 'rm -rf /' } } });
  inspectClientLine(req, state, {}, { audit });
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  assert.equal(lines.length, 1);
  assert.equal(JSON.parse(lines[0]).decision, 'block');
  assert.equal(verifyAuditFile(file).ok, true);
});
