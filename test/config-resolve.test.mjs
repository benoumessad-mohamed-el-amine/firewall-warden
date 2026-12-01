// resolveConfig() is the shared chokepoint `warden check` and the MCP proxy use
// to find the project policy when no --policy is given.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveConfig, DEFAULT_CONFIG, loadPolicy } from '../src/policy.mjs';

const mkdir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'warden-config-'));

test('the default project config name', () => {
  assert.equal(DEFAULT_CONFIG, 'warden.config.json');
});

test('resolveConfig: an explicit --policy path always wins', () => {
  assert.equal(resolveConfig('my.policy.json', mkdir()), 'my.policy.json');
});

test('resolveConfig: defaults to <dir>/warden.config.json', () => {
  const d = mkdir();
  assert.equal(resolveConfig(null, d), path.join(d, 'warden.config.json'));
});

test('end to end: the project policy is loaded by default', () => {
  const d = mkdir();
  fs.writeFileSync(path.join(d, 'warden.config.json'), JSON.stringify({ deny: ['shell(rm*)'] }));
  assert.deepEqual(loadPolicy(resolveConfig(null, d)).deny, ['shell(rm*)']);
});
