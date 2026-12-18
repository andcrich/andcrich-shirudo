// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

'use strict';
const fs = require('node:fs');
const { createRequire } = require('node:module');
const { join, resolve } = require('node:path');
const { threadId } = require('node:worker_threads');
let mode;
function report(name, status, error) {
  process.stderr.write(JSON.stringify({ component: 'shirudo-node',
    name, mode, pid: process.pid, threadId, status, error }) + '\n');
}
let modules = [];
try {
  const config = JSON.parse(fs.readFileSync(__dirname + '/modules.json', 'utf8'));
  if (!['off', 'report', 'enforce'].includes(config.mode) || !Array.isArray(config.modules)) {
    throw Error('invalid Node.js upatch manifest');
  }
  mode = config.mode;
  modules = config.modules;
} catch (error) {
  report(null, 'failed', error?.code ?? error?.message ?? String(error));
}
if (mode === 'report' || mode === 'enforce') {
  for (const entry of modules) {
    const name = entry?.name ?? null;
    try {
      const payload = entry?.payload;
      if (typeof name !== 'string' || typeof payload !== 'string' || !/^[a-f0-9]{64}$/.test(payload)) {
        throw Error('invalid Node.js upatch entry');
      }
      const main = process.argv[1] ?? join(process.cwd(), 'index.cjs');
      const appRequire = createRequire(resolve(main));
      const patch = require('./' + payload + '.cjs');
      const result = patch.apply({ mode, require: appRequire });
      if (result !== 'applied' && result !== 'not_applicable')
        throw Error('expected applied or not_applicable');
      if (result === 'applied') {
        const registry = globalThis[Symbol.for('shirudo.node.upatches')] ??= new Map();
        registry.set(name, { digest: payload, mod: { exports: patch } });
      }
      report(name, result);
    } catch (error) {
      report(name, 'failed', error?.code ?? error?.message ?? String(error));
    }
  }
}
