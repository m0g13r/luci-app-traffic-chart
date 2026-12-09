#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');

function extractFunctionBlock(signature) {
    const start = source.indexOf(signature);
    assert.ok(start >= 0, `missing ${signature}`);
    const open = source.indexOf('{', start);
    assert.ok(open >= 0, `missing body for ${signature}`);
    let depth = 0, quote = null, escaped = false;
    for (let i = open; i < source.length; i++) {
        const ch = source[i];
        if (quote !== null) {
            if (escaped) escaped = false;
            else if (ch === '\\') escaped = true;
            else if (ch === quote) quote = null;
            continue;
        }
        if (ch === "'" || ch === '"' || ch === '`') quote = ch;
        else if (ch === '{') depth++;
        else if (ch === '}' && --depth === 0) return source.slice(start, i + 1);
    }
    throw new Error(`unterminated function ${signature}`);
}

const sandbox = {};
vm.createContext(sandbox);
vm.runInContext(
    extractFunctionBlock('function volumeFullDetailRetryDue(full, now)') +
    '\nglobalThis.volumeFullDetailRetryDue = volumeFullDetailRetryDue;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
const staleStart = volumeSource.indexOf('v.stale = function()');
const staleEnd = volumeSource.indexOf('\n            };', staleStart);
assert.ok(staleStart >= 0 && staleEnd > staleStart, 'volume stale function must exist');
const stale = volumeSource.slice(staleStart, staleEnd);
assert.match(stale, /volumeFullDetailRetryDue\(st\.full,\s*now\)/,
    'the view poller must retry a failed or hung full related-details request');

const ensureStart = volumeSource.indexOf('function ensureFull(R)');
const ensureEnd = volumeSource.indexOf('\n            // ---- detail of one row:', ensureStart);
assert.ok(ensureStart >= 0 && ensureEnd > ensureStart, 'full related-details loader must exist');
const ensureFull = volumeSource.slice(ensureStart, ensureEnd);
assert.match(ensureFull, /state: 'loading',[^}]*loadingAt: Date\.now\(\)/,
    'the detail loader must timestamp requests so hung ones can be detected');
assert.match(ensureFull, /f\.state = 'err';\s*f\.failedAt = Date\.now\(\)/,
    'the detail loader must timestamp failures for a measured retry backoff');

const failedAt = 100000;
assert.equal(sandbox.volumeFullDetailRetryDue({ state: 'err', failedAt }, failedAt + 14999), false,
    'failed full details must not retry before the 15-second failure backoff');
assert.equal(sandbox.volumeFullDetailRetryDue({ state: 'err', failedAt }, failedAt + 15000), true,
    'failed full details must trigger a retry after the 15-second failure backoff');
assert.equal(sandbox.volumeFullDetailRetryDue({ state: 'loading', loadingAt: 50000 }, 80000), false,
    'an in-flight full detail request must be allowed its 30-second timeout');
assert.equal(sandbox.volumeFullDetailRetryDue({ state: 'loading', loadingAt: 50000 }, 80001), true,
    'a hung full detail request must trigger a retry after 30 seconds');
assert.equal(sandbox.volumeFullDetailRetryDue({ state: 'ok', loadingAt: 50000, failedAt: 60000 }, 90000), false,
    'a successful detail request must not accelerate the view refresh');
assert.equal(sandbox.volumeFullDetailRetryDue(null, 90000), false,
    'a view without an open full-detail request must keep its normal polling cadence');

console.log('traffic_chart full related-details retry: PASS (15-second error retry and 30-second hung-request recovery)');
