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
    extractFunctionBlock('function volumeRetryDelayMs(tier, requiredTiers, errors, refresh)') +
    '\nglobalThis.volumeRetryDelayMs = volumeRetryDelayMs;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
const staleStart = volumeSource.indexOf('v.stale = function()');
const staleEnd = volumeSource.indexOf('\n            };', staleStart);
assert.ok(staleStart >= 0 && staleEnd > staleStart, 'volume stale function must exist');
const stale = volumeSource.slice(staleStart, staleEnd);
assert.match(stale, /volumeRetryDelayMs\(tier,\s*tiersFor\(R\),\s*st\.err,\s*REFRESH\)/,
    'retry cadence must consider every tier required by the active view, including comparison tiers');

const refresh = { '5m': 60000, '1h': 300000, '1d': 300000 };
assert.equal(sandbox.volumeRetryDelayMs('1h', ['1h', '1d'], { '1h': false, '1d': true }, refresh), 15000,
    'a failed previous-period tier must trigger the short retry even when the active tier succeeded');
assert.equal(sandbox.volumeRetryDelayMs('1h', ['1h', '1d'], { '1h': true, '1d': false }, refresh), 15000,
    'a failed active tier must retain the short retry');
assert.equal(sandbox.volumeRetryDelayMs('1h', ['1h', '1d'], { '1h': false, '1d': false }, refresh), 300000,
    'successful active and comparison tiers must retain the normal hourly refresh cadence');
assert.equal(sandbox.volumeRetryDelayMs('5m', ['5m'], { '1d': true }, refresh), 60000,
    'errors from tiers not requested by the current view must not accelerate refresh');

console.log('traffic_chart volume comparison retry: PASS (active tier, previous-period tier, and normal refresh cadence)');
