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

const sandbox = {
    st: { mode: 'table', heatSlot: { day: 1, hour: 3 }, cmp: false },
    TIER_ORDER: ['5m', '1h', '1d']
};
vm.createContext(sandbox);
vm.runInContext(
    extractFunctionBlock('function activeVolumeTier(R)') + '\n' +
    extractFunctionBlock('function tiersFor(R)') +
    '\nglobalThis.activeVolumeTier = activeVolumeTier; globalThis.tiersFor = tiersFor;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

// A deep-linked/reloaded heat-slot is rendered in table mode, but it always
// needs the hourly history. The range's ordinary tier (5m for 24h) is not enough.
const dayRange = { id: '24h', tier: '5m' };
assert.equal(sandbox.activeVolumeTier(dayRange), '1h',
    'heat-slot rendering and stale retry logic must target the hourly tier');
assert.deepEqual(Array.from(sandbox.tiersFor(dayRange)), ['1h'],
    'a direct heat-slot load must request the hourly tier, not the range tier');

sandbox.st.heatSlot = null;
assert.equal(sandbox.activeVolumeTier(dayRange), '5m');
assert.deepEqual(Array.from(sandbox.tiersFor(dayRange)), ['5m'],
    'ordinary table mode must keep the range tier');

sandbox.st.cmp = true;
assert.deepEqual(Array.from(sandbox.tiersFor(dayRange)), ['5m', '1h', '1d'],
    'comparison mode must retain the existing additional tiers');

sandbox.st.mode = 'heat';
assert.equal(sandbox.activeVolumeTier(dayRange), '1h');
assert.deepEqual(Array.from(sandbox.tiersFor(dayRange)), ['1h'],
    'heatmap mode must continue using hourly history only');


const staleStart = source.indexOf('v.stale = function()', source.indexOf('function renderInner()'));
const staleEnd = source.indexOf('\n            };', staleStart);
assert.ok(staleStart >= 0 && staleEnd > staleStart, 'volume stale function must exist');
assert.match(source.slice(staleStart, staleEnd), /activeVolumeTier\(R\)/,
    'retry cadence must follow the same active tier required by the current view');
assert.match(source.slice(staleStart, staleEnd), /volumeRetryDelayMs\(tier,\s*tiersFor\(R\),\s*st\.err,\s*REFRESH\)/,
    'retry cadence must inspect every tier required by the active view');

console.log('traffic_chart volume heat-slot loading: PASS (direct hash tier, retry tier, table, comparison, and heatmap modes)');
