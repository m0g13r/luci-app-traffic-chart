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
    st: { dim: 'a' },
    localDayStart(epoch) {
        const d = new Date(epoch * 1000);
        return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) / 1000;
    },
    localDayAdd(epoch, days) {
        const d = new Date(epoch * 1000);
        return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + days) / 1000;
    }
};
vm.createContext(sandbox);
vm.runInContext(
    extractFunctionBlock('function clipBucketToWindow(b, start, end, dim)') + '\n' +
    extractFunctionBlock('function selectWindowBuckets(B, start, end, dim)') + '\n' +
    extractFunctionBlock('function windowOf(B, R)') +
    '\nglobalThis.windowOf = windowOf;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

const end = 1700000000;
const start = end - 86400;
const crossingBucket = {
    t: start + 100, dt: 600, in: 600, out: 300,
    a: { app: [ 600, 300, [ [ 'cdn.example', 60, 30 ] ] ] },
    sh: { rx: [ 60, 30, 120 ], tx: [ 30, 15, 60 ] }
};
const lastBucket = { t: end, dt: 300, in: 300, out: 0 };
const oldBucket = { t: start, dt: 300, in: 3000, out: 0 };
const buckets = [ oldBucket, crossingBucket, lastBucket ];
const window = sandbox.windowOf(buckets, { id: '24h', span: 86400 });

assert.equal(window.start, start);
assert.equal(window.end, end);
assert.deepEqual(Array.from(window.sel, b => b.t), [ crossingBucket.t, lastBucket.t ],
    'the partial bucket crossing the 24-hour boundary must be selected, but the bucket ending exactly at the boundary must not');
assert.equal(window.sel[0].dt, 100, 'the selected part of the crossing bucket must be clipped to the window');
assert.equal(window.sel[0].in, 100, 'aggregate counters must be prorated to the overlap');
assert.equal(window.sel[0].out, 50, 'upload counters must be prorated to the overlap');
assert.deepEqual(Array.from(window.sel[0].a.app), [ 100, 50, [ [ 'cdn.example', 10, 5 ] ] ],
    'dimension values and their related tooltip counters must be prorated');
assert.deepEqual(Array.from(window.sel[0].sh.rx), [ 10, 5, 120 ],
    'additive shaper counters must be prorated while the sampled backlog peak is retained');
assert.equal(crossingBucket.dt, 600, 'the source bucket must not be mutated');

// The renderer and sumWindow() prorate counters by overlap. Selection must not
// discard a bucket before that weighting can be applied.
const includedBytes = Array.from(window.sel).reduce((sum, b) => {
    const overlap = Math.max(0, Math.min(b.t, end) - Math.max(b.t - b.dt, start));
    return sum + b.in * overlap / b.dt;
}, 0);
assert.equal(includedBytes, 400,
    '100 bytes from the 600-second boundary-crossing bucket plus 300 bytes from the final bucket must be included');

// Coarser windows already selected overlaps, but previously kept their full
// bucket duration/counters. Verify a seven-local-day boundary is normalized too.
const weekEnd = Date.parse('2024-01-08T12:00:00Z') / 1000;
const weekStart = Date.parse('2024-01-02T00:00:00Z') / 1000;
const weekCrossing = { t: weekStart + 100, dt: 600, in: 600, out: 0, a: { app: [ 600, 0 ] } };
const weekBuckets = [
    { t: weekStart, dt: 300, in: 3000, out: 0, a: {} },
    weekCrossing,
    { t: weekEnd, dt: 300, in: 300, out: 0, a: {} }
];
const week = sandbox.windowOf(weekBuckets, { id: '7d', span: 7 * 86400 });
assert.equal(week.start, weekStart);
assert.equal(week.sel[0].dt, 100, 'seven-day windows must clip a partially overlapping first bucket');
assert.equal(week.sel[0].a.app[0], 100, 'seven-day bucket counters must match the clipped duration');

console.log('traffic_chart history window: PASS (24h overlap, prorated counters, and calendar-window clipping)');
