#!/usr/bin/env node
'use strict';

// Run against a real history_1d.json without bundling private router history:
// TZ=Europe/Berlin node go/scripts/test-history-year-acceptance.js /path/history_1d.json
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const input = process.argv[2];
if (!input) {
    console.error('usage: TZ=Europe/Berlin node go/scripts/test-history-year-acceptance.js /path/history_1d.json');
    process.exit(2);
}
const rows = JSON.parse(fs.readFileSync(input, 'utf8'));
assert.ok(Array.isArray(rows) && rows.length > 0, 'history must be a non-empty bucket array');

const root = path.resolve(__dirname, '../..');
const ui = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');
assert.match(ui, /var limits = \{ '24h': 10, '7d': 12, '30d': 16, '365d': 24 \}/,
    'installed UI must keep Year Top-24');
assert.match(ui, /var keys = allKeys\.filter\(function\(k\) \{ return k !== '\(other\)'; \}\)\.sort\(function\(a, b\) \{ return totals\[b\] - totals\[a\]; \}\)/,
    'installed UI must rank named identities only; backend Other must not take a Top-24 slot');
assert.match(ui, /rest = allKeys\.filter\(function\(k\) \{ return shown\.indexOf\(k\) < 0; \}\)/,
    'installed UI must merge backend Other and every non-Top-24 identity into chart Other');
const bucketSourceMatch = ui.match(/function historyBucketSource\(bucket, dimension\) \{[\s\S]*?\n\}/);
assert.ok(bucketSourceMatch, 'installed UI must reconcile legacy host maps against the bucket-level traffic totals');
const helperSandbox = {};
vm.runInNewContext(bucketSourceMatch[0] + '; this.historyBucketSource = historyBucketSource;', helperSandbox);
const historyBucketSource = helperSandbox.historyBucketSource;

let prev = -Infinity;
for (let i = 0; i < rows.length; i++) {
    const b = rows[i];
    assert.ok(Number.isSafeInteger(b.t) && b.t > prev, `bucket timestamps must be strictly increasing at row ${i}`);
    assert.ok(Number.isFinite(b.dt) && b.dt > 0, `bucket ${i} must have positive dt`);
    prev = b.t;
    for (const dim of ['a', 'd', 'h']) {
        assert.ok(b[dim] && typeof b[dim] === 'object' && !Array.isArray(b[dim]), `bucket ${i} missing ${dim} map`);
        for (const [key, value] of Object.entries(b[dim])) {
            assert.ok(Array.isArray(value) && value.length >= 2, `bucket ${i} ${dim}.${key} must have inbound/outbound counters`);
            assert.ok(Number.isFinite(value[0]) && value[0] >= 0 && Number.isFinite(value[1]) && value[1] >= 0,
                `bucket ${i} ${dim}.${key} has invalid counters`);
        }
    }
}

// Mirror windowOf() and selectWindowBuckets() for the 365 local-calendar-day
// Year window. The fixture is expected to contain no bucket needing clipping;
// if a real input does, the same proportional clipping as the UI is applied.
const latest = rows[rows.length - 1].t;
const first = rows[0].t - rows[0].dt;
const latestDate = new Date(latest * 1000);
const yearStartDate = new Date(latestDate.getFullYear(), latestDate.getMonth(), latestDate.getDate());
yearStartDate.setDate(yearStartDate.getDate() - 364);
const startCal = yearStartDate.getTime() / 1000;
const start = Math.max(startCal, first);
const end = latest;
const selected = [];
let clipped = 0;
for (const b of rows) {
    const b0 = b.t - b.dt, b1 = b.t;
    if (b1 <= start || b0 >= end) continue;
    const overlap = Math.min(b1, end) - Math.max(b0, start);
    if (overlap <= 0) continue;
    const fraction = overlap / b.dt;
    if (Math.abs(fraction - 1) > 1e-12) clipped++;
    selected.push({ bucket: b, fraction });
}
assert.ok(selected.length > 0, 'Year window must select at least one bucket');

const directions = {
    in: values => values[0] || 0,
    out: values => values[1] || 0,
    both: values => (values[0] || 0) + (values[1] || 0)
};
const report = {
    buckets: rows.length,
    selectedBuckets: selected.length,
    clippedBuckets: clipped,
    distinctLocalDays: new Set(rows.map(b => new Date(b.t * 1000).toDateString())).size,
    localStart: new Date(start * 1000).toString(),
    localEnd: new Date(end * 1000).toString(),
    dimensions: {},
    hostReconciliation: { topLevelIn: 0, topLevelOut: 0, syntheticOtherIn: 0, syntheticOtherOut: 0, originalMapIn: 0, originalMapOut: 0, bucketsWithResidual: 0, bucketsOverTopLevel: 0, overTopLevelIn: 0, overTopLevelOut: 0 }
};

for (const { bucket, fraction } of selected) {
    report.hostReconciliation.topLevelIn += (Number(bucket.in) || 0) * fraction;
    report.hostReconciliation.topLevelOut += (Number(bucket.out) || 0) * fraction;
    const rawHosts = bucket.h || {};
    let rawIn = 0, rawOut = 0;
    for (const values of Object.values(rawHosts)) {
        rawIn += Number(values[0]) || 0;
        rawOut += Number(values[1]) || 0;
    }
    report.hostReconciliation.originalMapIn += rawIn * fraction;
    report.hostReconciliation.originalMapOut += rawOut * fraction;
    const bucketIn = Number(bucket.in) || 0;
    const bucketOut = Number(bucket.out) || 0;
    if (rawIn < bucketIn || rawOut < bucketOut) report.hostReconciliation.bucketsWithResidual++;
    if (rawIn > bucketIn || rawOut > bucketOut) {
        report.hostReconciliation.bucketsOverTopLevel++;
        report.hostReconciliation.overTopLevelIn += Math.max(0, rawIn - bucketIn) * fraction;
        report.hostReconciliation.overTopLevelOut += Math.max(0, rawOut - bucketOut) * fraction;
    }
    const normalizedHosts = historyBucketSource(bucket, 'h');
    const normalizedIn = Object.values(normalizedHosts).reduce((sum, values) => sum + (Number(values[0]) || 0), 0);
    const normalizedOut = Object.values(normalizedHosts).reduce((sum, values) => sum + (Number(values[1]) || 0), 0);
    assert.ok(Math.abs(normalizedIn - Math.max(rawIn, bucketIn)) < 0.01,
        `bucket ${bucket.t}: host normalization must preserve named totals or fill the positive bucket residual`);
    assert.ok(Math.abs(normalizedOut - Math.max(rawOut, bucketOut)) < 0.01,
        `bucket ${bucket.t}: host normalization must preserve named totals or fill the positive bucket residual`);
    report.hostReconciliation.syntheticOtherIn += (normalizedIn - rawIn) * fraction;
    report.hostReconciliation.syntheticOtherOut += (normalizedOut - rawOut) * fraction;
}

for (const dim of ['a', 'd', 'h']) {
    const sourceTotals = { in: 0, out: 0 };
    const named = new Map();
    const backendOther = { in: 0, out: 0 };
    for (const { bucket, fraction } of selected) {
        const source = historyBucketSource(bucket, dim);
        for (const [key, values] of Object.entries(source)) {
            const inBytes = values[0] * fraction;
            const outBytes = values[1] * fraction;
            sourceTotals.in += inBytes;
            sourceTotals.out += outBytes;
            const target = key === '(other)' ? backendOther : (named.get(key) || { in: 0, out: 0 });
            target.in += inBytes;
            target.out += outBytes;
            if (key !== '(other)') named.set(key, target);
        }
    }

    const modes = {};
    for (const mode of ['in', 'out', 'both']) {
        // JS Array#sort is stable in the supported Node versions, matching the
        // order-preserving ranking used by the installed chart implementation.
        const ranked = Array.from(named.entries()).sort((a, b) => {
            const delta = directions[mode]([b[1].in, b[1].out]) - directions[mode]([a[1].in, a[1].out]);
            return delta;
        });
        const shown = ranked.slice(0, 24);
        assert.equal(shown.length, Math.min(24, named.size), `${dim}/${mode}: visible series count must match Top-24 or the number of named identities`);
        const shownKeys = new Set(shown.map(entry => entry[0]));
        const displayedOther = { in: backendOther.in, out: backendOther.out };
        for (const [key, values] of named.entries()) {
            if (!shownKeys.has(key)) {
                displayedOther.in += values.in;
                displayedOther.out += values.out;
            }
        }
        const shownTotals = {
            in: shown.reduce((sum, entry) => sum + entry[1].in, 0),
            out: shown.reduce((sum, entry) => sum + entry[1].out, 0)
        };
        const tolerance = 0.01;
        assert.ok(Math.abs(shownTotals.in + displayedOther.in - sourceTotals.in) <= tolerance,
            `${dim}/${mode}: inbound bytes not conserved`);
        assert.ok(Math.abs(shownTotals.out + displayedOther.out - sourceTotals.out) <= tolerance,
            `${dim}/${mode}: outbound bytes not conserved`);
        assert.ok(shown.every(entry => entry[0] !== '(other)'), `${dim}/${mode}: Other must not consume a named slot`);
        modes[mode] = {
            namedIdentities: named.size,
            visibleNamed: shown.length,
            backendOtherIn: Math.round(backendOther.in),
            backendOtherOut: Math.round(backendOther.out),
            visibleIn: Math.round(shownTotals.in),
            visibleOut: Math.round(shownTotals.out),
            chartOtherIn: Math.round(displayedOther.in),
            chartOtherOut: Math.round(displayedOther.out),
            totalIn: Math.round(sourceTotals.in),
            totalOut: Math.round(sourceTotals.out),
            chartOtherShareBothPct: Number(((displayedOther.in + displayedOther.out) /
                (sourceTotals.in + sourceTotals.out) * 100).toFixed(2))
        };
    }
    report.dimensions[dim] = modes;
}

if (report.hostReconciliation.topLevelIn >= report.hostReconciliation.originalMapIn &&
    report.hostReconciliation.topLevelOut >= report.hostReconciliation.originalMapOut) {
    const tol = 0.01;
    assert.ok(Math.abs(report.hostReconciliation.topLevelIn -
        report.hostReconciliation.originalMapIn - report.hostReconciliation.syntheticOtherIn) <= tol,
        'host chart must restore every positive inbound residual from bucket-level totals');
    assert.ok(Math.abs(report.hostReconciliation.topLevelOut -
        report.hostReconciliation.originalMapOut - report.hostReconciliation.syntheticOtherOut) <= tol,
        'host chart must restore every positive outbound residual from bucket-level totals');
}

console.log(JSON.stringify(report, null, 2));
console.log('history-year-acceptance: PASS (real input parsed; installed host normalization executed; 365-day window selected; Top-24 recomputed for in/out/both; host residuals reconciled into Other)');
