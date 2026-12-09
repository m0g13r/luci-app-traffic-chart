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

process.env.TZ = 'UTC';
const sandbox = {
    dayStr(epoch) {
        const d = new Date(epoch * 1000);
        const pad = n => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    }
};
vm.createContext(sandbox);
vm.runInContext(
    extractFunctionBlock('function heatBucketDurationUsable(duration, typicalDuration)') + '\n' +
    extractFunctionBlock('function heatHourSegments(bk, start, end)') + '\n' +
    extractFunctionBlock('function heatSlotSampleCounts(B, slot, w, typicalDuration)') +
    '\nglobalThis.heatSlotSampleCounts = heatSlotSampleCounts;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

const monday1 = Date.parse('2024-01-01T01:00:00Z') / 1000;
const monday2 = Date.parse('2024-01-08T01:00:00Z') / 1000;
const buckets = [
    { t: monday1, dt: 3600 },
    { t: monday2, dt: 3600 }
];
const counts = sandbox.heatSlotSampleCounts(buckets, { day: 0, hour: 0 }, {
    start: monday1 - 3600, end: monday2
}, 3600);
assert.equal(counts.total, 2, 'the aggregate view must count both matching Mondays');
assert.equal(counts.byDate['2024-01-01'], 1,
    'selecting the first Monday must report only that day’s matching bucket');
assert.equal(counts.byDate['2024-01-08'], 1,
    'the second Monday must retain its own independent sample count');

const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
const start = volumeSource.indexOf('function renderHeatSlot()');
const end = volumeSource.indexOf('\n            function renderHeat()', start);
const renderer = volumeSource.slice(start, end);
assert.match(renderer, /heatSlotSampleCounts\(B, slot, w, typicalDuration\)/,
    'the drilldown must use the date-aware sample count for both aggregate and selected-day modes');
assert.match(renderer, /activeDate\s*\?\s*\(sampleCounts\.byDate\[activeDate\]/,
    'selected-day label must use that date’s sample count');

assert.equal(sandbox.heatBucketDurationUsable(300, 300), true,
    'legacy 5-minute hourly buckets must remain eligible');
assert.equal(sandbox.heatBucketDurationUsable(300, 3600), false,
    'short noise buckets must remain excluded for normal hourly data');

console.log('traffic_chart heat-slot sample count: PASS (aggregate Mondays, date-filtered samples, adaptive bucket duration)');
