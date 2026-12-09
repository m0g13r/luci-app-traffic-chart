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
    extractFunctionBlock('function heatBucketDurationUsable(duration, typicalDuration)') +
    '\nglobalThis.heatBucketDurationUsable = heatBucketDurationUsable;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

for (const dt of [0, 1, 149, 7301, 9000]) {
    assert.equal(sandbox.heatBucketDurationUsable(dt, 300), false,
        `bucket duration ${dt}s must be excluded from a 300s tier`);
}
for (const dt of [150, 200, 300]) {
    assert.equal(sandbox.heatBucketDurationUsable(dt, 300), true,
        `bucket duration ${dt}s must remain eligible in a 300s tier`);
}
for (const dt of [0, 1, 299, 599, 7301, 9000]) {
    assert.equal(sandbox.heatBucketDurationUsable(dt, 3600), false,
        `bucket duration ${dt}s must be excluded from normal hourly history`);
}
for (const dt of [600, 3600, 7300]) {
    assert.equal(sandbox.heatBucketDurationUsable(dt, 3600), true,
        `bucket duration ${dt}s must remain eligible in normal hourly history`);
}

const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
function volumeBlock(startText, endText) {
    const start = volumeSource.indexOf(startText);
    assert.ok(start >= 0, `missing ${startText}`);
    const end = volumeSource.indexOf(endText, start);
    assert.ok(end > start, `missing ${endText}`);
    return volumeSource.slice(start, end);
}
const heatmap = volumeBlock('function renderHeat() {', '\n            function render()');
const drilldown = volumeBlock('function renderHeatSlot() {', '\n            function renderHeat()');
const sampleCounter = volumeBlock('function heatSlotSampleCounts(B, slot, w, typicalDuration) {', '\n            function renderHeatSlot()');
assert.match(heatmap, /heatBucketDurationUsable\(d, typicalDuration\)/,
    'heatmap cells must consume the shared bucket-validity rule');
assert.match(drilldown, /heatBucketDurationUsable\(bk\.dt \|\| 0, typicalDuration\)/,
    'heat-slot displayed rows must exclude buckets that were not in the cell');
assert.match(sampleCounter, /heatBucketDurationUsable\(bk\.dt \|\| 0, typicalDuration\)/,
    'drilldown sample counts must follow the same bucket-validity rule');

console.log('traffic_chart heat-slot bucket parity: PASS (custom HOUR_SEC and heatmap/drilldown parity)');
