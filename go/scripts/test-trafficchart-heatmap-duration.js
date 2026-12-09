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

// HOUR_SEC is an environment-only legacy divisor accepted by the Go backend.
// A 5-minute configuration produces full dt=300 records in history_1h.json.
assert.equal(sandbox.heatBucketDurationUsable(300, 300), true,
    'full 5-minute buckets must remain visible');
assert.equal(sandbox.heatBucketDurationUsable(200, 300), true,
    'partial bucket of an intentionally short tier should remain visible');
assert.equal(sandbox.heatBucketDurationUsable(50, 300), false,
    'very short restart fragments should remain filtered');
assert.equal(sandbox.heatBucketDurationUsable(300, 3600), false,
    'short anomaly in normal hourly history should remain filtered');
assert.equal(sandbox.heatBucketDurationUsable(7200, 7200), true,
    'two-hour HOUR_SEC buckets should remain visible');
assert.equal(sandbox.heatBucketDurationUsable(10800, 10800), true,
    'three-hour HOUR_SEC buckets accepted by the backend should remain visible');
assert.equal(sandbox.heatBucketDurationUsable(16201, 10800), false,
    'buckets far beyond the representative three-hour interval should remain filtered');
assert.equal(sandbox.heatBucketDurationUsable(600, 3600), true,
    'legacy ten-minute lower bound should remain visible');
assert.equal(sandbox.heatBucketDurationUsable(7301, 3600), false,
    'overlong buckets should remain filtered');
assert.equal(sandbox.heatBucketDurationUsable(0, 0), false,
    'empty buckets should remain filtered');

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
    'heatmap cells must use the dynamic common duration predicate');
assert.match(drilldown, /heatBucketDurationUsable\(bk\.dt \|\| 0, typicalDuration\)/,
    'heat-slot rows must use the same dynamic duration predicate');
assert.match(sampleCounter, /heatBucketDurationUsable\(bk\.dt \|\| 0, typicalDuration\)/,
    'sample counts must use the same dynamic duration predicate');
assert.match(heatmap, /typicalDuration\s*=\s*medianDt\(B\)/,
    'heatmap should derive a representative bucket duration');
assert.match(drilldown, /typicalDuration\s*=\s*medianDt\(B\)/,
    'drilldown should derive the same representative bucket duration');

console.log('traffic_chart heatmap bucket duration: PASS (custom HOUR_SEC and consistent drilldown)');
