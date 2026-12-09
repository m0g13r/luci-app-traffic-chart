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
    extractFunctionBlock('function heatSlotEntryKeys(src, heatKey)') +
    '\nglobalThis.heatSlotEntryKeys = heatSlotEntryKeys;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

const bucketEntries = { appA: [100, 10], appB: [50, 5], appC: [25, 2] };
assert.deepEqual(Array.from(sandbox.heatSlotEntryKeys(bucketEntries, null)), ['appA', 'appB', 'appC']);
assert.deepEqual(Array.from(sandbox.heatSlotEntryKeys(bucketEntries, 'appB')), ['appB'],
    'a heatmap opened for one entry must drill down to that entry only');
assert.deepEqual(Array.from(sandbox.heatSlotEntryKeys(bucketEntries, 'missing')), [],
    'a selected entry absent from a bucket must not fall back to unrelated entries');

const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
const start = volumeSource.indexOf('function renderHeatSlot()');
const end = volumeSource.indexOf('\n            function renderHeat()', start);
const renderer = volumeSource.slice(start, end);
assert.match(renderer, /heatSlotEntryKeys\(src, st\.heatKey\)/,
    'the displayed drilldown rows must honor the single-entry heatmap selection');

console.log('traffic_chart selected-entry heat-slot: PASS (all-entry and single-entry heatmap drilldown modes)');
