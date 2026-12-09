#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');
const volumeSource = source.slice(source.indexOf('function makeVolumeView(hv)'));
assert.ok(volumeSource.length, 'volume view source must exist');

function blockBetween(startText, endText) {
    const start = volumeSource.indexOf(startText);
    assert.ok(start >= 0, `missing ${startText}`);
    const end = volumeSource.indexOf(endText, start);
    assert.ok(end > start, `missing boundary ${endText}`);
    return volumeSource.slice(start, end);
}

const renderInner = blockBetween('function renderInner() {', 'v.render = render;');
const heatSlot = blockBetween('function renderHeatSlot() {', '\n            function renderHeat()');
const exportJson = blockBetween('v.exportJson = function() {', '\n            v.exportCsv = function()');
const exportCsv = blockBetween('v.exportCsv = function() {', '\n            mark();\n            render();');

// The toolbar keeps both export buttons enabled in Volume/heat-slot mode. A
// normal heat-slot render clears v.cur, so this view needs its own export data.
assert.match(renderInner, /v\.cur\s*=\s*null/,
    'renderInner must clear any previous table export snapshot before rendering');
assert.match(renderInner, /if\s*\(st\.heatSlot\)\s*renderHeatSlot\(\)/,
    'the heat-slot renderer must be the active renderer for this view');
assert.match(heatSlot, /v\.heatSlotData\s*=/,
    'heat-slot renderer must retain exactly the rows and metadata that are displayed');
const entryHelper = blockBetween('function heatSlotExportEntries(rows) {', '\n            function renderHeatSlot()');
const vm = require('node:vm');
const exportSandbox = {};
vm.createContext(exportSandbox);
vm.runInContext(entryHelper + '\nglobalThis.heatSlotExportEntries = heatSlotExportEntries;', exportSandbox);
const exported = Array.from(exportSandbox.heatSlotExportEntries([
    { k: 'app', label: 'Example app', i: 125.5, o: 74.5 }
]));
assert.deepEqual(exported.map(e => [e.id, e.name, e.in_bytes, e.out_bytes, e.total_bytes]),
    [['app', 'Example app', 125.5, 74.5, 200]],
    'export data must preserve the same displayed entry totals');
assert.match(exportJson, /st\.heatSlot\s*&&\s*v\.heatSlotData/,
    'JSON export must export the current heat-slot data instead of silently returning');
assert.match(exportCsv, /st\.heatSlot\s*&&\s*v\.heatSlotData/,
    'CSV export must export the current heat-slot data instead of silently returning');

console.log('traffic_chart heat-slot export: PASS (CSV/JSON export data is wired to displayed filtered slot rows)');
