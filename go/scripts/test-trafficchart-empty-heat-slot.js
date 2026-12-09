#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');
const start = source.indexOf('function renderHeatSlot()');
assert.ok(start >= 0, 'renderHeatSlot must exist');
const end = source.indexOf('\n            function render()', start);
assert.ok(end > start, 'renderHeatSlot boundary must exist');
const body = source.slice(start, end);
const windowAt = body.indexOf('windowFor(rangeDef(), B)');
assert.ok(windowAt >= 0, 'heat-slot view must calculate its range window');

// A fresh router can have a successfully loaded but empty hourly history. The
// normal heatmap already renders an explicit empty-state message in this case;
// the heat-slot drilldown must not call windowFor([]), which dereferences B[-1].t.
const guardAt = body.search(/if\s*\(!B\.length\)\s*\{/);
assert.ok(guardAt >= 0 && guardAt < windowAt,
    'empty hourly history must return before windowFor() is called');
assert.match(body.slice(guardAt, windowAt), /No hourly data yet/,
    'empty heat-slot view must display the explicit no-hourly-data message');

console.log('traffic_chart empty heat-slot: PASS (empty hourly history is handled before range calculation)');
