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
const coverageDependencies = [
    'function dayStartEp(ep)',
    'function dayAddEp(ep, n)',
    'function monthStart(ep, delta)',
    'function medianDt(B)',
    'function heatBucketDurationUsable(duration, typicalDuration)'
].map(extractFunctionBlock).join('\n');
const coverageHelper = extractFunctionBlock('function heatmapHasUnavailableRange(R, B, w)');
const helper = extractFunctionBlock('function heatHourSegments(bk, start, end)');
const heat = extractFunctionBlock('function renderHeat()');
const drill = extractFunctionBlock('function renderHeatSlot()');
assert.match(heat, /heatHourSegments\(bk, w\.start, w\.end\)/,
    'heatmap cells must consume the shared per-hour overlap segments');
assert.match(drill, /heatHourSegments\(bk, w\.start, w\.end\)/,
    'heatmap drill-down must use the same per-hour overlap segments');
assert.doesNotMatch(heat, /bk\.t - d \/ 2/,
    'heatmap must not assign an entire multi-hour bucket to its midpoint hour');
assert.doesNotMatch(drill, /bk\.t - d \/ 2/,
    'drill-down must not assign an entire multi-hour bucket to its midpoint hour');
assert.match(heat, /heatmapHasUnavailableRange\(R, B, w\)/,
    'heatmap must disclose when a custom range extends beyond hourly retention');
vm.runInContext(`${coverageDependencies}\n${coverageHelper}\n${helper}\nglobalThis.heatmapHasUnavailableRange = heatmapHasUnavailableRange;\nglobalThis.heatHourSegments = heatHourSegments;`, sandbox,
    { filename: 'traffic_chart.js' });

function segmentView(bucket, start = bucket.t - bucket.dt, end = bucket.t) {
    return Array.from(sandbox.heatHourSegments(bucket, start, end), p => ({
        day: p.day, hour: p.hour, date: p.date,
        seconds: p.seconds, fraction: Math.round(p.fraction * 1e8) / 1e8
    }));
}

// A delayed hourly close can span two wall-clock hours. Split its contribution
// rather than placing all bytes in the midpoint hour.
const twoHoursEnd = Date.parse('2024-01-01T02:00:00Z') / 1000;
const twoHours = segmentView({ t: twoHoursEnd, dt: 7200 });
assert.deepEqual(twoHours.map(x => [x.day, x.hour, x.seconds]), [
    [0, 0, 3600], [0, 1, 3600]
]);
assert.ok(Math.abs(twoHours.reduce((sum, x) => sum + x.fraction, 0) - 1) < 1e-12);

// The supported HOUR_SEC divisor is not capped at two hours. A three-hour
// bucket must split across each affected local hour without losing volume.
const threeHoursEnd = Date.parse('2024-01-01T03:00:00Z') / 1000;
const threeHours = segmentView({ t: threeHoursEnd, dt: 10800 });
assert.deepEqual(threeHours.map(x => [x.day, x.hour, x.seconds]), [
    [0, 0, 3600], [0, 1, 3600], [0, 2, 3600]
]);
assert.ok(Math.abs(threeHours.reduce((sum, x) => sum + x.fraction, 0) - 1) < 1e-7);

// A bucket crossing midnight belongs to two different weekday/hour cells.
const midnightEnd = Date.parse('2024-01-01T01:00:00Z') / 1000;
const midnight = segmentView({ t: midnightEnd, dt: 7200 });
assert.deepEqual(midnight.map(x => [x.day, x.hour, x.seconds]), [
    [6, 23, 3600], [0, 0, 3600]
]);

// Window clipping is applied before segmentation and prorates the same source bucket.
const clipped = segmentView({ t: twoHoursEnd, dt: 7200 },
    Date.parse('2024-01-01T00:30:00Z') / 1000,
    Date.parse('2024-01-01T01:30:00Z') / 1000);
assert.deepEqual(clipped.map(x => [x.hour, x.seconds, x.fraction]), [
    [0, 1800, 0.25], [1, 1800, 0.25]
]);

// DST fall-back repeats 01:00. Both real hours must be assigned to local 01.
process.env.TZ = 'America/New_York';
const fallStart = Date.parse('2024-11-03T04:30:00Z') / 1000;
const fallEnd = Date.parse('2024-11-03T06:30:00Z') / 1000;
const fall = segmentView({ t: fallEnd, dt: fallEnd - fallStart });
assert.deepEqual(fall.map(x => [x.day, x.hour, x.seconds]), [
    [6, 0, 1800], [6, 1, 5400]
]);

// DST spring-forward skips local 02:00; do not invent a nonexistent heatmap hour.
const springStart = Date.parse('2024-03-10T06:30:00Z') / 1000;
const springEnd = Date.parse('2024-03-10T08:30:00Z') / 1000;
const spring = segmentView({ t: springEnd, dt: springEnd - springStart });
assert.deepEqual(spring.map(x => [x.day, x.hour, x.seconds]), [
    [6, 1, 1800], [6, 3, 3600], [6, 4, 1800]
]);


// The hour tier is retained for about 31 days. Custom ranges older than that
// previously showed only the available tail without the warning shown for the
// built-in year/last-month views.
const now = Date.parse('2024-06-30T12:00:00Z') / 1000;
const oldest = now - 31 * 86400;
const retained = [{ t: oldest + 3600, dt: 3600 }, { t: now, dt: 3600 }];
assert.equal(sandbox.heatmapHasUnavailableRange({ id: 'cu' }, retained,
    { start: now - 90 * 86400 }), true,
    'custom ranges beginning before retained hourly data must display the limited-coverage warning');
assert.equal(sandbox.heatmapHasUnavailableRange({ id: 'cu' }, retained,
    { start: now - 10 * 86400 }), false,
    'custom ranges fully inside hourly retention must not display the warning');
assert.equal(sandbox.heatmapHasUnavailableRange({ id: 'cu' }, retained,
    { start: oldest }), false,
    'a custom range starting exactly at the oldest retained interval is fully covered');
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '7d' }, retained,
    { start: now - 7 * 86400, end: now }), false);
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '365d' }, retained,
    { start: now - 365 * 86400, end: now }), true);

console.log('traffic_chart heatmap buckets: PASS (multi-hour split, midnight, clipping, DST fall-back/spring-forward, and custom-range coverage)');
