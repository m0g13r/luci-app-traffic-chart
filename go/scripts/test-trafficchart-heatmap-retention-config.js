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
const sandbox = {};
vm.createContext(sandbox);
const signatures = [
    'function dayStartEp(ep)',
    'function dayAddEp(ep, n)',
    'function monthStart(ep, delta)',
    'function medianDt(B)',
    'function heatBucketDurationUsable(duration, typicalDuration)',
    'function heatmapHasUnavailableRange(R, B, w)'
];
const extracted = signatures.map(extractFunctionBlock).join('\n');
vm.runInContext(`${extracted}\nglobalThis.heatmapHasUnavailableRange = heatmapHasUnavailableRange;`, sandbox,
    { filename: 'traffic_chart.js' });

const latest = Date.parse('2026-12-08T12:00:00Z') / 1000;
function hourlyBuckets(days) {
    const buckets = [];
    for (let t = latest - days * 86400 + 3600; t <= latest; t += 3600)
        buckets.push({ t, dt: 3600 });
    return buckets;
}

// A valid hist_hour_keep=48 configuration leaves only two days of hourly
// data. The built-in seven-day period is clipped to the first retained row,
// but the user must be told that most of the selected period is unavailable.
const twoDays = hourlyBuckets(2);
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '7d' }, twoDays,
    { start: twoDays[0].t - twoDays[0].dt, end: latest }), true,
    'week view must warn when configured hourly retention is shorter than seven days');

// The same applies to 30 days and this-month views when a user has configured
// a smaller hourly history count (or a shorter HOUR_SEC divisor).
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '30d' }, twoDays,
    { start: twoDays[0].t - twoDays[0].dt, end: latest }), true,
    'month view must warn when configured hourly retention is shorter than 30 days');
assert.equal(sandbox.heatmapHasUnavailableRange({ id: 'tm' }, twoDays,
    { start: twoDays[0].t - twoDays[0].dt, end: latest }), true,
    'this-month view must warn when configured hourly retention starts after month start');

// A very short restart fragment may be present before the retained usable
// history. It is intentionally filtered out by renderHeat() and therefore
// must not suppress the warning for the missing beginning of the range.
const invalidLeadingFragment = [{ t: latest - 40 * 86400 + 60, dt: 60 }].concat(twoDays);
assert.equal(sandbox.heatmapHasUnavailableRange({ id: 'cu' }, invalidLeadingFragment,
    { start: latest - 7 * 86400, end: latest }), true,
    'a discarded short leading fragment must not count as retained coverage');

// When a range is genuinely covered, no warning should be emitted even for a
// range that used to be unconditionally marked as incomplete.
const fullSeven = hourlyBuckets(8);
const fullStart = Date.parse('2026-12-02T00:00:00Z') / 1000;
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '7d' }, fullSeven,
    { start: fullSeven[0].t - fullSeven[0].dt, end: latest }), false,
    'fully retained week must not show a coverage warning');
assert.equal(sandbox.heatmapHasUnavailableRange({ id: '365d' }, fullSeven,
    { start: fullSeven[0].t - fullSeven[0].dt, end: latest }), true,
    'year view must warn when only a week is retained');

console.log('traffic_chart heatmap retention config: PASS (week/month/current-month retention warnings and fully covered periods)');
