#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
// This is the file copied into the installed LuCI resource by the OpenWrt package.
const source = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');
const backendHistory = fs.readFileSync(path.join(root, 'go/internal/traffic/history.go'), 'utf8');
assert.match(backendHistory, /const historyDailyMaxKeys = 1024/, 'daily history must retain a documented bounded identity budget');
for (const name of ['historyDayAppTopK', 'historyDayDeviceTopK', 'historyDayHostTopK']) {
    assert.match(backendHistory, new RegExp(name + String.raw`\s*=\s*historyDailyMaxKeys`), `${name} must preserve all daily accumulator identities before year-wide aggregation`);
}
const helper = source.match(/function historySeriesLimit\(rangeId, keyCount\)\s*\{\s*var limits = \{ '24h': (\d+), '7d': (\d+), '30d': (\d+), '365d': (\d+) \};\s*return Math\.min\(limits\[rangeId\] \|\| (\d+), keyCount\);\s*\}/);
assert.ok(helper, 'Installed history chart must define Top-K limits for all four ranges');
const bucketSourceMatch = source.match(/function historyBucketSource\(bucket, dimension\) \{[\s\S]*?\n\}/);
assert.ok(bucketSourceMatch, 'Year chart must synthesize host Other from legacy bucket-level residuals');
const helperSandbox = {};
vm.runInNewContext(bucketSourceMatch[0] + '; this.historyBucketSource = historyBucketSource;', helperSandbox);
const sourceWithResidual = {
    in: 100, out: 50,
    h: { 'known.example': [60, 30] }
};
const normalizedHostSource = helperSandbox.historyBucketSource(sourceWithResidual, 'h');
assert.deepEqual(JSON.parse(JSON.stringify(normalizedHostSource)), {
    'known.example': [60, 30], '(other)': [40, 20]
}, 'legacy host bytes omitted from the named rows must be moved into synthetic Other');
assert.deepEqual(sourceWithResidual.h, { 'known.example': [60, 30] }, 'normalization must not mutate persisted bucket data');
const sourceWithExistingOther = {
    in: 100, out: 50,
    h: { 'known.example': [60, 30], '(other)': [5, 7] },
    a: { 'App': [100, 50] }
};
assert.deepEqual(JSON.parse(JSON.stringify(helperSandbox.historyBucketSource(sourceWithExistingOther, 'h'))), {
    'known.example': [60, 30], '(other)': [40, 20]
}, 'residual must be added to existing backend Other, not replace or double count it');
assert.equal(helperSandbox.historyBucketSource(sourceWithExistingOther, 'a'), sourceWithExistingOther.a,
    'non-host dimensions must not be reconciled against bucket-level counters');
const overfullSource = { in: 70, out: 20, h: { 'known.example': [75, 22] } };
assert.equal(helperSandbox.historyBucketSource(overfullSource, 'h'), overfullSource.h,
    'overfull legacy host rows must not create negative Other adjustments');
assert.ok(
    source.includes("var allKeys = Object.keys(totals);") &&
    source.includes("var keys = allKeys.filter(function(k) { return k !== '(other)'; })") &&
    source.includes("rest = allKeys.filter(function(k) { return shown.indexOf(k) < 0; });"),
    'pre-aggregated backend Other must be folded into chart Other and must not consume a named Top-K slot'
);
assert.match(
    source,
    /var key = \(shown\.indexOf\(k\) >= 0\) \? k : '__rest';/,
    'all keys outside the displayed Top-K must contribute to the Other series'
);
assert.match(source, /var REFRESH_MS = \{ '5m': 60000, '1h': 300000, '1d': 300000 \};/, 'Year history must refresh as often as the open daily snapshot is published');
assert.match(source, /var showDrops = stIn\.drops > 0 \|\| stOut\.drops > 0;/,
    'historical shaper drops must be shown from bucket data even after the live shaper disappears');
assert.doesNotMatch(source, /var showDrops = v\.hasShaper &&/,
    'historical drop visibility must not depend on the current live shaper state');
assert.match(source, /c\.drop\.rx \+= \(?\(b\.sh\.rx && b\.sh\.rx\[0\]\) \|\| 0\)? \* frac;/,
    'history aggregation must retain the stored RX drop counter');

const rangeLimits = { '24h': Number(helper[1]), '7d': Number(helper[2]), '30d': Number(helper[3]), '365d': Number(helper[4]) };
assert.deepEqual(rangeLimits, { '24h': 10, '7d': 12, '30d': 16, '365d': 24 }, 'history chart must use the agreed 10/12/16/24 limits');
assert.equal(Number(helper[5]), 10, 'unknown ranges must use the conservative 10-series default');

// Model the global ranking after summing daily buckets. A pre-aggregated
// backend (other) row must always join the chart-level Other series, even when
// its total would otherwise outrank every named application.
const buildSeries = (range, values) => {
    const allKeys = Object.keys(values);
    const keys = allKeys.filter(key => key !== '(other)').sort((a, b) => values[b] - values[a]);
    const shown = keys.slice(0, rangeLimits[range]);
    const rest = allKeys.filter(key => !shown.includes(key));
    return { shown, rest };
};

const totals = Object.fromEntries(
    Array.from({ length: 400 }, (_, i) => [`application-${i + 1}`, 400 - i])
);
totals['(other)'] = 0.5;

const shownByRange = {};
for (const range of Object.keys(rangeLimits)) {
    const { shown, rest } = buildSeries(range, totals);
    shownByRange[range] = shown;
    assert.equal(shown.length, rangeLimits[range], `${range} must display its configured number of named series`);
    assert.equal(rest.length, 401 - rangeLimits[range], `${range} Other must aggregate every key outside Top ${rangeLimits[range]}`);
    assert.ok(shown.includes('application-1'));
    assert.ok(rest.includes('(other)'), 'the backend (other) row must contribute to chart-level Other');
}
assert.equal(shownByRange['24h'][9], 'application-10');
assert.equal(shownByRange['7d'][11], 'application-12');
assert.equal(shownByRange['30d'][15], 'application-16');
assert.equal(shownByRange['365d'][23], 'application-24');

const dominantOther = { ...totals, '(other)': 1_000_000_000 };
const dominantYear = buildSeries('365d', dominantOther);
assert.equal(dominantYear.shown.length, 24, 'a dominant backend Other row must not reduce the number of named Year series');
assert.ok(!dominantYear.shown.includes('(other)'), 'a dominant backend Other row must never consume a named Top-24 slot');
assert.ok(dominantYear.rest.includes('(other)'), 'a dominant backend Other row must be folded into the chart-level Other series');
assert.equal(dominantYear.shown[23], 'application-24', 'the 24th named application must remain visible even when backend Other dominates');

const displayKey = (shown, key) => shown.includes(key) ? key : '__rest';
assert.equal(displayKey(shownByRange['365d'], 'application-24'), 'application-24');
assert.equal(displayKey(shownByRange['365d'], 'application-25'), '__rest');
assert.equal(displayKey(shownByRange['365d'], '(other)'), '__rest');

// Keep the documentation that describes the history feature tied to the
// installed implementation. Unrelated later change logs (for example the
// NSS/SQM kernel-path notes in Go453/Go455) must not be required to repeat
// unchanged history behavior.
for (const file of ['README.md', 'CHANGES-Go449.md', 'CHANGES-Go451.md', 'CHANGES-Go452.md', 'go/README.md', 'openwrt/package/traffic-chart/README.md', 'CHANGES-Go456.md', 'CHANGES-Go457.md']) {
    const doc = fs.readFileSync(path.join(root, file), 'utf8');
    assert.match(doc, /10.*12.*16.*24|10\/12\/16\/24/i, `${file} must document the 10/12/16/24 limits`);
    assert.doesNotMatch(doc, /Jahresansicht zeigt alle .* einzeln|Year view now shows every key|no additional Top-64|ohne zusätzliche Top-64-Kürzung/i,
        `${file} must not claim that the Year chart shows every key individually`);
}

console.log('history-topk: PASS (Top 10/12/16/24; backend and bucket-residual host Other fold into chart Other; no negative adjustments; stored shaper drops remain visible)');
