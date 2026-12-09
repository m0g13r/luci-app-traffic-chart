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

const sandbox = { _: value => value };
vm.createContext(sandbox);
vm.runInContext(
    extractFunctionBlock('function parseHash(h)') + '\n' +
    extractFunctionBlock('function hashFor(range, trail)') +
    '\nglobalThis.parseHash = parseHash; globalThis.hashFor = hashFor;',
    sandbox,
    { filename: 'traffic_chart.js' }
);

// A heatmap entry can open Volume details and then continue through related
// entries. The encoded navigation path must parse with every breadcrumb intact.
for (const trail of [
    [ { heat: true }, { dim: 'a', key: 'video app' }, { dim: 'h', key: 'video.example' } ],
    [ { heat: true }, { dim: 'd', key: '192.0.2.10' }, { dim: 'a', key: 'HTTPS' }, { dim: 'h', key: 'cdn.example' } ]
]) {
    const hash = sandbox.hashFor('24h', trail);
    const parsed = sandbox.parseHash(hash);
    assert.ok(parsed, `generated heatmap path must parse: ${hash}`);
    assert.equal(parsed.range, '24h');
    assert.equal(parsed.trail.length, trail.length, `all trail entries must round-trip: ${hash}`);
    assert.equal(parsed.trail[0].heat, true);
    for (let i = 1; i < trail.length; i++) {
        assert.equal(parsed.trail[i].dim, trail[i].dim);
        assert.equal(parsed.trail[i].key, trail[i].key);
    }
}

// Malformed percent escapes from manually edited/stale links must be ignored,
// not throw from render's hashchange handler and abort dashboard navigation.
for (const hash of [ '#apps:a:%ZZ', '#devices:d:bad%2', '#history:h:%E0%A4%A' ]) {
    assert.doesNotThrow(() => sandbox.parseHash(hash), `malformed hash must not throw: ${hash}`);
    assert.equal(sandbox.parseHash(hash), null, `malformed live hash must be rejected: ${hash}`);
}
assert.equal(sandbox.parseHash('#apps:a:video%20app').key, 'video app');
assert.equal(sandbox.parseHash('#volume/24h/heat/a:video%20app/h:video.example').trail.length, 3);

console.log('traffic_chart hash navigation: PASS (multi-level heatmap trails and malformed live hashes)');
