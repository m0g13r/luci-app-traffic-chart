#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'openwrt/trafficchart_config.js'), 'utf8');
const start = source.indexOf('function isValidIPv4Address');
const end = source.indexOf('return view.extend', start);
assert.ok(start >= 0 && end > start, 'configuration validators must be defined before the LuCI view');

const sandbox = {};
vm.runInNewContext(
    source.slice(start, end) +
    '\nglobalThis.validationHelpers = { isValidIPv4Address, isValidIPv6Address, isValidIPAddress, isInternalFlashPath, historyTierAllowed };',
    sandbox,
    { filename: 'trafficchart_config.js' }
);
const h = sandbox.validationHelpers;

// The overview's enabled/disabled state must interpret UCI booleans exactly
// like the backend's uciBool helper, including OpenWrt's textual aliases.
const dashboardSource = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');
const boolStart = dashboardSource.indexOf('function uciBool');
const boolEnd = dashboardSource.indexOf('\n}', boolStart) + 2;
assert.ok(boolStart >= 0 && boolEnd > boolStart, 'dashboard UCI boolean helper must exist');
const boolSandbox = {};
vm.runInNewContext(
    dashboardSource.slice(boolStart, boolEnd) + '\nglobalThis.testUciBool = uciBool;',
    boolSandbox,
    { filename: 'traffic_chart.js' }
);
const dashboardBool = boolSandbox.testUciBool;
for (const value of ['1', 'on', 'true', 'yes', 'enabled'])
    assert.equal(dashboardBool(value, true), true, `enabled alias ${value} must be true`);
for (const value of ['0', 'off', 'false', 'no', 'disabled'])
    assert.equal(dashboardBool(value, true), false, `disabled alias ${value} must be false`);
for (const value of [undefined, null, '', 'TRUE', 'unexpected'])
    assert.equal(dashboardBool(value, true), true, `missing/invalid enabled value ${String(value)} must use true fallback`);
assert.equal(dashboardBool('unexpected', false), false, 'invalid value must preserve caller fallback');
assert.match(dashboardSource, /var svcEnabled = uciBool\(uci\.get\('trafficchart', 'global', 'enabled'\), true\);/,
    'dashboard service state must use the shared OpenWrt UCI boolean semantics');

// Exercise the actual service-state functions, not only their source wiring.
function extractFunctionBlock(source, signature, fromIndex = 0) {
    const start = source.indexOf(signature, fromIndex);
    assert.ok(start >= 0, `missing function ${signature}`);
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
const applyServiceStateSource = extractFunctionBlock(dashboardSource, 'function applyServiceState()');
const updateStaleIndicatorSource = extractFunctionBlock(dashboardSource, 'function updateStaleIndicator()');
function makeServiceStateSandbox(svcEnabled, haveRenderedOnce, consecutiveFailures) {
    const sandbox = {
        svcEnabled,
        canRestart: true,
        haveRenderedOnce,
        consecutiveFailures,
        lastSuccessTime: 5000,
        restartBtn: { style: { display: 'none' } },
        disabledEl: { style: { display: 'none' } },
        staleEl: { style: { display: 'none' } },
        statusEl: { style: { color: '' }, textContent: '' },
        document: { getElementById: () => null },
        _: value => value,
        Date
    };
    vm.runInNewContext(
        applyServiceStateSource + '\n' + updateStaleIndicatorSource +
        '\nglobalThis.testApplyServiceState = applyServiceState;' +
        '\nglobalThis.testUpdateStaleIndicator = updateStaleIndicator;',
        sandbox,
        { filename: 'traffic_chart.js' }
    );
    return sandbox;
}
assert.match(dashboardSource, /var consecutiveFailures = 0;/,
    'poll failure state must be initialized');
assert.match(dashboardSource, /if \(!svcEnabled\) applyServiceState\(\);/,
    'disabled service state must be applied on initial render, before the first RPC result');
{
    const state = makeServiceStateSandbox(false, false, 0);
    state.testApplyServiceState();
    assert.equal(state.disabledEl.style.display, '', 'disabled banner must be visible immediately when UCI disables service');
    assert.equal(state.restartBtn.style.display, 'none', 'restart action must stay hidden while service is disabled');
    assert.equal(state.statusEl.textContent, 'Traffic Chart is disabled.');
}
{
    const state = makeServiceStateSandbox(false, true, 0);
    state.testUpdateStaleIndicator();
    assert.equal(state.disabledEl.style.display, '', 'a successful read of a still-fresh cached snapshot must not hide the disabled banner');
}

// Run the actual hard-timeout callback with controlled state to verify that a
// never-settling ubus request becomes a visible failure and stale callbacks
// cannot mutate the replacement request's state.
const hardTimeoutStart = dashboardSource.indexOf('var hardTimer = setTimeout(function()');
const hardTimeoutMarker = '}, POLL_HARD_TIMEOUT);';
const hardTimeoutEnd = dashboardSource.indexOf(hardTimeoutMarker, hardTimeoutStart) + hardTimeoutMarker.length;
assert.ok(hardTimeoutStart >= 0 && hardTimeoutEnd > hardTimeoutStart, 'poll hard-timeout callback must exist');
const hardTimeoutSource = dashboardSource.slice(hardTimeoutStart, hardTimeoutEnd);
function runHardTimeout(haveRenderedOnce, currentRequestId) {
    let fireTimeout;
    const state = {
        myPollId: 5,
        pollRequestId: currentRequestId,
        pollInFlight: true,
        consecutiveFailures: 0,
        haveRenderedOnce,
        statusEl: { style: {}, textContent: '' },
        staleCalls: 0,
        serviceCalls: 0,
        setTimeout: callback => { fireTimeout = callback; return 42; },
        POLL_HARD_TIMEOUT: 30000,
        _: value => value
    };
    state.updateStaleIndicator = () => { state.staleCalls++; };
    state.applyServiceState = () => { state.serviceCalls++; };
    vm.runInNewContext(hardTimeoutSource, state, { filename: 'traffic_chart.js' });
    fireTimeout();
    return state;
}
{
    const state = runHardTimeout(true, 5);
    assert.equal(state.pollInFlight, false);
    assert.equal(state.pollRequestId, 6);
    assert.equal(state.consecutiveFailures, 1, 'hard timeout must count as a failed poll');
    assert.equal(state.staleCalls, 1, 'hard timeout after first render must update the stale indicator');
}
{
    const state = runHardTimeout(false, 5);
    assert.equal(state.consecutiveFailures, 1);
    assert.equal(state.statusEl.style.color, 'red');
    assert.match(state.statusEl.textContent, /timed out/i);
    assert.equal(state.serviceCalls, 1, 'initial hard timeout must apply enabled/disabled service state');
}
{
    const state = runHardTimeout(true, 6);
    assert.equal(state.pollRequestId, 6, 'superseded timeout must not advance the newer request id');
    assert.equal(state.pollInFlight, true, 'superseded timeout must not unlock a newer request');
    assert.equal(state.consecutiveFailures, 0, 'superseded timeout must not count as a current failure');
    assert.equal(state.staleCalls, 0);
}

for (const ip of ['0.0.0.0', '1.1.1.1', '192.168.1.8', '255.255.255.255'])
    assert.equal(h.isValidIPAddress(ip), true, `${ip} should be a valid IPv4 address`);
for (const ip of ['256.1.1.1', '999.999.999.999', '127.1', '192.168.01.1', '1.2.3'])
    assert.equal(h.isValidIPAddress(ip), false, `${ip} must be rejected as malformed IPv4`);

for (const ip of ['::', '::1', '2001:4860:4860::8888', 'fe80::1', '1:2:3:4:5:6:7:8', '::ffff:192.0.2.1'])
    assert.equal(h.isValidIPAddress(ip), true, `${ip} should be a valid IPv6 address`);
for (const ip of ['2001::db8::1', ':::', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', 'fe80::1%br-lan'])
    assert.equal(h.isValidIPAddress(ip), false, `${ip} must be rejected as malformed/unsupported IPv6`);
assert.equal(h.isValidIPAddress(' 1.1.1.1 '), true, 'surrounding UI whitespace should be trimmed');

assert.equal(h.isInternalFlashPath('/etc/trafficchart-data'), true);
assert.equal(h.isInternalFlashPath('/etc/trafficchart-data/daily'), true);
assert.equal(h.isInternalFlashPath('/etc/trafficchart-data-old'), false);
assert.equal(h.historyTierAllowed('/etc/trafficchart-data', '5m', true), false);
assert.equal(h.historyTierAllowed('/etc/trafficchart-data/daily', '1h', true), false);
assert.equal(h.historyTierAllowed('/etc/trafficchart-data/daily', '1d', true), true);
assert.equal(h.historyTierAllowed('/mnt/sda1/trafficchart', '5m', true), true);
assert.equal(h.historyTierAllowed('/mnt/sda1/trafficchart', '1h', true), true);

// DNS capture interface and resolver validators must agree with the backend's
// exact token separators. Go trims only ordinary spaces around DNS_IFACE names
// and splits DNS_RESOLVERS on ASCII space/comma/tab; JavaScript's String.trim()
// and \s are broader and would otherwise admit values the daemon silently drops.
function runOptionValidator(optionKey, bodySignature, context) {
    const optionAt = source.indexOf("o = s.option(form.Value, '" + optionKey + "'");
    assert.ok(optionAt >= 0, `missing LuCI option ${optionKey}`);
    const nextOptionAt = source.indexOf('o = s.option(', optionAt + 1);
    const optionEnd = nextOptionAt >= 0 ? nextOptionAt : source.length;
    const optionSource = source.slice(optionAt, optionEnd);
    assert.ok(optionSource.includes(bodySignature),
        `missing validator ${bodySignature} for LuCI option ${optionKey}`);
    const validatorSource = extractFunctionBlock(optionSource, bodySignature);
    const sandbox = Object.assign({ o: {}, _: value => value }, context || {});
    vm.runInNewContext(validatorSource, sandbox, { filename: 'trafficchart_config.js' });
    return sandbox.o.validate;
}
const validateBulkBytes = runOptionValidator('bulk_bytes', 'o.validate = function(section_id, value)', {
    validateUint64: (section_id, value, label) => {
        const helperSource = extractFunctionBlock(source, 'function validateUint64(section_id, value, label)');
        const helperSandbox = { _: value => ({ format: (...args) => `${value}: ${args.join(', ')}` }) };
        vm.runInNewContext(helperSource + '\nglobalThis.testValidateUint64 = validateUint64;', helperSandbox,
            { filename: 'trafficchart_config.js' });
        return helperSandbox.testValidateUint64(section_id, value, label);
    }
});
assert.equal(validateBulkBytes('global', '314572800'), true, 'default bulk threshold must remain valid');
assert.equal(validateBulkBytes('global', '18446744073709551615'), true,
    'the largest uint64 bulk threshold must remain valid');
assert.equal(validateBulkBytes('global', '00018446744073709551615'), true,
    'leading zeroes remain valid because Go ParseUint accepts them');
for (const value of ['18446744073709551616', '999999999999999999999999999999999999999', '1.5', '-1', '+1']) {
    assert.notEqual(validateBulkBytes('global', value), true,
        `bulk_bytes must reject values that Go ParseUint(64) cannot parse: ${value}`);
}
assert.match(source, /o\.datatype = 'uinteger';\s*o\.validate = function\(section_id, value\) \{ return validateUint64\(/,
    'bulk_bytes must retain the LuCI uinteger datatype and add an exact uint64 bound');

const validateDNSIface = runOptionValidator('dns_iface', 'o.validate = function(section_id, value)');
assert.equal(validateDNSIface('global', ' br-lan , br-guest '), true,
    'ordinary spaces around DNS capture interface names must remain supported');
for (const value of ['br-lan\t', 'br-lan,\tbr-guest', 'br-lan,\nbr-guest']) {
    assert.notEqual(validateDNSIface('global', value), true,
        `DNS capture interface validator must reject non-space whitespace ${JSON.stringify(value)} like the backend`);
}
const validateDNSRedirectExclude = extractFunctionBlock(source, 'function validateInterfaceList(section_id, value)');
const excludeSandbox = { _: value => value };
vm.runInNewContext(validateDNSRedirectExclude + '\nglobalThis.testValidateInterfaceList = validateInterfaceList;',
    excludeSandbox, { filename: 'trafficchart_config.js' });
assert.equal(excludeSandbox.testValidateInterfaceList('global', 'wg0 tun0'), true,
    'ASCII-space-separated DNS redirect exclusions must remain supported');
for (const value of ['wg0\u00a0tun0', 'wg0\rtun0']) {
    assert.notEqual(excludeSandbox.testValidateInterfaceList('global', value), true,
        `DNS redirect exclusions must reject separators the shell backend does not recognize: ${JSON.stringify(value)}`);
}
const validateDNSResolvers = runOptionValidator('dns_resolvers', 'o.validate = function(section_id, value)', {
    isValidIPAddress: h.isValidIPAddress
});
assert.equal(validateDNSResolvers('global', '192.168.1.1 192.168.1.2'), true,
    'ASCII-space-separated DNS resolver addresses must remain supported');
assert.equal(validateDNSResolvers('global', '192.168.1.1,192.168.1.2'), true,
    'comma-separated DNS resolver addresses must remain supported');
assert.notEqual(validateDNSResolvers('global', '192.168.1.1\u00a0192.168.1.2'), true,
    'non-breaking space must not be accepted as DNS resolver separator when the backend cannot split it');
for (const value of ['\u00a0192.168.1.1', '192.168.1.1\u00a0', '\r192.168.1.1', '192.168.1.1\r']) {
    assert.notEqual(validateDNSResolvers('global', value), true,
        `DNS resolver tokens must reject boundary whitespace not removed by the backend: ${JSON.stringify(value)}`);
}
const validateWANDev = runOptionValidator('wan_dev', 'o.validate = function(section_id, value)');
assert.equal(validateWANDev('global', ' eth0 pppoe-wan\t'), true,
    'WAN device lists separated by shell ASCII whitespace must remain supported');
for (const value of ['eth0\u00a0pppoe-wan', 'eth0\rpppoe-wan', '\u00a0eth0', 'eth0\u00a0']) {
    assert.notEqual(validateWANDev('global', value), true,
        `WAN device validator must reject non-shell whitespace: ${JSON.stringify(value)}`);
}
const validateRDNSserver = runOptionValidator('rdns_server', 'o.validate = function(section_id, value)', {
    isValidIPAddress: h.isValidIPAddress
});
assert.equal(validateRDNSserver('global', '192.0.2.53'), true,
    'a plain reverse-DNS resolver IP must remain supported');
for (const value of [' 192.0.2.53', '192.0.2.53 ', '\t192.0.2.53', '192.0.2.53\r', '\u00a0192.0.2.53']) {
    assert.notEqual(validateRDNSserver('global', value), true,
        `rdns_server must reject whitespace the shell token validator retains: ${JSON.stringify(value)}`);
}
const validateAttrTolerance = runOptionValidator('attr_tol', 'o.validate = function(section_id, value)');
assert.equal(validateAttrTolerance('global', '0.4'), true, 'plain attr_tol fraction must be accepted');
for (const value of [' 0.4 ', '\t0.4', '0.4\n']) {
    assert.notEqual(validateAttrTolerance('global', value), true,
        `attr_tol must reject surrounding whitespace ignored by neither UCI nor the backend: ${JSON.stringify(value)}`);
}
const validateAttrShare = runOptionValidator('attr_share', 'o.validate = function(section_id, value)');
assert.equal(validateAttrShare('global', '0.5'), true, 'plain attr_share fraction must be accepted');
for (const value of [' 0.5 ', '\t0.5', '0.5\n']) {
    assert.notEqual(validateAttrShare('global', value), true,
        `attr_share must reject surrounding whitespace ignored by neither UCI nor the backend: ${JSON.stringify(value)}`);
}

// The persisted path validator must not strip Unicode whitespace that Go's
// shell-compatible path tokenization preserves. Otherwise LuCI accepts and
// saves a path which cleanPersistList() later discards.
{
    const pathOptionAt = source.indexOf("var pathOption = ts.option(form.Value, 'path'");
    assert.ok(pathOptionAt >= 0, 'history path form option must exist');
    const pathValidatorSource = extractFunctionBlock(source, 'o.validate = function(section_id, value)', pathOptionAt);
    const validPathsSource = extractFunctionBlock(source, 'function validPaths(section_id, value)');
    const sandbox = { o: {}, ts: { cfgsections: () => [] }, _: value => value };
    vm.runInNewContext(
        validPathsSource + '\n' + pathValidatorSource +
        '\nglobalThis.testHistoryPath = function(value) { return o.validate.call({ formvalue: function() { return ""; } }, "row", value); };',
        sandbox,
        { filename: 'trafficchart_config.js' }
    );
    assert.equal(sandbox.testHistoryPath('/mnt/usb/trafficchart'), true,
        'an ordinary storage path must remain accepted');
    assert.notEqual(sandbox.testHistoryPath('/mnt/usb/trafficchart\u00a0'), true,
        'a trailing NBSP must not be trimmed by LuCI when the Go path tokenizer retains it');
}

// Verify the tested helpers are actually wired to the corresponding LuCI
// fields, and that UCI legacy-path migration applies the flash-safe defaults.
assert.ok(source.includes('var tokens = value.split(/[ ,\\t]+/).filter(Boolean);') && source.includes('token === token.trim() && isValidIPAddress(token)'),
    'dns_resolvers field must use backend-compatible ASCII token separators and reject trimmed-only token matches');
assert.match(source, /return value === value\.trim\(\) && isValidIPAddress\(value\)/,
    'rdns_server field must reject whitespace before strict IP literal validation');
assert.match(source, /historyTierAllowed\(path, t\[2\], value === '1'\)/,
    'history tier checkboxes must prevent unsupported flash tiers');
assert.match(source, /var flash = isInternalFlashPath\(p\);[\s\S]*?tier_5m', flash \? '0' : '1'[\s\S]*?tier_1h', flash \? '0' : '1'/,
    'legacy path migration must choose daily-only for internal flash');
assert.match(source, /uci\.sections\('trafficchart', 'persist_target'\)[\s\S]*?tier_5m', '0'[\s\S]*?tier_1h', '0'/,
    'existing internal-flash rows must be normalized when the settings page is opened');
assert.match(source, /uci\.unset\('trafficchart', 'global', 'dpi_risks'\)/,
    'retired dpi_risks value must be removed from the next saved UCI settings');
assert.match(source, /validateInteger\(section_id, value, 20, null, _\('Max destinations'\)\)/,
    'host_max UI minimum must match the backend minimum of 20');

// Go's strconv.Atoi and the project's native int-backed configuration fields
// are 32-bit on the supported ARMv7/MIPS OpenWrt targets. Do not let LuCI save
// a value that the 32-bit daemon will silently replace with its default.
const validateIntegerStart = source.indexOf('function validateInteger(section_id, value, min, max, label)');
const validateIntegerEnd = source.indexOf('\n        }\n', validateIntegerStart) + 10;
assert.ok(validateIntegerStart >= 0 && validateIntegerEnd > validateIntegerStart, 'shared integer validator must exist');
const validateIntegerSource = source.slice(validateIntegerStart, validateIntegerEnd);
const integerErrorTranslator = value => ({ format: () => value });
const integerHelperSandbox = { _: integerErrorTranslator };
vm.runInNewContext(validateIntegerSource + '\nglobalThis.testValidateInteger = validateInteger;', integerHelperSandbox,
    { filename: 'trafficchart_config.js' });
const validateHostMax = runOptionValidator('host_max', 'o.validate = function(section_id, value)', {
    validateInteger: integerHelperSandbox.testValidateInteger,
    _: integerErrorTranslator
});
assert.equal(validateHostMax('global', '2147483647'), true, 'the 32-bit signed integer maximum must remain accepted');
assert.notEqual(validateHostMax('global', '2147483648'), true,
    'host_max must reject a value which overflows strconv.Atoi on 32-bit OpenWrt targets');
const validateAppMax = runOptionValidator('app_max', 'o.validate = function(section_id, value)', {
    validateInteger: integerHelperSandbox.testValidateInteger,
    _: integerErrorTranslator
});
assert.equal(validateAppMax('global', '0'), true, 'app_max zero must preserve the no-individual-cap setting');
assert.notEqual(validateAppMax('global', '2147483648'), true,
    'app_max must reject values outside the 32-bit backend int range');
const validateRowKeep = runOptionValidator('row_keep', 'o.validate = function(section_id, value)', {
    validateInteger: integerHelperSandbox.testValidateInteger,
    _: integerErrorTranslator
});
assert.equal(validateRowKeep('global', '0'), true, 'row_keep zero must continue to mean list everything');
assert.notEqual(validateRowKeep('global', '2147483648'), true,
    'row_keep must reject values outside the 32-bit backend int range');

// Wiring inventory: every LuCI form option must occur in a runtime Go or
// OpenWrt consumer. The one exception is domain_update, an RPC button rather
// than a persisted UCI setting. Also check every shipped default UCI key.
function collectFiles(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(function(entry) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return collectFiles(full);
        return [full];
    });
}
const runtimeFiles = collectFiles(path.join(root, 'go')).filter(function(file) {
    return file.endsWith('.go') && !file.endsWith('_test.go');
});
for (const file of ['openwrt/trafficchart', 'openwrt/nss-trafficchart.qos'])
    runtimeFiles.push(path.join(root, file));
const runtimeSource = runtimeFiles.map(function(file) { return fs.readFileSync(file, 'utf8'); }).join('\n');
const uiKeys = Array.from(source.matchAll(/\w+\.option\(form\.\w+,\s*'([^']+)'/g), function(match) { return match[1]; });
for (const key of new Set(uiKeys)) {
    if (key === 'domain_update') continue;
    assert.ok(runtimeSource.includes(key), `LuCI option ${key} has no runtime consumer`);
}
const defaultConfig = fs.readFileSync(path.join(root, 'openwrt/trafficchart.config'), 'utf8');
const defaultKeys = Array.from(defaultConfig.matchAll(/^\s*(?:option|list)\s+([A-Za-z0-9_]+)/gm), function(match) { return match[1]; });
for (const key of new Set(defaultKeys))
    assert.ok(runtimeSource.includes(key), `default UCI option ${key} has no runtime consumer`);


// A delayed poll-interval adaptation must not re-register the poll callback
// after LuCI tears down and re-renders the view. Exercise the actual product
// adaptPoll() and cleanup callback with a deterministic timer queue.
const adaptPollSource = extractFunctionBlock(dashboardSource, 'function adaptPoll(data)');
const pollAddAt = dashboardSource.indexOf('poll.add(pollFn, pollSec);');
assert.ok(pollAddAt >= 0, 'dashboard poll callback must be registered');
const pollCleanupSource = extractFunctionBlock(dashboardSource, 'cleanupFns.push(function() {', pollAddAt);
function reproducePollCleanupRace() {
    let nextTimer = 1;
    const timers = new Map();
    const queuedCallbacks = [];
    let adds = 0, removes = 0;
    const state = {
        pollSec: 2,
        pollAdaptTimer: null,
        pollDisposed: false,
        pollInFlight: true,
        pollRequestId: 7,
        pollFn: function pollFn() {},
        poll: {
            add: function() { adds++; },
            remove: function() { removes++; }
        },
        setTimeout: function(callback) { const id = nextTimer++; timers.set(id, callback); queuedCallbacks.push(callback); return id; },
        clearTimeout: function(id) { /* A callback may already be queued when cleanup runs. */ timers.delete(id); }
    };
    vm.runInNewContext(
        'var cleanupFns = [];\n' + adaptPollSource + '\n' + pollCleanupSource + ');\n' +
        'globalThis.testAdaptPoll = adaptPoll;\n' +
        'globalThis.testPollCleanup = cleanupFns[0];',
        state,
        { filename: 'traffic_chart.js' }
    );
    state.testAdaptPoll({ load: { interval: 8 } });
    state.testPollCleanup();
    // Fire the captured callback even if clearTimeout was requested: this
    // models a callback that was already queued before cleanup ran.
    for (const callback of queuedCallbacks) callback();
    return { adds, removes, disposed: state.pollDisposed, requestId: state.pollRequestId };
}
{
    const result = reproducePollCleanupRace();
    assert.equal(result.adds, 0, 'a disposed LuCI view must never re-register its poll callback after delayed interval adaptation');
    assert.equal(result.disposed, true, 'poll cleanup must mark its polling lifecycle as disposed');
}
{
    // Normal operation must still install the new poll interval once.
    let nextTimer = 1, adds = 0, removes = 0;
    const callbacks = [];
    const state = {
        pollSec: 2, pollAdaptTimer: null, pollDisposed: false, pollFn: function() {},
        poll: { add: function() { adds++; }, remove: function() { removes++; } },
        setTimeout: function(callback) { callbacks.push(callback); return nextTimer++; },
        clearTimeout: function() {}
    };
    vm.runInNewContext(adaptPollSource + '\nglobalThis.testAdaptPoll = adaptPoll;', state, { filename: 'traffic_chart.js' });
    state.testAdaptPoll({ load: { interval: 8 } });
    callbacks[0]();
    assert.equal(state.pollSec, 8);
    assert.equal(removes, 1);
    assert.equal(adds, 1, 'normal interval adaptation must continue to re-register polling exactly once');
}

console.log('trafficchart-config-validation: PASS (IP semantics, DNS UI/backend delimiter parity, redirect-exclusion shell IFS parity, flash history tiers, host_max minimum, UCI boolean aliases, 51 LuCI option keys, 32 default UCI keys and poll cleanup lifecycle wired)');
