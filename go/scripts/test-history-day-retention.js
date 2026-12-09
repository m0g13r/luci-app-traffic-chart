#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const config = fs.readFileSync(path.join(root, 'go/internal/traffic/config.go'), 'utf8');
const history = fs.readFileSync(path.join(root, 'go/internal/traffic/history.go'), 'utf8');
const dayTests = fs.readFileSync(path.join(root, 'go/internal/traffic/history_day_retention_test.go'), 'utf8');
const persistence = fs.readFileSync(path.join(root, 'go/internal/traffic/history_persist.go'), 'utf8');
const ui = fs.readFileSync(path.join(root, 'openwrt/trafficchart_config.js'), 'utf8');
const chart = fs.readFileSync(path.join(root, 'openwrt/traffic_chart.js'), 'utf8');

assert.match(config, /typed\("HIST_DAY_KEEP",\s*"hist_day_keep",\s*"400",\s*"pint"\)/,
    'the daily history retention defaults to 400 calendar days');
assert.match(history, /historyDayMaxBuckets\s*=\s*9999/, 'closed daily buckets must leave one response slot for the live snapshot');
assert.match(history, /historyDayMaxBytes\s*=\s*32\s*<<\s*20/, 'daily history must have a separate byte ceiling');
assert.match(history, /func appendHistoryDayArrayWithRetention[\s\S]*?func appendHistoryDayArrayWithRetentionLimits/,
    'daily history must use its dedicated calendar-retention writer');
assert.match(history, /historyCalendarDayStart\(now\)\.AddDate\(0,\s*0,\s*-\(keepDays\s*-\s*1\)\)/,
    'daily retention must use local calendar days, not elapsed 24-hour multiples');
assert.match(history, /func \(a \*Aggregator\) appendHistoryBucket[\s\S]*?appendHistoryDayArrayWithRetention/,
    'tier 2 writes must use calendar-based retention');
assert.match(dayTests, /TestHistoryDayRetentionUsesCalendarDaysNotPartialBucketCount/,
    'a regression must retain more than 400 partial buckets when they span no more than 400 calendar days');
assert.match(dayTests, /TestHistoryDayRetentionHardBucketAndByteCapsAreIndependent/,
    'the independent count and byte ceilings must be regression-tested');
assert.match(persistence, /mergeHistoryDayRowsFromCurrent[\s\S]*?historyDayMaxBuckets, historyDayMaxBytes/,
    'persistent archive attach must use the daily calendar retention and independent safety caps');
assert.match(persistence, /func historyPersistenceCompactLimit[\s\S]*?if tier == 2[\s\S]*?keep = historyDayMaxBuckets[\s\S]*?return 2\*keep \+ 16/,
    'daily persistence compaction must use the bucket ceiling, not the calendar-day count');
assert.match(persistence, /if wallOK[\s\S]*?cutoff = historyCalendarDayStart\(now\)/,
    'archive attach must not calendar-prune while the wall clock is not trusted');
assert.match(dayTests, /TestPersistenceAttachDailyArchivePreservesPartialBucketsByCalendarRetention/,
    'archive attach must preserve multiple partial-day intervals across the full calendar window');
assert.match(dayTests, /TestPersistenceAttachDailyArchiveDoesNotCalendarPruneUntilWallClockValid/,
    'an invalid pre-NTP wall clock must not delete valid archived dates');
assert.match(ui, /400 calendar days[\s\S]*9,999 closed buckets[\s\S]*32 MiB/,
    'LuCI must explain calendar-day retention and both independent safety ceilings');
assert.match(chart, /var HISTORY_MAX_BUCKETS = 10000;/,
    'the Year chart loader must be able to request every bucket allowed by the backend count ceiling');

console.log('history-day-retention: PASS (400 calendar days; max 10000 partial buckets; 32 MiB hard ceiling; client loads up to backend cap)');
