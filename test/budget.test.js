'use strict';
const test   = require('node:test');
const assert = require('node:assert/strict');
const { createBudget, meterResponses } = require('../lib/budget');

const MB = 1024 * 1024;
const DAY = 86400000;

test('levels: ok below 75 %, high from 75 %, full at 100 %', () => {
  const seen = [];
  const b = createBudget({ dailyBytes: 100 * MB, onLevel: (l) => seen.push(l) });
  assert.equal(b.level(), 'ok');
  b.charge(74 * MB);  assert.equal(b.level(), 'ok');
  b.charge(1 * MB);   assert.equal(b.level(), 'high');
  b.charge(24 * MB);  assert.equal(b.level(), 'high');
  b.charge(1 * MB);   assert.equal(b.level(), 'full');
  assert.deepEqual(seen, ['high', 'full']);                       // each change reported once
  assert.equal(b.remaining(), 0);
});

test('a new UTC day starts from zero and reports the finished day', () => {
  let t = Date.UTC(2026, 11, 5, 23, 0, 0);
  const levels = [], days = [];
  const b = createBudget({ dailyBytes: 10 * MB, now: () => t, onLevel: (l) => levels.push(l), onNewDay: (d) => days.push(d) });
  b.charge(10 * MB);
  assert.equal(b.level(), 'full');
  t += 2 * 3600 * 1000;                                           // 01:00 next day
  assert.equal(b.level(), 'ok');
  assert.equal(days.length, 1);
  assert.equal(days[0].usedBytes, 10 * MB);
  assert.deepEqual(levels, ['full', 'ok']);
  const s = b.snapshot();
  assert.equal(s.usedBytes, 0);
  assert.ok(s.resetsInMs > 0 && s.resetsInMs <= DAY);
});

test('0 means unlimited', () => {
  const b = createBudget({ dailyBytes: 0 });
  b.charge(50 * 1024 * MB);
  assert.equal(b.level(), 'ok');
  assert.equal(b.remaining(), Infinity);
});

test('ignores nonsense amounts', () => {
  const b = createBudget({ dailyBytes: MB });
  b.charge(-5); b.charge(NaN); b.charge(undefined);
  assert.equal(b.snapshot().usedBytes, 0);
});

test('meterResponses counts every byte written, as it is written', () => {
  const b = createBudget({ dailyBytes: 100 * MB });
  const written = [];
  const res = { write(c) { written.push(c); return true; }, end(c) { if (c) written.push(c); } };
  meterResponses(b)({}, res, () => {});
  res.write(Buffer.alloc(1000));
  res.write('héllo');                          // 6 bytes in UTF-8
  res.end(new Uint8Array(500));
  res.end();
  assert.equal(b.snapshot().usedBytes, 1000 + 6 + 500);
  assert.equal(written.length, 3);
});
