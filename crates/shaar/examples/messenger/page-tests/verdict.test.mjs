// The checks of the CI entry itself.
import assert from 'node:assert/strict';
import test from 'node:test';
import { declared, failure, tooOld } from './verdict.mjs';

function report(counts) {
  const all = Object.assign({ tests: 2, pass: 2, fail: 0, cancelled: 0, skipped: 0, todo: 0 }, counts);
  return Object.entries(all).map(([name, value]) => '# ' + name + ' ' + value + '\n').join('');
}

test('a node below the floor is refused', () => {
  for (const version of ['18.20.4', '20.19.0', '22.11.9']) assert.equal(tooOld(version), true, version);
  for (const version of ['22.12.0', '22.20.1', '23.0.0', '24.1.0']) assert.equal(tooOld(version), false, version);
});

test('only a top-level test call declares a case', () => {
  assert.equal(declared("test('a', f);\r\n  test('b', f);\ncontest('c');\ntest('d', f);\n"), 2);
});

test('a run counts only when every declared case passed', () => {
  assert.equal(failure(2, report({}), 0), null);
  assert.match(failure(0, report({ tests: 0, pass: 0 }), 0), /no test ran/);
  assert.match(failure(2, '', 0), /no test ran/);
  assert.match(failure(2, report({}), 1), /status 1/);
  assert.match(failure(2, report({}), null), /status null/);
  for (const counts of [{ tests: 1, pass: 1 }, { tests: 3, pass: 3 }, { pass: 1, skipped: 1 },
    { pass: 1, todo: 1 }, { pass: 1, fail: 1 }, { pass: 1, cancelled: 1 }]) {
    assert.match(failure(2, report(counts), 0), /2 cases declared/, JSON.stringify(counts));
  }
});
