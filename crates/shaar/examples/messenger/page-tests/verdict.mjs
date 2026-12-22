// What makes a run of the page tests count: a new enough node, and every declared case
// run and passed.

// Every release from this one loads a `.js` file with `import` or `export` as a module.
export const NODE_FLOOR = [22, 12, 0];

export function tooOld(version) {
  const parts = version.split('.').map(Number);
  for (let i = 0; i < NODE_FLOOR.length; i += 1) {
    if (parts[i] !== NODE_FLOOR[i]) return !(parts[i] > NODE_FLOOR[i]);
  }
  return false;
}

/* The cases a test file declares: each starts its line with `test(`. */
export function declared(source) {
  return (source.match(/^test\(/gm) || []).length;
}

/* Null, or why the TAP report of `node --test` is no success. */
export function failure(expected, report, status) {
  const counts = {};
  const line = /^# (tests|pass|fail|cancelled|skipped|todo) (\d+)\r?$/gm;
  for (const [, name, value] of report.matchAll(line)) counts[name] = Number(value);
  if (status !== 0) return 'node --test ended with status ' + status;
  if (!expected || !counts.tests) return 'no test ran';
  const clean = counts.fail === 0 && counts.cancelled === 0 && counts.skipped === 0 && counts.todo === 0;
  if (!clean || counts.tests !== expected || counts.pass !== expected) {
    return expected + ' cases declared, report: ' + JSON.stringify(counts);
  }
  return null;
}
