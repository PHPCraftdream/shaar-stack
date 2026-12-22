// The CI entry of the page tests: `node page-tests/run.mjs`.
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { NODE_FLOOR, declared, failure, tooOld } from './verdict.mjs';

function run() {
  const version = process.versions.node;
  if (tooOld(version)) return 'node ' + version + ' is older than ' + NODE_FLOOR.join('.');
  const folder = fileURLToPath(new URL('.', import.meta.url));
  const files = readdirSync(folder).filter((name) => name.endsWith('.test.mjs')).sort();
  // Without a file `node --test` would search the directory on its own.
  if (!files.length) return 'no test file';
  let expected = 0;
  for (const name of files) {
    const cases = declared(readFileSync(folder + name, 'utf8'));
    if (!cases) return name + ' declares no test';
    expected += cases;
  }
  const child = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], {
    cwd: folder,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    timeout: 120000,
  });
  process.stdout.write(child.stdout || '');
  process.stderr.write(child.stderr || '');
  const problem = failure(expected, child.stdout || '', child.status);
  if (!problem) console.log('page tests: ' + expected + ' of ' + expected + ' passed on node ' + version);
  return problem;
}

const problem = run();
if (problem) {
  console.error('page tests failed: ' + problem);
  process.exitCode = 1;
}
