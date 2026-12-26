// Smoke test of the Windows window: drives the debug binary over the DevTools protocol.
// Build it first: cargo build --locked -p shaar-messenger
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { scanWithCamera } from './camera.mjs';
import { attach, pageTarget } from './devtools.mjs';

const run = promisify(execFile);
const ROOT = resolve(import.meta.dirname, '../../../../..');
const RELEASE = process.argv.includes('--release');
const TARGET = resolve(ROOT, process.env.CARGO_TARGET_DIR || 'target');
const BINARY = join(TARGET, RELEASE ? 'release' : 'debug', 'shaar-messenger.exe');
const PAGE = 'http://shaar.localhost/index.html';
const WEBVIEW_CLIENT = 'Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
const BROWSER_ARGUMENTS = [
  '--remote-debugging-port=0',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-sync',
  // A camera that needs no device; the permission is still asked of the window.
  '--use-fake-device-for-media-stream',
  // Nothing but the loopback names resolves.
  '--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE shaar.localhost"',
].join(' ');

const FIRST_PAGE_MS = 60000;
const STEP_MS = 15000;
const EXIT_MS = 30000;
const OVERALL_MS = 120000;
const POLL_MS = 100;
const overall = Date.now() + OVERALL_MS;

let app = null;
let exited = null;
let spawnFailure = null;
let stderr = '';
let stderrEnded = false;
let page = null;

function remaining(deadline) {
  return Math.max(1, Math.min(deadline, overall) - Date.now());
}

const pause = () => new Promise((done) => setTimeout(done, POLL_MS));

/* Polls `probe` until it answers a truthy value. */
async function until(label, bound, probe, { alive = true } = {}) {
  const deadline = Math.min(Date.now() + bound, overall);
  let failure = null;
  for (;;) {
    try {
      const value = await probe(remaining(deadline));
      if (value) return value;
    } catch (error) {
      failure = error;
    }
    if (alive && (exited || spawnFailure)) throw new Error(label + ': the application ended');
    if (Date.now() >= deadline) {
      throw new Error(label + ': timed out' + (failure ? ' (' + failure.message + ')' : ''));
    }
    await pause();
  }
}

async function command(file, args, env = process.env) {
  const { stdout } = await run(file, args, {
    env,
    timeout: remaining(Date.now() + STEP_MS),
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024,
  });
  return stdout;
}

/* Windows PowerShell started under a `pwsh` step would load the modules of PowerShell 7. */
function powershell(script) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => name.toUpperCase() !== 'PSMODULEPATH'));
  return command('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], env);
}

async function webViewVersion() {
  const keys = [
    'HKLM\\SOFTWARE\\WOW6432Node\\' + WEBVIEW_CLIENT,
    'HKLM\\SOFTWARE\\' + WEBVIEW_CLIENT,
    'HKCU\\Software\\' + WEBVIEW_CLIENT,
  ];
  for (const key of keys) {
    let found;
    try {
      found = await command('reg.exe', ['query', key, '/v', 'pv']);
    } catch (error) {
      continue;
    }
    const version = /^\s*pv\s+REG_SZ\s+(\S+)\s*$/m.exec(found);
    if (version && version[1] !== '0.0.0.0') return version[1];
  }
  throw new Error('the WebView2 runtime is not installed');
}

/* The clean environment: no WEBVIEW2_ variable, LOCALAPPDATA pointing to `local`. */
function cleanEnv(local) {
  const env = { ...process.env };
  // Any WEBVIEW2_ variable makes the application refuse to start: drop them all, name case aside.
  for (const name of Object.keys(env)) {
    const upper = name.toUpperCase();
    if (upper.startsWith('WEBVIEW2_') || upper === 'LOCALAPPDATA' || upper === 'SHAAR_WINDOW_TEST_ARGUMENTS') {
      delete env[name];
    }
  }
  env.LOCALAPPDATA = local;
  return env;
}

function launch(local) {
  const env = cleanEnv(local);
  // Read by the debug build to hand the browser the arguments below;
  // the WebView2 loader's own variable is not set here for that reason.
  env.SHAAR_WINDOW_TEST_ARGUMENTS = BROWSER_ARGUMENTS;
  app = spawn(BINARY, [], { env, stdio: ['ignore', 'inherit', 'pipe'] });
  app.on('error', (error) => {
    spawnFailure = error;
  });
  app.on('exit', (code, signal) => {
    exited = { code, signal };
  });
  app.stderr.setEncoding('utf8');
  app.stderr.on('data', (text) => {
    stderr += text;
  });
  app.stderr.on('end', () => {
    stderrEnded = true;
  });
}

async function openPage(local) {
  const portFile = join(local, 'shaar', 'messenger-web', 'EBWebView', 'DevToolsActivePort');
  const deadline = Date.now() + FIRST_PAGE_MS;
  const target = await until('the first page', FIRST_PAGE_MS, async (wait) => {
    const port = Number(readFileSync(portFile, 'utf8').split('\n')[0]);
    return port > 0 && pageTarget(port, PAGE, wait);
  });
  page = await attach(target.webSocketDebuggerUrl, remaining(deadline));
  await until('the page load', remaining(deadline), (wait) =>
    page.evaluate('document.readyState === "complete"', wait));
}

function waitFor(label, expression) {
  return until(label, STEP_MS, (wait) => page.evaluate(expression, wait));
}

/* Looks the control up and clicks it in one script: screens are redrawn at any time. */
function click(selector, before = '') {
  return waitFor('click ' + selector, `(() => {
    const node = document.querySelector(${JSON.stringify(selector)});
    if (!node || node.closest('[hidden]') || node.getAttribute('aria-disabled') === 'true') return false;
    ${before}
    node.click();
    return true;
  })()`);
}

async function drive() {
  await click('#gate [data-focus="vault:without"]');
  await click('#gate [data-focus="vault:confirm-open"]');
  await click('[data-focus="addresses:create"]');
  await click('#dialog[open] [data-focus="dialog-confirm"]',
    'document.querySelector("#dialog input.text-input").value = "Smoke";');
  await click('[data-focus^="address:"][data-focus$=":share"]');
  await waitFor('the QR picture', `(() => {
    const picture = document.querySelector('img.qr-image');
    return Boolean(picture && !picture.hidden && picture.naturalWidth > 0);
  })()`);
  await scanWithCamera({ click, waitFor });
  // A bubble must clip its own long text: the computed overflow is `clip` in both axes.
  await waitFor('the bubble clipping', `(() => {
    const probe = document.createElement('div');
    probe.className = 'bubble';
    probe.textContent = 'x'.repeat(4000);
    document.body.append(probe);
    const style = getComputedStyle(probe);
    const clipped = style.overflowX === 'clip' && style.overflowY === 'clip'
      && probe.scrollWidth <= probe.clientWidth + 1;
    probe.remove();
    return clipped;
  })()`);
}

/* The TCP and UDP endpoints of `netstat -ano`, each with its owner. */
async function endpoints() {
  const lines = (await command('netstat.exe', ['-ano'])).split('\n');
  const found = lines
    .map((line) => line.trim().split(/\s+/))
    .filter((fields) => fields[0] === 'TCP' || fields[0] === 'UDP')
    .map((fields) => ({ pid: Number(fields.at(-1)), text: fields.join(' ') }));
  if (found.length === 0) throw new Error('netstat listed no endpoint');
  return found;
}

async function descendants(root) {
  const table = await powershell(
    'Get-CimInstance Win32_Process | ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId)" }');
  const children = new Map();
  for (const line of table.split('\n')) {
    const [pid, parent] = line.trim().split(' ').map(Number);
    if (!pid) continue;
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(pid);
  }
  const found = new Set();
  const queue = [root];
  while (queue.length > 0) {
    for (const pid of children.get(queue.pop()) || []) {
      if (pid === root || found.has(pid)) continue;
      found.add(pid);
      queue.push(pid);
    }
  }
  return found;
}

async function checkEndpoints() {
  // The browser's endpoints are only logged, so their list may be missing.
  const browser = await descendants(app.pid).catch((error) => {
    console.log('browser endpoints not listed: ' + error.message);
    return new Set();
  });
  const all = await endpoints();
  for (const entry of all) {
    if (browser.has(entry.pid)) console.log('browser endpoint: ' + entry.text);
  }
  const own = all.filter((entry) => entry.pid === app.pid);
  if (own.length > 0) {
    throw new Error('the application owns endpoints: ' + own.map((entry) => entry.text).join('; '));
  }
}

async function close(local) {
  // False until the window can take the message.
  await until('CloseMainWindow', STEP_MS, async () =>
    (await powershell(`(Get-Process -Id ${app.pid}).CloseMainWindow()`)).trim() === 'True');
  const end = await until('the exit', EXIT_MS, () => exited, { alive: false });
  if (end.code !== 0) throw new Error('exit code ' + end.code + ', signal ' + end.signal);
  // A browser child may hold the pipe: the wait for its end is bounded.
  const drained = Date.now() + 2000;
  while (!stderrEnded && Date.now() < drained) await pause();
  if (stderr.split('\n').some((line) => line.startsWith('shaar-messenger:') || line.includes('panicked'))) {
    throw new Error('the application reported a problem');
  }
  if (readdirSync(join(local, 'shaar', 'messenger-state')).length === 0) {
    throw new Error('the state folder is empty');
  }
}

async function report(error) {
  console.error('FAILED: ' + error.message);
  if (page) {
    try {
      console.error('page text:\n' + await page.evaluate('document.body.innerText', 3000));
    } catch (failure) {
      console.error('no page text: ' + failure.message);
    }
  }
  if (spawnFailure) console.error('spawn: ' + spawnFailure.message);
  console.error('stderr:\n' + stderr);
  console.error('exit: ' + (exited ? exited.code + ' ' + exited.signal : 'still running'));
}

/* Only the tree of the process started here, by its PID. */
async function kill() {
  if (!app || !app.pid || exited) return;
  try {
    await run('taskkill.exe', ['/PID', String(app.pid), '/T', '/F'], { timeout: STEP_MS, windowsHide: true });
  } catch (error) {
    console.error('taskkill: ' + error.message);
  }
}

const REFUSAL_MESSAGE = 'shaar-messenger: unset WEBVIEW2_ environment variables before starting';

async function refusal(local) {
  for (const variable of [
    { WebView2_ADDITIONAL_BROWSER_ARGUMENTS: '--disable-background-networking' },
    { WEBVIEW2_SHAAR_TEST: '1' },
  ]) {
    const env = { ...cleanEnv(local), ...variable };
    try {
      await run(BINARY, [], { env, timeout: STEP_MS, windowsHide: true });
    } catch (error) {
      if (error.code === 1 && error.stderr?.trim() === REFUSAL_MESSAGE) continue;
      throw error;
    }
    throw new Error('the application started despite the WEBVIEW2_ variable');
  }
}

async function main() {
  if (process.platform !== 'win32') throw new Error('the window exists only for Windows');
  if (typeof WebSocket !== 'function') throw new Error('this Node has no global WebSocket: ' + process.version);
  if (!existsSync(BINARY)) {
    throw new Error('no ' + (RELEASE ? 'release' : 'debug') + ' binary: build shaar-messenger first');
  }
  console.log('WebView2 runtime ' + await webViewVersion() + ', Node ' + process.version);
  const local = mkdtempSync(join(realpathSync.native(tmpdir()), 'shaar-window-'));
  try {
    await refusal(local);
    if (RELEASE) return;
    launch(local);
    await openPage(local);
    await drive();
    await checkEndpoints();
    await close(local);
    console.log('the window smoke test passed');
  } catch (error) {
    await report(error);
    process.exitCode = 1;
  } finally {
    if (page) page.close();
    await kill();
    try {
      rmSync(local, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (error) {
      console.log('temporary folder left behind: ' + error.code);
    }
  }
}

try {
  await main();
} catch (error) {
  console.error('FAILED: ' + error.message);
  process.exitCode = 1;
}
// A surviving browser child must not keep the test alive through the inherited pipe.
process.exit();
