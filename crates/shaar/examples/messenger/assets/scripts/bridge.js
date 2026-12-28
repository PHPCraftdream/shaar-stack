const REQUEST_TIMEOUT_MS = 15000;
// An accept is answered once it is saved: it waits longer, so that a late failed save still
// reaches its warning, but not for ever: a command the window drops is never answered.
const ACCEPT_TIMEOUT_MS = 120000;
// These answers wait for a user dialog, not for the core: they have no time limit.
const UNTIMED_COMMANDS = new Set(['share_pick_picture', 'share_save_picture']);
const pending = new Map();
const listeners = new Set();
let counter = 0;

export class BridgeError extends Error {
  constructor(code, contactId) {
    super(String(code));
    this.name = 'BridgeError';
    this.code = String(code);
    // The contact a refusal is about, when it names one.
    this.contactId = typeof contactId === 'string' ? contactId : null;
  }
}

function nextRequestId() {
  counter += 1;
  return 'r' + counter;
}

function rawSend(text) {
  const ipc = window.ipc;
  if (!ipc || typeof ipc.postMessage !== 'function') {
    throw new BridgeError('bridge_unavailable');
  }
  ipc.postMessage(text);
}

/* With `signal`, a caller that no longer wants the answer ends the wait. */
export function request(intent, signal) {
  const id = nextRequestId();
  const text = JSON.stringify(Object.assign({ id }, intent));
  return new Promise((resolve, reject) => {
    const entry = { resolve, reject, timer: null };
    if (!UNTIMED_COMMANDS.has(intent.cmd)) {
      entry.timer = window.setTimeout(() => {
        if (!pending.delete(id)) return;
        reject(new BridgeError('timeout'));
      }, intent.cmd === 'requests_accept' ? ACCEPT_TIMEOUT_MS : REQUEST_TIMEOUT_MS);
    }
    pending.set(id, entry);
    try {
      rawSend(text);
    } catch (error) {
      pending.delete(id);
      window.clearTimeout(entry.timer);
      const code = error instanceof BridgeError ? error.code : 'bridge_unavailable';
      reject(new BridgeError(code));
      return;
    }
    if (signal) {
      signal.addEventListener('abort', () => {
        if (!pending.delete(id)) return;
        window.clearTimeout(entry.timer);
        reject(new BridgeError('dropped'));
      }, { once: true });
    }
  });
}

/* For an intent without an answer on success: a refusal finds no waiting request and is
   dropped. False when the window cannot take the message. */
export function post(intent) {
  try {
    rawSend(JSON.stringify(Object.assign({ id: nextRequestId() }, intent)));
  } catch (error) {
    return false;
  }
  return true;
}

function settle(event) {
  const entry = pending.get(event.id);
  if (!entry) return;
  pending.delete(event.id);
  window.clearTimeout(entry.timer);
  if (event.type === 'error') {
    const code = typeof event.code === 'string' ? event.code : 'internal';
    entry.reject(new BridgeError(code, event.contact_id));
  } else {
    entry.resolve(event);
  }
}

function receive(payload) {
  let event = payload;
  if (typeof payload === 'string') {
    try {
      event = JSON.parse(payload);
    } catch (error) {
      return;
    }
  }
  if (!event || typeof event !== 'object' || typeof event.type !== 'string') return;
  if (typeof event.id === 'string') {
    settle(event);
    return;
  }
  for (const listener of Array.from(listeners)) {
    try {
      listener(event);
    } catch (error) {
      /* a failing listener must not stop the other listeners */
    }
  }
}

export function onPush(listener) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

window.shaarBridge = Object.freeze({ receive });
