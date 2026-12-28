// A stand-in for the few window and document members the page uses; it is not a browser.
// Import it before any script of the page: bridge.js reads `window` while it loads.

class Node {
  constructor(tag) {
    this.tag = tag;
    this.childNodes = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.handlers = new Map();
    this.dataset = {};
    this.className = '';
    this.value = '';
    this.text = '';
    this.scrollHeight = 0;
    this.scrollTop = 0;
    this.clientHeight = 0;
    // Every child put or moved into this node, in order.
    this.inserted = [];
  }

  get firstChild() { return this.childNodes[0] || null; }

  get nextSibling() {
    const siblings = this.parentNode ? this.parentNode.childNodes : [];
    return siblings[siblings.indexOf(this) + 1] || null;
  }

  get isConnected() { return this === body || Boolean(this.parentNode && this.parentNode.isConnected); }

  get textContent() { return this.text + this.childNodes.map((child) => child.textContent).join(''); }

  set textContent(value) {
    while (this.firstChild) this.removeChild(this.firstChild);
    this.text = String(value);
  }

  get classList() {
    const names = () => new Set(this.className.split(' ').filter(Boolean));
    const toggle = (name, on) => {
      const set = names();
      if (on) set.add(name);
      else set.delete(name);
      this.className = Array.from(set).join(' ');
    };
    return { add: (name) => toggle(name, true), toggle, contains: (name) => names().has(name) };
  }

  setAttribute(name, value) { this.attributes.set(name, String(value)); }

  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }

  removeAttribute(name) { this.attributes.delete(name); }

  insertBefore(child, before) {
    if (child.parentNode) child.parentNode.removeChild(child);
    const at = before ? this.childNodes.indexOf(before) : this.childNodes.length;
    if (at < 0) throw new Error('insertBefore: not a child');
    this.childNodes.splice(at, 0, child);
    child.parentNode = this;
    this.inserted.push(child);
    return child;
  }

  appendChild(child) { return this.insertBefore(child, null); }

  removeChild(child) {
    const at = this.childNodes.indexOf(child);
    if (at < 0) throw new Error('removeChild: not a child');
    this.childNodes.splice(at, 1);
    child.parentNode = null;
    return child;
  }

  replaceChild(child, old) {
    this.insertBefore(child, old);
    return this.removeChild(old);
  }

  contains(other) {
    for (let node = other; node; node = node.parentNode) if (node === this) return true;
    return false;
  }

  addEventListener(type, handler) {
    if (!this.handlers.has(type)) this.handlers.set(type, new Set());
    this.handlers.get(type).add(handler);
  }

  removeEventListener(type, handler) {
    if (this.handlers.has(type)) this.handlers.get(type).delete(handler);
  }

  dispatch(type) {
    const event = { type, target: this, preventDefault() {} };
    for (const handler of Array.from(this.handlers.get(type) || [])) handler(event);
  }

  click() { this.dispatch('click'); }

  focus() { focused = this; }

  showModal() { this.open = true; }

  close() { this.open = false; }

  /* The first node below this one, or this one, that `match` accepts. */
  find(match) {
    if (match(this)) return this;
    for (const child of this.childNodes) {
      const found = child.find(match);
      if (found) return found;
    }
    return null;
  }

  // Only a class selector: anything else must fail loudly, not find nothing.
  querySelector(selector) {
    if (!/^\.[\w-]+$/.test(selector)) throw new Error('unsupported selector ' + selector);
    const name = selector.slice(1);
    return this.find((node) => node !== this && node.classList.contains(name));
  }
}

export const body = new Node('body');

/* The page's one dialog, and the control the focus was last put on. */
export const dialog = new Node('dialog');
export let focused = null;

const timers = new Map();
let now = 0;
let timerCount = 0;

/* Every message the page posted to the core, decoded. */
export const sent = [];

/* Every message to the password gate, as posted. */
export const gateSent = [];

const ipc = {
  postMessage(text) {
    if (text.startsWith('vault:')) gateSent.push(text);
    else sent.push(JSON.parse(text));
  },
};

globalThis.window = {
  ipc,
  setTimeout(run, delay) {
    timerCount += 1;
    timers.set(timerCount, { run, at: now + delay });
    return timerCount;
  },
  clearTimeout: (handle) => { timers.delete(handle); },
  crypto: globalThis.crypto,
  requestAnimationFrame: () => 1,
  cancelAnimationFrame() {},
  addEventListener() {},
  removeEventListener() {},
};

globalThis.document = {
  activeElement: null,
  createElement: (tag) => new Node(tag),
  createTextNode(text) {
    const node = new Node('#text');
    node.text = text;
    return node;
  },
  getElementById: (id) => (id === 'dialog' ? dialog : null),
  addEventListener() {},
  removeEventListener() {},
};

/* A window that cannot take a message while `run` runs. */
export function withoutCore(run) {
  globalThis.window.ipc = null;
  try {
    run();
  } finally {
    globalThis.window.ipc = ipc;
  }
}

/* Moves the page's clock, firing the timers that fall due. */
export function advance(ms) {
  now += ms;
  for (const [handle, timer] of Array.from(timers)) {
    if (timer.at > now || !timers.delete(handle)) continue;
    timer.run();
  }
}

/* Lets the promise handlers queued so far run. */
export function settled() {
  return new Promise((resolve) => setImmediate(resolve));
}

/* The newest posted message of this command. */
export function lastSent(cmd) {
  const found = sent.filter((message) => message.cmd === cmd).pop();
  if (!found) throw new Error('nothing sent: ' + cmd);
  return found;
}

export function sentCount(cmd) {
  return sent.filter((message) => message.cmd === cmd).length;
}

/* The core answers `message` with `event`. */
export async function answer(message, event) {
  globalThis.window.shaarBridge.receive(JSON.stringify(Object.assign({ id: message.id }, event)));
  await settled();
}

/* How a request ended, readable at any time: a test never waits on a promise that may hang. */
export function outcome(promise) {
  const result = { state: 'pending', code: null, value: null };
  promise.then((value) => Object.assign(result, { state: 'resolved', value }))
    .catch((error) => Object.assign(result, { state: 'rejected', code: error.code }));
  return result;
}

/* The answers of an incoming-request inbox, for one address. */
const HEX = '0123456789abcdef'.repeat(4);
export const reqKey = (n) => HEX.slice(0, 32) + String(n).padStart(2, '0') + HEX.slice(34);
export const K1 = reqKey(1);
export const K2 = reqKey(2);
export const R_ADDR = '70';
export const R_FIRST = Date.UTC(2026, 11, 27, 12, 0, 0);
export const reqRow = (keyText) => ({ key: keyText, first_ms: String(R_FIRST) });
export const view = (rows, extra) => Object.assign({
  type: 'requests', address_id: R_ADDR, on: true, rows,
  full: '0', overflow: '0', accepting: false, may_be_accepted_on_restart: [],
}, extra);
