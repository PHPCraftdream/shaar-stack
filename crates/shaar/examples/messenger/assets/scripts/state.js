import { post, request } from './bridge.js';
import { setLanguage as setStringsLanguage } from './strings/index.js';

/* The names of the key-change messages of the bridge live here and in the `case` labels
   of `applyEvent`. The screens see only the values on the right of these tables. */
export const rotationIntent = {
  start: (addressId, chosen, grouping) => ({ cmd: 'rotation_start', address_id: addressId, chosen, grouping }),
  cancel: (rotationId, contactIds) => ({ cmd: 'rotation_cancel', rotation_id: rotationId, contact_ids: contactIds }),
  retire: (rotationId, contactId) => ({ cmd: 'rotation_retire', rotation_id: rotationId, contact_id: contactId }),
  letBack: (addressId, contactId) => ({ cmd: 'rotation_let_back', address_id: addressId, contact_id: contactId }),
};
export const NO_ROOM_CODE = 'too_many_running';
export const KEPT_OUT_CODE = 'contact_kept_out';
const PHASES = {
  planned: 'preparing',
  offered: 'offered',
  moved: 'moved',
  window_closed: 'window_closed',
  cancelled: 'cancelled',
  cut: 'retired',
  moved_cut: 'moved_retired',
};
const DOWN_STATES = { paused: 'paused', stopping: 'stopped', stopped: 'stopped', failed: 'stopped' };
const FOLLOW_RESULTS = { followed: 'followed', refused_other_contact: 'refused', failed: 'failed' };
const WIRE_ID = /^[A-Za-z0-9._:-]{1,64}$/;
const MAX_FOLLOWS = 8;

const listeners = new Set();
const REQUEST_KEY = /^[0-9a-f]{64}$/;
/* The messages already reported as seen, oldest first. */
const MAX_REPORTED = 4096;
/* What the core keeps of one conversation (`runtime/data/history.rs`). */
const MAX_PAGE_MESSAGES = 1000;
const MAX_PAGE_BYTES = 2 * 1024 * 1024;
const reported = new Set();

/* The language the user picked in this page: the saved one no longer replaces it. */
let picked = null;
/* True once `page_ready` is sent: the store is open. */
let opened = false;

const state = {
  language: 'en',
  route: 'addresses',
  routeParams: {},
  addresses: { status: 'loading', items: [], error: null },
  contacts: {},
  selectedAddressId: null,
  conversations: {},
  share: { addressId: null, status: 'idle', code: null, error: null },
  imported: { status: 'idle', code: null, fingerprint: null, error: null },
  rotation: {
    addressId: null,
    chosen: [],
    mode: 'per_contact',
    assignments: {},
    groupCount: 1,
    preview: null,
    status: 'idle',
    error: null,
  },
  rotationStart: { addressId: null, status: 'idle', code: null },
  rotations: [],
  follows: [],
  requests: {},
  notice: null,
};

export function getState() {
  return state;
}

export function subscribe(listener) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function notify() {
  for (const listener of Array.from(listeners)) {
    listener(state);
  }
}

export function setRoute(route, params) {
  state.route = route;
  state.routeParams = params || {};
  notify();
}

export function navigate(route) {
  setRoute(route, {});
}

export function setSelectedAddress(addressId) {
  state.selectedAddressId = addressId;
  notify();
}

export function setUiLanguage(language) {
  state.language = language;
  notify();
}

const languageIntent = () => ({ cmd: 'language_set', language: picked });

/* The user's choice. Before the store is open it is held in memory only and saved by
   `loadPage`. */
export function chooseLanguage(language) {
  picked = setStringsLanguage(language);
  setUiLanguage(picked);
  if (!opened) return Promise.resolve();
  return command(languageIntent()).catch((error) => {
    applyEvent({ type: 'error', code: error && error.code ? error.code : 'internal' });
  });
}

export function setShare(share) {
  state.share = share;
  notify();
}

export function setImported(imported) {
  state.imported = imported;
  notify();
}

export function setRotation(rotation) {
  state.rotation = rotation;
  notify();
}

export function setRotationStart(rotationStart) {
  state.rotationStart = rotationStart;
  notify();
}

export function dismissFollow(follow) {
  state.follows = state.follows.filter((item) => item !== follow);
  notify();
}

/* What makes the shell build a new screen. A conversation whose contact moved to another
   address keeps its identity, so its screen and draft stay. */
export function screenIdentity(value) {
  const params = value.routeParams || {};
  if (value.route === 'share') return 'share:' + (params.addressId || '');
  if (value.route !== 'conversation') return value.route;
  return 'conversation:' + (params.view || (params.addressId || '') + ':' + (params.contactId || ''));
}

export function dismissNotice() {
  if (state.notice && state.notice.code === 'not_saved') return;
  state.notice = null;
  notify();
}

export function openConversation(addressId, contactId) {
  const key = addressId + ':' + contactId;
  if (!state.conversations[key]) {
    const entry = {
      key,
      addressId,
      contactId,
      status: 'loading',
      messages: [],
      hasMore: false,
      error: null,
    };
    state.conversations = Object.assign({}, state.conversations, { [key]: entry });
  }
  state.route = 'conversation';
  state.routeParams = { addressId, contactId };
  notify();
}

export function setAddresses(addresses) {
  state.addresses = addresses;
  notify();
}

export function setConversation(key, change) {
  const previous = state.conversations[key];
  if (!previous) return;
  state.conversations = Object.assign({}, state.conversations, {
    [key]: Object.assign({}, previous, change),
  });
  notify();
}

/* Tells the core that the page is loaded; also the retry of a failed first load. */
export function loadPage() {
  opened = true;
  // Ahead of `page_ready`, so the core answers with the new choice; nothing waits for it.
  if (picked) post(languageIntent());
  setAddresses({ status: 'loading', items: [], error: null });
  return command({ cmd: 'page_ready' }).catch((error) => {
    const code = error && error.code ? error.code : 'internal';
    setAddresses({ status: 'error', items: [], error: { code, retry: loadPage } });
  });
}

/* Asks for the newest page, or with `before` for the page of older messages. */
export function loadConversation(addressId, contactId, before) {
  const key = addressId + ':' + contactId;
  const intent = { cmd: 'conversation_page', address_id: addressId, contact_id: contactId };
  if (before) intent.before = before;
  const cached = Boolean(state.conversations[key]);
  setConversation(key, { loadingOlder: Boolean(before), error: null });
  return request(intent).then((event) => {
    if (event.type !== 'conversation') throw new Error('unexpected answer');
    // The contact moved away meanwhile: the old conversation must not come back.
    if (cached && !state.conversations[key]) return;
    // More was there, yet nothing lies before this message: the core has dropped it. The cache
    // starts again from the newest page, or older messages that still exist stay out of reach.
    const entry = state.conversations[key];
    if (before && entry && entry.hasMore && event.messages.length === 0) {
      setConversation(key, { messages: [], hasMore: false });
      return loadConversation(addressId, contactId);
    }
    if (before) addOlderPage(key, before, event);
    else applyEvent(event);
    setConversation(key, { loadingOlder: false });
  }).catch((error) => {
    const code = error && error.code ? error.code : 'internal';
    setConversation(key, { status: 'ready', loadingOlder: false, error: { code, before: before || null } });
  });
}

/* Drops what the core drops: the oldest messages that do not wait to be sent, over either bound. */
function boundedMessages(messages) {
  const encoder = new TextEncoder();
  const sizes = messages.map((message) => encoder.encode(message.text || '').length);
  const keep = new Array(messages.length).fill(true);
  let count = messages.length;
  let bytes = sizes.reduce((total, size) => total + size, 0);
  const evict = (at) => {
    keep[at] = false;
    count -= 1;
    bytes -= sizes[at];
  };
  for (let at = 0; at < messages.length && (count > MAX_PAGE_MESSAGES || bytes > MAX_PAGE_BYTES); at += 1) {
    if (messages[at].state !== 'queued') evict(at);
  }
  // More waiting messages than the core takes: the cache stays bounded all the same.
  for (let at = 0; at < messages.length && (count > MAX_PAGE_MESSAGES || bytes > MAX_PAGE_BYTES); at += 1) {
    if (keep[at]) evict(at);
  }
  return messages.filter((_, at) => keep[at]);
}

function addOlderPage(key, before, event) {
  const entry = state.conversations[key];
  // The cache may have been replaced meanwhile: this page would not reach it.
  if (!entry || entry.messages.length === 0 || entry.messages[0].id !== before) return;
  const known = new Set(entry.messages.map((message) => message.id));
  const older = event.messages.filter((message) => !known.has(message.id));
  setConversation(key, { messages: boundedMessages(older.concat(entry.messages)), hasMore: Boolean(event.has_more) });
}

/* Tells the core, once a message, that the user has seen the conversation up to it. */
export function markRead(addressId, contactId, messageId) {
  const key = addressId + ':' + contactId + ':' + messageId;
  if (reported.has(key)) return;
  if (!post({ cmd: 'conversation_read', address_id: addressId, contact_id: contactId, message_id: messageId })) return;
  reported.add(key);
  if (reported.size > MAX_REPORTED) reported.delete(reported.values().next().value);
}

export function command(intent) {
  return request(intent).then((event) => {
    if (event && typeof event.type === 'string' && event.type !== 'error') {
      applyEvent(event);
    }
    return event;
  });
}

export function applyEvent(event) {
  if (!event || typeof event !== 'object' || typeof event.type !== 'string') return false;
  switch (event.type) {
    case 'addresses': {
      state.addresses = {
        status: 'ready',
        items: Array.isArray(event.addresses) ? event.addresses : [],
        error: null,
        routerMapping: event.router_mapping === true,
      };
      // The inbox of a gone address is stale: nothing of it is kept.
      const kept = {};
      for (const address of state.addresses.items) {
        if (state.requests[address.id]) kept[address.id] = state.requests[address.id];
      }
      state.requests = kept;
      notify();
      return true;
    }
    case 'language':
      // An unknown value leaves the page as it is.
      if (!picked && setStringsLanguage(event.language) === event.language) setUiLanguage(event.language);
      return true;
    case 'contacts': {
      const entry = {
        status: 'ready',
        items: Array.isArray(event.contacts) ? event.contacts : [],
        error: null,
      };
      state.contacts = Object.assign({}, state.contacts, { [event.address_id]: entry });
      notify();
      return true;
    }
    case 'conversation': {
      const key = event.address_id + ':' + event.contact_id;
      const previous = state.conversations[key] || {
        key,
        addressId: event.address_id,
        contactId: event.contact_id,
        status: 'loading',
        messages: [],
        hasMore: false,
        error: null,
      };
      const incoming = Array.isArray(event.messages) ? event.messages : [];
      const cached = previous.messages || [];
      const known = new Set(cached.map((message) => message.id));
      // A newest page that shares nothing with the cache may leave a gap after it: the
      // page then replaces the cache, and older messages are asked for again.
      const joined = incoming.some((message) => known.has(message.id));
      const entry = Object.assign({}, previous, {
        status: 'ready',
        messages: boundedMessages(joined ? mergeMessages(cached, incoming) : incoming),
        // A newest page says nothing about what lies before older pages loaded already.
        hasMore: !joined || cached[0].id === incoming[0].id
          ? Boolean(event.has_more)
          : previous.hasMore,
        error: null,
      });
      state.conversations = Object.assign({}, state.conversations, { [key]: entry });
      notify();
      return true;
    }
    case 'message_state': {
      const key = event.address_id + ':' + event.contact_id;
      const previous = state.conversations[key];
      // An unknown conversation or message is left alone: its page brings the state.
      const at = previous ? previous.messages.findIndex((message) => message.id === event.message_id) : -1;
      if (at < 0) return true;
      const known = previous.messages[at];
      const next = advance(known, Object.assign({}, known, { state: event.state }));
      if (next.state === known.state) return true;
      const messages = previous.messages.slice();
      messages[at] = next;
      setConversation(key, { messages });
      return true;
    }
    case 'rotation_preview': {
      state.rotation = Object.assign({}, state.rotation, {
        preview: {
          addressId: event.address_id,
          groups: Array.isArray(event.groups) ? event.groups : [],
          warnings: Array.isArray(event.warnings) ? event.warnings : [],
        },
        status: 'ready',
        error: null,
      });
      notify();
      return true;
    }
    case 'rotations':
      state.rotations = rotationsOf(event.items);
      notify();
      return true;
    case 'requests': {
      // One answer per address replaces the whole inbox view of it. An answer
      // for an address that is gone is stale: nothing of it is kept.
      const id = event.address_id;
      if (!isId(id) || typeof event.on !== 'boolean') return false;
      const items = state.addresses.status === 'ready' && Array.isArray(state.addresses.items)
        ? state.addresses.items : [];
      if (!items.some((address) => address.id === id)) return true;
      const rows = records(event.rows)
        .filter((row) => typeof row.key === 'string' && REQUEST_KEY.test(row.key))
        .map((row) => ({ key: row.key, first: Number(row.first_ms) }))
        .filter((row) => Number.isFinite(row.first) && row.first >= 0);
      const restart = (Array.isArray(event.may_be_accepted_on_restart)
        ? event.may_be_accepted_on_restart : [])
        .filter((key) => typeof key === 'string' && REQUEST_KEY.test(key));
      state.requests = Object.assign({}, state.requests, {
        [id]: {
          on: event.on,
          rows,
          full: Number(event.full) || 0,
          overflow: Number(event.overflow) || 0,
          accepting: event.accepting === true,
          restart,
        },
      });
      notify();
      return true;
    }
    case 'contact_moved':
      moveContact(event.from_address_id, event.to_address_id, event.contact_id);
      return true;
    case 'contact_followed':
      addFollow(event.address_id, event.contact_id, lookup(FOLLOW_RESULTS, event.result));
      return true;
    case 'share_code':
      state.share = {
        addressId: event.address_id,
        status: 'ready',
        code: event.code,
        error: null,
      };
      notify();
      return true;
    case 'share_picture_saved':
      // Only the waiting screen shows it.
      return true;
    case 'share_imported':
      state.imported = {
        status: 'ready',
        code: event.code,
        fingerprint: event.fingerprint,
        error: null,
      };
      notify();
      return true;
    case 'error':
      // Closing a file dialog is a choice, not a failure.
      if (event.code === 'dialog_cancelled') return true;
      if (state.notice && state.notice.code === 'not_saved') return true;
      state.notice = { code: event.code };
      notify();
      return true;
    default:
      return false;
  }
}

function isId(value) {
  return typeof value === 'string' && WIRE_ID.test(value);
}

function lookup(table, name) {
  return Object.prototype.hasOwnProperty.call(table, name) ? table[name] : null;
}

function records(value) {
  return Array.isArray(value) ? value.filter((item) => item && typeof item === 'object') : [];
}

/* Unix seconds from a number or its decimal text; milliseconds are told by their size. */
function secondsOf(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return null;
  return number > 1e11 ? Math.floor(number / 1000) : number;
}

/* An entry without usable ids is left out: nothing could be asked about it. */
function rotationsOf(items) {
  return records(items)
    .filter((item) => isId(item.rotation_id) && isId(item.address_id))
    .map((item) => ({
      id: item.rotation_id,
      addressId: item.address_id,
      windowEnd: secondsOf(item.window_end),
      sourceDown: lookup(DOWN_STATES, item.source_state),
      groups: records(item.groups).map((group) => ({
        addressId: isId(group.address_id) ? group.address_id : null,
        down: lookup(DOWN_STATES, group.state) !== null,
        contacts: records(group.contacts)
          .filter((contact) => isId(contact.contact_id))
          .map((contact) => ({
            id: contact.contact_id,
            name: typeof contact.name === 'string' ? contact.name : '',
            phase: lookup(PHASES, contact.progress) || 'unknown',
          })),
      })),
    }));
}

function addFollow(addressId, contactId, result) {
  if (!result || !isId(addressId) || !isId(contactId)) return;
  const others = state.follows.filter((item) => item.addressId !== addressId || item.contactId !== contactId);
  state.follows = others.concat({ addressId, contactId, result }).slice(-MAX_FOLLOWS);
  notify();
}

/* The contact keeps its id and its history under the new address. */
function moveContact(from, to, contactId) {
  if (!isId(from) || !isId(to) || !isId(contactId) || from === to) return;
  moveContactRow(from, to, contactId);
  const fromKey = from + ':' + contactId;
  moveConversation(fromKey, to + ':' + contactId, to);
  const params = state.routeParams || {};
  if (state.route === 'conversation' && params.addressId === from && params.contactId === contactId) {
    state.routeParams = { addressId: to, contactId, view: params.view || fromKey, movedFrom: fromKey };
    state.selectedAddressId = to;
  }
  notify();
}

/* Until the core's snapshots arrive, the contact is already listed where it now is. */
function moveContactRow(from, to, contactId) {
  const source = state.contacts[from];
  const found = source ? source.items.find((contact) => contact.id === contactId) : null;
  if (!found) return;
  const rest = source.items.filter((contact) => contact.id !== contactId);
  const next = Object.assign({}, state.contacts, { [from]: Object.assign({}, source, { items: rest }) });
  const target = state.contacts[to] || { status: 'ready', items: [], error: null };
  if (!target.items.some((contact) => contact.id === contactId)) {
    const moved = Object.assign({}, found, { state: 'active' });
    next[to] = Object.assign({}, target, { items: target.items.concat(moved) });
  }
  state.contacts = next;
}

function moveConversation(fromKey, toKey, to) {
  const old = state.conversations[fromKey];
  if (!old) return;
  const there = state.conversations[toKey];
  let entry = Object.assign({}, old, { key: toKey, addressId: to, loadingOlder: false });
  if (there && there.messages.length > 0) {
    const known = new Set(old.messages.map((message) => message.id));
    if (there.messages.some((message) => known.has(message.id))) {
      entry.messages = boundedMessages(mergeMessages(old.messages, there.messages));
      entry.status = 'ready';
    } else {
      entry = there;
    }
  }
  const next = Object.assign({}, state.conversations, { [toKey]: entry });
  delete next[fromKey];
  state.conversations = next;
}

function rebuildIndex(indexOf, list, from) {
  for (let i = from; i < list.length; i += 1) {
    indexOf.set(list[i].id, i);
  }
}

/* A message state never moves backwards: a page can be older than the cache, and after a
   reconnect the peer's Read can arrive before its Received. */
const DELIVERY_RANK = { queued: 1, delivered: 2, read: 3 };

function advance(previous, next) {
  const rank = DELIVERY_RANK[previous.state] || 0;
  // A failure replaces what is still under way, never a proof of arrival.
  const behind = next.state === 'failed'
    ? rank >= DELIVERY_RANK.delivered
    : (DELIVERY_RANK[next.state] || 0) < rank;
  return behind ? Object.assign({}, next, { state: previous.state }) : next;
}

/* `incoming` shares at least one message with `existing`. */
function mergeMessages(existing, incoming) {
  const result = existing.slice();
  const indexOf = new Map();
  for (let i = 0; i < result.length; i += 1) indexOf.set(result[i].id, i);
  const anchor = incoming.findIndex((message) => indexOf.has(message.id));
  const anchorId = incoming[anchor].id;
  const cursor = indexOf.get(anchorId);
  result[cursor] = advance(result[cursor], incoming[anchor]);
  let insertAt = cursor + 1;
  for (let i = anchor + 1; i < incoming.length; i += 1) {
    const message = incoming[i];
    if (indexOf.has(message.id)) {
      const at = indexOf.get(message.id);
      result[at] = advance(result[at], message);
      insertAt = at + 1;
    } else {
      result.splice(insertAt, 0, message);
      rebuildIndex(indexOf, result, insertAt);
      insertAt += 1;
    }
  }
  let insertBefore = indexOf.get(anchorId);
  for (let i = anchor - 1; i >= 0; i -= 1) {
    const message = incoming[i];
    if (indexOf.has(message.id)) {
      const at = indexOf.get(message.id);
      result[at] = advance(result[at], message);
      insertBefore = at;
    } else {
      result.splice(insertBefore, 0, message);
      rebuildIndex(indexOf, result, insertBefore);
    }
  }
  return result;
}
