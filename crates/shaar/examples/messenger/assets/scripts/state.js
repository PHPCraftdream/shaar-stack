import { post, request } from './bridge.js';

const listeners = new Set();
/* The messages already reported as seen, oldest first. */
const MAX_REPORTED = 4096;
const reported = new Set();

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

export function dismissNotice() {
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
  setConversation(key, { loadingOlder: Boolean(before), error: null });
  return request(intent).then((event) => {
    if (event.type !== 'conversation') throw new Error('unexpected answer');
    if (before) addOlderPage(key, before, event);
    else applyEvent(event);
    setConversation(key, { loadingOlder: false });
  }).catch((error) => {
    const code = error && error.code ? error.code : 'internal';
    setConversation(key, { status: 'ready', loadingOlder: false, error: { code, before: before || null } });
  });
}

function addOlderPage(key, before, event) {
  const entry = state.conversations[key];
  // The cache may have been replaced meanwhile: this page would not reach it.
  if (!entry || entry.messages.length === 0 || entry.messages[0].id !== before) return;
  const known = new Set(entry.messages.map((message) => message.id));
  const older = event.messages.filter((message) => !known.has(message.id));
  setConversation(key, { messages: older.concat(entry.messages), hasMore: Boolean(event.has_more) });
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
      };
      notify();
      return true;
    }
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
        messages: joined ? mergeMessages(cached, incoming) : incoming,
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
    case 'share_code':
      state.share = {
        addressId: event.address_id,
        status: 'ready',
        code: event.code,
        error: null,
      };
      notify();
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
      state.notice = { code: event.code };
      notify();
      return true;
    default:
      return false;
  }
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
