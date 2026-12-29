import { command, getState, loadConversation, markRead, setRoute } from '../state.js';
import { DIRECTION_KEYS, MESSAGE_STATE_KEYS, t } from '../strings/index.js';
import {
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  loadingPanel,
  paint,
  peerText,
  screenTitle,
  setButtonLabel,
  uniqueId,
} from '../dom.js';

const MESSAGE_MAX_BYTES = 8192;
/* The least height of the newest message's end that counts as visible. */
const SEEN_MIN_PX = 16;
/* How long the log stays busy after a page was put in, for a screen reader to see it. */
const BUSY_SETTLE_MS = 100;
const LINK_KEYS = {
  direct: 'chat.path.direct',
  standby: 'chat.path.standby',
  open: 'chat.path.open',
};

/* 16 random bytes as hexadecimal digits: the id under which the core knows the message. */
function newMessageId() {
  const bytes = window.crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function createConversationScreen() {
  const root = el('section', { class: 'screen screen-conversation' });
  const encoder = typeof TextEncoder === 'function' ? new TextEncoder() : null;
  let currentKey = null;
  let lastLanguage = null;
  let draft = '';
  // Changes with another conversation, not when this one moves to another address.
  let talk = 0;
  let sending = false;
  let attempt = null;
  let sendError = null;
  let scroller = null;
  let statePanel = null;
  let olderBar = null;
  let linkPanel = null;
  let linkShown = '';
  let starting = false;
  let startError = null;
  let list = null;
  let titleNode = null;
  let textarea = null;
  let counterNode = null;
  let statusNode = null;
  let sendButton = null;
  let lastMessages = null;
  let lastContactName = null;
  let shown = new Map();
  let readCheck = 0;
  let settleTimer = 0;

  /* The log is busy while a whole page is under way or being put in. */
  function holdBusy(busy) {
    if (busy) {
      window.clearTimeout(settleTimer);
      settleTimer = 0;
      list.setAttribute('aria-busy', 'true');
    } else if (list.getAttribute('aria-busy') && !settleTimer) {
      settleTimer = window.setTimeout(() => {
        settleTimer = 0;
        if (list) list.removeAttribute('aria-busy');
      }, BUSY_SETTLE_MS);
    }
  }

  /* A shown, focused window whose message list and viewport hold the newest message's end. */
  function newestIsSeen() {
    const node = list ? list.lastElementChild : null;
    if (!node || !node.isConnected) return false;
    if (document.visibilityState !== 'visible' || !document.hasFocus()) return false;
    const view = scroller.getBoundingClientRect();
    const end = node.getBoundingClientRect().bottom;
    return end <= Math.min(view.bottom, window.innerHeight) + 1
      && end - Math.max(view.top, 0) >= SEEN_MIN_PX;
  }

  function reportRead() {
    readCheck = 0;
    if (!currentKey || !lastMessages || lastMessages.length === 0 || !newestIsSeen()) return;
    const params = getState().routeParams || {};
    markRead(params.addressId, params.contactId, lastMessages[lastMessages.length - 1].id);
  }

  /* One check a frame, after the layout and the scroll positions of this turn have settled. */
  function scheduleReadCheck() {
    if (!readCheck) readCheck = window.requestAnimationFrame(reportRead);
  }

  // What can bring the newest message into sight: a scroll of any box (hence the capture),
  // the window coming to the front, a new size.
  const sightings = [[window, 'scroll'], [window, 'focus'], [window, 'resize'], [document, 'visibilitychange']];
  for (const [target, type] of sightings) target.addEventListener(type, scheduleReadCheck, true);

  function utf8Bytes(text) {
    if (encoder) return encoder.encode(text).length;
    let total = 0;
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code < 0x80) total += 1;
      else if (code < 0x800) total += 2;
      else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
        total += 4;
        i += 1;
      } else total += 3;
    }
    return total;
  }

  function contactOf(state, addressId) {
    const entry = state.contacts ? state.contacts[addressId] : null;
    const items = entry && Array.isArray(entry.items) ? entry.items : [];
    const contactId = state.routeParams ? state.routeParams.contactId : null;
    return items.find((contact) => contact.id === contactId) || null;
  }

  function contactNameOf(state, addressId) {
    const found = contactOf(state, addressId);
    return found && found.name ? found.name : t('conversation.contact_unknown');
  }

  function startAddress(addressId) {
    if (starting) return;
    const talkAtStart = talk;
    const done = (error) => {
      if (talk !== talkAtStart) return;
      starting = false;
      startError = error;
      updateLink(getState());
    };
    starting = true;
    startError = null;
    updateLink(getState());
    command({ cmd: 'address_start', address_id: addressId })
      .then(() => done(null))
      .catch((error) => done({ addressId, code: error && error.code ? error.code : 'internal' }));
  }

  /* What the chat runs over, or why nothing is sent; empty while that is not known. */
  function linkLines(contact, address) {
    if (!contact || !address) return [];
    if (contact.state === 'pending') return ['chat.not_accepted'];
    if (contact.state === 'blocked') return ['chat.blocked'];
    if (contact.state === 'retired') return ['chat.retired'];
    if (LINK_KEYS[contact.path]) {
      return [LINK_KEYS[contact.path], address.state === 'serving' ? 'chat.may_pause' : null,
        address.state === 'paused' ? 'chat.paused_open' : null].filter(Boolean);
    }
    if (['stopped', 'stopping', 'waiting'].includes(address.state)) return ['chat.not_started'];
    if (address.state === 'starting') return ['chat.starting'];
    if (address.state === 'paused') return ['chat.not_connected', 'chat.paused_closed'];
    return ['chat.not_connected', 'chat.both_add'];
  }

  function updateLink(state) {
    if (!linkPanel) return;
    const params = state.routeParams || {};
    const addressId = params.addressId;
    const items = state.addresses && Array.isArray(state.addresses.items) ? state.addresses.items : [];
    const address = items.find((item) => item.id === addressId) || null;
    const lines = linkLines(contactOf(state, addressId), address);
    const offered = lines[0] === 'chat.not_started' && address.state !== 'stopping';
    const failed = offered && startError && startError.addressId === addressId ? startError.code : null;
    // Rebuilt only on a change, so that a screen reader is not told the same again.
    const next = [state.language, lines.join(), offered, offered && starting, failed].join('|');
    if (next === linkShown) return;
    linkShown = next;
    paint(root, () => {
      clear(linkPanel);
      linkPanel.hidden = lines.length === 0;
      for (const key of lines) linkPanel.appendChild(el('p', { class: 'hint-text', text: t(key) }));
      if (offered) {
        linkPanel.appendChild(button(t('addresses.action.start'), {
          variant: 'primary',
          icon: 'play',
          focus: 'conv:start',
          busy: starting,
          onClick: () => startAddress(addressId),
        }));
      }
      if (failed) linkPanel.appendChild(errorPanel(failed, () => startAddress(addressId)));
    });
  }

  function onDraftInput(event) {
    draft = event.target.value;
    if (sendError && sendError.text) sendError = null;
    refreshComposer();
  }

  function onComposerKeydown(event) {
    if (event.key === 'Enter' && !event.shiftKey) {
      if (event.isComposing) return;
      event.preventDefault();
      sendMessage();
    }
  }

  function refreshComposer() {
    if (!textarea || !sendButton || !counterNode || !statusNode) return;
    const used = utf8Bytes(draft);
    const over = used > MESSAGE_MAX_BYTES;
    counterNode.textContent = t(over ? 'conversation.counter_over' : 'conversation.counter', {
      used,
      limit: MESSAGE_MAX_BYTES,
    });
    counterNode.classList.toggle('over-limit', over);
    counterNode.setAttribute('aria-live', over ? 'polite' : 'off');
    const blocked = sending || used === 0 || over;
    if (blocked) sendButton.setAttribute('aria-disabled', 'true');
    else sendButton.removeAttribute('aria-disabled');
    if (sending) {
      sendButton.setAttribute('aria-busy', 'true');
      setButtonLabel(sendButton, t('conversation.sending'));
    } else {
      sendButton.removeAttribute('aria-busy');
      setButtonLabel(sendButton, t('conversation.send'));
    }
    // Retry removes its own button: the focus goes to the message box.
    const held = statusNode.contains(document.activeElement);
    clear(statusNode);
    if (held && textarea) textarea.focus();
    if (!sendError) return;
    if (sendError.text) {
      statusNode.appendChild(el('div', { class: 'panel panel-error', role: 'alert' }, [
        el('p', { class: 'panel-text error-text', text: sendError.text }),
      ]));
    } else {
      statusNode.appendChild(errorPanel(sendError.code, () => sendMessage(true)));
    }
  }

  function sendMessage(retrying = false) {
    if (sending) return;
    const state = getState();
    const params = state.routeParams || {};
    const addressId = params.addressId;
    const contactId = params.contactId;
    if (!addressId || !contactId) return;
    const talkAtSend = talk;
    const text = retrying ? (attempt ? attempt.text : null) : draft;
    if (text === null) return;
    const used = utf8Bytes(text);
    if (used === 0) {
      sendError = { text: t('conversation.empty_draft') };
      refreshComposer();
      return;
    }
    if (used > MESSAGE_MAX_BYTES) {
      sendError = { text: t('conversation.too_long', { limit: MESSAGE_MAX_BYTES }) };
      refreshComposer();
      return;
    }
    sending = true;
    sendError = null;
    refreshComposer();
    // The same text keeps its id until the core has answered: a repeat is not a second message.
    if (!attempt || attempt.text !== text) attempt = { text, id: newMessageId() };
    command({
      cmd: 'send_text',
      address_id: addressId,
      contact_id: contactId,
      message_id: attempt.id,
      text,
    }).then(() => {
      if (talk !== talkAtSend) return;
      sending = false;
      attempt = null;
      if (draft === text && textarea) {
        draft = '';
        textarea.value = '';
      }
      sendError = null;
      refreshComposer();
    }).catch((error) => {
      if (talk !== talkAtSend) return;
      sending = false;
      sendError = { code: error && error.code ? error.code : 'internal' };
      refreshComposer();
    });
  }

  function stateText(message) {
    return t(MESSAGE_STATE_KEYS[message.state] || 'common.unknown');
  }

  function renderMessage(message) {
    const outgoing = message.direction === 'outgoing';
    const item = el('li', {
      class: 'message ' + (outgoing ? 'message-outgoing' : 'message-incoming'),
      dataset: { state: message.state || 'unknown' },
    });
    const head = el('div', { class: 'message-head' });
    if (outgoing) head.appendChild(el('span', { class: 'message-author', text: t('conversation.you') }));
    else head.appendChild(peerText('span', lastContactName || t('conversation.contact_unknown'), 'message-author'));
    head.appendChild(el('span', {
      class: 'message-state',
      dataset: { state: message.state || 'unknown' },
      text: stateText(message),
    }));
    item.appendChild(head);
    item.appendChild(el('p', { class: 'bubble', dir: 'auto', text: message.text }));
    item.appendChild(el('span', {
      class: 'visually-hidden',
      text: t(DIRECTION_KEYS[message.direction] || 'common.unknown'),
    }));
    return item;
  }

  /* Changes a shown message in place: a new node would be read again as a whole. */
  function refreshMessage(known, message) {
    const state = message.state || 'unknown';
    if (known.state !== message.state) {
      const label = known.node.querySelector('.message-state');
      known.node.dataset.state = state;
      label.dataset.state = state;
      label.textContent = stateText(message);
    }
    if (known.name !== lastContactName && message.direction !== 'outgoing') {
      known.node.querySelector('.message-author').textContent =
        lastContactName || t('conversation.contact_unknown');
    }
  }

  function updateMessages(messages) {
    if (!scroller || !list) return;
    const fromBottom = scroller.scrollHeight - scroller.scrollTop;
    const nearBottom = fromBottom - scroller.clientHeight <= 32;
    const previousTop = scroller.scrollTop;
    const first = list.firstChild;
    // Keep the first visible message that survives this update fixed in the viewport.
    let anchor = null;
    if (!nearBottom) {
      // `offsetTop` counts from the same ancestor for both, unless the scroller is that ancestor.
      const inside = first && first.offsetParent === scroller;
      const viewTop = previousTop + (inside ? 0 : scroller.offsetTop || 0);
      for (const message of messages) {
        const known = shown.get(message.id);
        if (!known) continue;
        const top = known.node.offsetTop;
        const height = known.node.offsetHeight;
        if (height > 0 && top < viewTop + scroller.clientHeight && top + height > viewTop) {
          anchor = { node: known.node, top };
          break;
        }
      }
    }
    // A shown message keeps its node, so a screen reader announces only new ones.
    const whole = !first && messages.length > 1;
    if (whole) holdBusy(true);
    const next = new Map();
    let place = list.firstChild;
    for (const message of messages) {
      const known = shown.get(message.id);
      if (known) refreshMessage(known, message);
      const node = known ? known.node : renderMessage(message);
      next.set(message.id, { node, state: message.state, name: lastContactName });
      if (node === place) {
        place = place.nextSibling;
      } else {
        list.insertBefore(node, place);
      }
    }
    while (place) {
      const rest = place.nextSibling;
      list.removeChild(place);
      place = rest;
    }
    shown = next;
    if (whole) holdBusy(false);
    if (nearBottom) scroller.scrollTop = scroller.scrollHeight;
    else if (anchor) scroller.scrollTop = previousTop + anchor.node.offsetTop - anchor.top;
    else if (first && list.firstChild !== first) scroller.scrollTop = scroller.scrollHeight - fromBottom;
    else scroller.scrollTop = previousTop;
  }

  function buildShell() {
    window.clearTimeout(settleTimer);
    settleTimer = 0;
    clear(root);
    list = null;
    textarea = null;
    counterNode = null;
    statusNode = null;
    sendButton = null;
    lastMessages = null;
    lastContactName = null;
    shown = new Map();
    root.appendChild(el('div', { class: 'screen-header' }, [
      button(t('conversation.back'), {
        variant: 'ghost',
        icon: 'back',
        focus: 'conv:back',
        onClick: () => setRoute('contacts', {}),
      }),
    ]));
    titleNode = screenTitle(t('conversation.contact_unknown'));
    titleNode.setAttribute('dir', 'auto');
    root.appendChild(titleNode);
    scroller = el('div', { class: 'conversation-body' });
    olderBar = el('div', { class: 'older-bar', hidden: true });
    statePanel = el('div', { class: 'conversation-state' });
    list = el('ol', {
      class: 'messages',
      role: 'log',
      'aria-live': 'polite',
      'aria-relevant': 'additions',
      'aria-label': t('conversation.messages_label'),
    });
    scroller.appendChild(olderBar);
    scroller.appendChild(statePanel);
    scroller.appendChild(list);
    root.appendChild(scroller);
    linkPanel = el('div', { class: 'conversation-link', role: 'status', hidden: true });
    linkShown = '';
    root.appendChild(linkPanel);
    statusNode = el('div', { class: 'composer-status' });
    root.appendChild(statusNode);
    const textareaId = uniqueId('composer');
    const hintId = uniqueId('composer-hint');
    const counterId = uniqueId('composer-counter');
    const hint = el('p', { id: hintId, class: 'hint-text', text: t('conversation.composer_hint') });
    textarea = el('textarea', {
      id: textareaId,
      class: 'composer-input text-area',
      rows: 2,
      dir: 'auto',
      'aria-describedby': hintId + ' ' + counterId,
      'data-focus': 'conv:composer',
      onInput: onDraftInput,
      onKeydown: onComposerKeydown,
    });
    textarea.value = draft;
    counterNode = el('span', { id: counterId, class: 'composer-counter' });
    sendButton = button(t('conversation.send'), {
      variant: 'primary',
      icon: 'send',
      focus: 'conv:send',
      onClick: () => sendMessage(),
    });
    root.appendChild(el('div', { class: 'composer' }, [
      el('label', { class: 'field-label', for: textareaId, text: t('conversation.composer_label') }),
      textarea,
      el('div', { class: 'composer-row' }, [counterNode, sendButton]),
      hint,
    ]));
    refreshComposer();
  }

  function refresh(state) {
    const params = state.routeParams || {};
    const addressId = params.addressId || '';
    const contactId = params.contactId || '';
    const key = addressId + ':' + contactId;
    const slice = (state.conversations && state.conversations[key]) || {
      key,
      addressId,
      contactId,
      status: 'loading',
      messages: [],
      hasMore: false,
    };
    const name = contactNameOf(state, addressId);
    if (titleNode && titleNode.textContent !== name) titleNode.textContent = name;
    if (name !== lastContactName) {
      lastContactName = name;
      lastMessages = null;
    }
    const messages = Array.isArray(slice.messages) ? slice.messages : [];
    // The older and retry buttons are rebuilt here: `paint` keeps the focus on the screen.
    paint(root, () => {
      if (olderBar) {
        const more = Boolean(slice.hasMore);
        olderBar.hidden = !more;
        clear(olderBar);
        if (more) {
          olderBar.appendChild(button(t('conversation.older'), {
            variant: 'ghost',
            focus: 'conv:older',
            busy: Boolean(slice.loadingOlder),
            onClick: () => loadConversation(addressId, contactId, slice.messages[0].id),
          }));
        }
      }
      if (statePanel) {
        clear(statePanel);
        if (slice.error) {
          const before = slice.error.before;
          statePanel.appendChild(errorPanel(slice.error.code, () => loadConversation(addressId, contactId, before)));
        } else if (slice.status === 'loading' && messages.length === 0) {
          statePanel.appendChild(loadingPanel(t('conversation.loading')));
        } else if (messages.length === 0) {
          statePanel.appendChild(emptyPanel(t('conversation.empty')));
        }
      }
    });
    updateLink(state);
    const loading = Boolean(slice.loadingOlder) || (slice.status === 'loading' && messages.length === 0);
    // Set before the insertion, and left a moment after it.
    if (list && loading) holdBusy(true);
    if (messages !== lastMessages) {
      lastMessages = messages;
      updateMessages(messages);
    }
    if (list && !loading) holdBusy(false);
    scheduleReadCheck();
  }

  return {
    element: root,
    update(state) {
      const params = state.routeParams || {};
      const addressId = params.addressId || '';
      const contactId = params.contactId || '';
      if (!addressId || !contactId) {
        currentKey = null;
        clear(root);
        root.appendChild(screenTitle(t('screen.conversation.title')));
        root.appendChild(emptyPanel(t('conversation.no_contact')));
        return;
      }
      const key = addressId + ':' + contactId;
      let load = false;
      if (key !== currentKey) {
        const moved = currentKey !== null && params.movedFrom === currentKey;
        currentKey = key;
        if (!moved) {
          talk += 1;
          lastLanguage = null;
          draft = '';
          sending = false;
          attempt = null;
          sendError = null;
          starting = false;
          startError = null;
        }
        load = true;
      }
      if (state.language !== lastLanguage || !list) {
        lastLanguage = state.language;
        buildShell();
      }
      refresh(state);
      // Last: the answer and the busy state come back through this very function.
      if (load) loadConversation(addressId, contactId, null);
    },
    dispose() {
      for (const [target, type] of sightings) target.removeEventListener(type, scheduleReadCheck, true);
      window.cancelAnimationFrame(readCheck);
      window.clearTimeout(settleTimer);
    },
  };
}
