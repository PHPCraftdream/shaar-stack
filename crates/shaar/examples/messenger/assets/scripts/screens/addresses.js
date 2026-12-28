import { command, getState, setRoute } from '../state.js';
import {
  ADDRESS_STATE_KEYS,
  getLanguage,
  t,
} from '../strings/index.js';
import {
  askDialog,
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  loadingPanel,
  monoText,
  paint,
  peerText,
  screenTitle,
  warningPanel,
} from '../dom.js';
/* The inbox holds at most this many rows; at that count it is full. (#966) */
const REQUEST_ROWS_MAX = 32;
const FINGERPRINT_CHARS = 16;

function formatDate(ms) {
  return new Date(ms).toLocaleString(getLanguage(), { dateStyle: 'medium', timeStyle: 'short' });
}

function codeOf(error) {
  return error && error.code ? error.code : 'internal';
}

function createRequestsSection(addressId) {
  const root = el('section', {
    class: 'requests-section',
    dataset: { card: 'requests:' + addressId },
    'aria-label': t('screen.requests.title'),
  });
  // A section whose address is gone renders nothing and sends nothing.
  let alive = true;
  let busy = null;
  let code = null;
  let retry = null;

  function dispose() {
    alive = false;
    clear(root);
  }

  function finish() {
    busy = null;
    code = null;
    retry = null;
    render();
  }

  function fail(error, again) {
    busy = null;
    code = codeOf(error);
    retry = typeof again === 'function' ? again : null;
    render();
  }

  /* Whether the address still exists, so the section may act at all. */
  function live() {
    if (!alive) return false;
    const addresses = getState().addresses;
    const items = addresses && Array.isArray(addresses.items) ? addresses.items : [];
    return items.some((address) => address.id === addressId);
  }

  function rows() {
    const data = getState().requests[addressId];
    return data && Array.isArray(data.rows) ? data.rows : null;
  }

  function read() {
    if (!live() || busy) return;
    busy = 'refresh';
    render();
    command({ cmd: 'requests_read', address_id: addressId }).then(() => {
      finish();
    }).catch((error) => fail(error, read));
  }

  function runSwitch(on) {
    if (!live() || busy) return;
    busy = 'switch';
    render();
    command({ cmd: 'requests_switch', address_id: addressId, on }).then(finish)
      .catch((error) => fail(error, () => runSwitch(on)));
  }

  function runRefuse(key) {
    if (!live() || busy) return;
    busy = 'refuse:' + key;
    render();
    command({ cmd: 'requests_refuse', address_id: addressId, key }).then(finish)
      .catch((error) => fail(error, () => runRefuse(key)));
  }

  function runAccept(key) {
    if (!live() || busy) return;
    askDialog({
      title: t('requests.accept'),
      body: t('requests.compare'),
      confirmLabel: t('requests.accept'),
      input: {
        label: t('requests.name'),
        value: '',
        maxLength: 64,
        validate: (value) => (value.trim() ? null : t('addresses.rename.empty')),
      },
    }).then((result) => {
      // The answer must still fit: the section and the row have to be there.
      const current = rows() || [];
      if (!live() || !result.confirmed || !current.some((row) => row.key === key)) return;
      const name = result.value.trim();
      if (!name) return;
      busy = 'accept:' + key;
      render();
      command({ cmd: 'requests_accept', address_id: addressId, key, name }).then(() => {
        finish();
      }).catch((error) => fail(error, () => runAccept(key)));
    });
  }

  function renderRow(entry) {
    const key = entry.key;
    const busyHere = busy === 'accept:' + key || busy === 'refuse:' + key;
    const row = el('li', { class: 'request-row', dataset: { key } });
    row.appendChild(el('div', { class: 'request-line' }, [
      el('span', { class: 'field-label', text: t('requests.key') }),
      monoText('p', key.slice(0, FINGERPRINT_CHARS), 'fingerprint request-fingerprint'),
    ]));
    row.appendChild(el('p', {
      class: 'request-first hint-text',
      text: t('requests.first') + ': ' + formatDate(entry.first),
    }));
    // The full key is plain text, folded away by default.
    row.appendChild(el('details', { class: 'request-details' }, [
      el('summary', { text: t('requests.key') }),
      monoText('p', key, 'fingerprint request-key'),
    ]));
    const actions = el('div', { class: 'card-actions' });
    actions.appendChild(button(t('requests.accept'), {
      variant: 'primary',
      icon: 'check',
      focus: 'requests:' + addressId + ':accept:' + key,
      busy: busyHere,
      onClick: () => runAccept(key),
    }));
    actions.appendChild(button(t('requests.refuse'), {
      variant: 'danger',
      icon: 'stop',
      focus: 'requests:' + addressId + ':refuse:' + key,
      busy: busyHere,
      onClick: () => runRefuse(key),
    }));
    row.appendChild(actions);
    return row;
  }

  function render() {
    if (!alive) return;
    paint(root, () => {
      clear(root);
      // A stale section: its address is gone, so nothing of it remains.
      if (!live()) return;
      const data = getState().requests[addressId];
      root.appendChild(el('h3', { class: 'requests-title', text: t('screen.requests.title') }));
      const head = el('div', { class: 'card-actions requests-head' });
      if (data) {
        const switchId = 'requests-switch-' + addressId;
        const box = el('input', {
          id: switchId,
          class: 'checkbox',
          type: 'checkbox',
          checked: data.on === true,
          disabled: Boolean(busy),
          'aria-busy': busy === 'switch' ? 'true' : null,
          'data-focus': 'requests:' + addressId + ':switch',
        });
        box.addEventListener('change', () => runSwitch(Boolean(box.checked)));
        head.appendChild(el('div', { class: 'check-row' }, [
          box,
          el('label', {
            class: 'check-label',
            for: switchId,
            text: t(data.on ? 'requests.action.off' : 'requests.action.on'),
          }),
        ]));
      }
      head.appendChild(button(t('requests.refresh'), {
        variant: 'ghost',
        icon: 'retry',
        focus: 'requests:' + addressId + ':refresh',
        busy: busy === 'refresh',
        onClick: read,
      }));
      root.appendChild(head);
      if (!data) {
        // The first read may fail: it says so instead of loading forever.
        if (code) root.appendChild(errorPanel(code, retry));
        else root.appendChild(loadingPanel(t('common.loading'), 'requests-loading'));
        return;
      }
      // A save not confirmed: the keys may come back as contacts after a restart.
      for (const key of data.restart || []) {
        root.appendChild(warningPanel(t('requests.failed')));
        root.appendChild(monoText('p', key, 'fingerprint request-restart-key'));
      }
      // `accepting` is the core's view; an accept of our own saves meanwhile.
      const saving = data.accepting === true || (busy && busy.startsWith('accept:'));
      if (saving) {
        root.appendChild(el('p', {
          class: 'hint-text requests-saving',
          role: 'status',
          text: t('requests.saving'),
        }));
      }
      // Full is the row count itself; `full` and `overflow` only say that
      // requests were lost before, never that an empty inbox is full. (#966)
      const list = rows() || [];
      if (list.length >= REQUEST_ROWS_MAX) root.appendChild(warningPanel(t('requests.full')));
      if (data.full > 0 || data.overflow > 0) root.appendChild(warningPanel(t('requests.lost')));
      if (code) root.appendChild(errorPanel(code, retry));
      // Said before any refusal, also when the last row goes: refusing blocks nothing.
      root.appendChild(el('p', { class: 'hint-text requests-again', text: t('requests.again') }));
      if (list.length === 0) {
        root.appendChild(emptyPanel(t('requests.empty'), 'requests-empty'));
        return;
      }
      root.appendChild(warningPanel(t('requests.compare')));
      const listNode = el('ul', { class: 'request-list' });
      for (const entry of list) listNode.appendChild(renderRow(entry));
      root.appendChild(listNode);
    });
  }

  read();
  return {
    element: root,
    update() {
      if (alive) render();
    },
    dispose,
  };
}

export function createAddressesScreen() {
  const root = el('section', { class: 'screen screen-addresses' });
  const pending = new Map();
  let creating = null;
  let mapping = null;
  // One inbox per address; a removed address disposes its section.
  const requestSections = new Map();
  function sectionFor(addressId) {
    let section = requestSections.get(addressId);
    if (!section) {
      section = createRequestsSection(addressId);
      requestSections.set(addressId, section);
    }
    return section;
  }
  function pruneSections(items) {
    for (const [addressId, section] of Array.from(requestSections)) {
      if (!items.some((address) => address.id === addressId)) {
        section.dispose();
        requestSections.delete(addressId);
      }
    }
  }

  function setPending(addressId, entry) {
    if (entry) pending.set(addressId, entry);
    else pending.delete(addressId);
  }

  function runAction(addressId, action) {
    const current = pending.get(addressId);
    if (current && current.busy) return;
    setPending(addressId, { busy: true, code: null, retry: null });
    render(getState());
    const intents = {
      start: { cmd: 'address_start', address_id: addressId },
      pause: { cmd: 'address_pause', address_id: addressId },
      resume: { cmd: 'address_resume', address_id: addressId },
      stop: { cmd: 'address_stop', address_id: addressId },
    };
    command(intents[action]).then(() => {
      setPending(addressId, null);
      render(getState());
    }).catch((error) => {
      setPending(addressId, { busy: false, code: codeOf(error), retry: () => runAction(addressId, action) });
      render(getState());
    });
  }

  function runRemove(addressId) {
    const current = pending.get(addressId);
    if (current && current.busy) return;
    setPending(addressId, { busy: true, code: null, retry: null });
    render(getState());
    command({ cmd: 'address_remove', address_id: addressId }).then(() => {
      setPending(addressId, null);
      render(getState());
    }).catch((error) => {
      setPending(addressId, { busy: false, code: codeOf(error), retry: () => runRemove(addressId) });
      render(getState());
    });
  }

  function runRename(addressId, name) {
    const current = pending.get(addressId);
    if (current && current.busy) return;
    setPending(addressId, { busy: true, code: null, retry: null });
    render(getState());
    command({ cmd: 'address_rename', address_id: addressId, name }).then(() => {
      setPending(addressId, null);
      render(getState());
    }).catch((error) => {
      setPending(addressId, { busy: false, code: codeOf(error), retry: () => runRename(addressId, name) });
      render(getState());
    });
  }

  function setRouterMapping(enabled) {
    if (mapping && mapping.busy) {
      render(getState());
      return;
    }
    mapping = { busy: true, code: null, retry: null };
    render(getState());
    command({ cmd: 'router_mapping_set', enabled }).then(() => {
      mapping = null;
      render(getState());
    }).catch((error) => {
      mapping = { busy: false, code: codeOf(error), retry: () => setRouterMapping(enabled) };
      render(getState());
    });
  }

  function renderRouterMapping(on) {
    const box = el('input', {
      id: 'router-mapping',
      class: 'checkbox',
      type: 'checkbox',
      checked: on,
      'aria-describedby': 'router-mapping-hint',
      'aria-busy': mapping && mapping.busy ? 'true' : null,
      'data-focus': 'addresses:router',
    });
    box.addEventListener('change', () => setRouterMapping(Boolean(box.checked)));
    const parts = [
      el('div', { class: 'check-row' }, [
        box,
        el('label', { class: 'check-label', for: 'router-mapping', text: t('addresses.router.label') }),
      ]),
      el('p', { id: 'router-mapping-hint', class: 'hint-text', text: t('addresses.router.hint') }),
    ];
    if (mapping && mapping.code) parts.push(errorPanel(mapping.code, mapping.retry));
    return el('div', { class: 'field' }, parts);
  }

  function askCreate() {
    askDialog({
      title: t('addresses.create.title'),
      confirmLabel: t('addresses.create.confirm'),
      input: {
        label: t('addresses.rename.label'),
        value: '',
        maxLength: 64,
        validate: nameProblem,
      },
    }).then((result) => {
      if (result.confirmed) runCreate(result.value.trim());
    });
  }

  function runCreate(name) {
    if (creating && creating.busy) return;
    creating = { busy: true, code: null, retry: null };
    render(getState());
    command({ cmd: 'address_create', name }).then(() => {
      creating = null;
      render(getState());
    }).catch((error) => {
      // After a timeout the address may exist already: no one-click repeat.
      const code = codeOf(error);
      creating = { busy: false, code, retry: code === 'timeout' ? null : () => runCreate(name) };
      render(getState());
    });
  }

  function nameProblem(value) {
    const trimmed = value.trim();
    if (!trimmed) return t('addresses.rename.empty');
    if (Array.from(trimmed).length > 64) return t('addresses.rename.too_long');
    return null;
  }

  function confirmStop(address) {
    askDialog({
      title: t('addresses.confirm.stop.title'),
      body: t('addresses.confirm.stop.body'),
      confirmLabel: t('addresses.confirm.stop.confirm'),
      danger: true,
    }).then((result) => {
      if (result.confirmed) runAction(address.id, 'stop');
    });
  }

  function confirmRemove(address) {
    askDialog({
      title: t('addresses.confirm.remove.title'),
      body: t('addresses.confirm.remove.body'),
      confirmLabel: t('addresses.confirm.remove.confirm'),
      danger: true,
    }).then((result) => {
      if (result.confirmed) runRemove(address.id);
    });
  }

  function askRename(address) {
    askDialog({
      title: t('addresses.rename.title'),
      confirmLabel: t('common.confirm'),
      input: {
        label: t('addresses.rename.label'),
        value: address.name || '',
        maxLength: 64,
        validate: nameProblem,
      },
    }).then((result) => {
      if (result.confirmed) runRename(address.id, result.value.trim());
    });
  }

  function renderCard(address) {
    const entry = pending.get(address.id) || null;
    const busy = Boolean(entry && entry.busy);
    const card = el('li', {
      class: 'card address-card',
      dataset: { state: address.state || 'unknown', card: 'address:' + address.id },
    });
    card.appendChild(el('div', { class: 'card-heading' }, [
      peerText('h3', address.name || t('common.unknown'), 'card-name'),
      el('span', {
        class: 'badge',
        dataset: { state: address.state || 'unknown' },
        text: t(ADDRESS_STATE_KEYS[address.state] || 'common.unknown'),
      }),
    ]));
    const actions = el('div', { class: 'card-actions' });
    const make = (key, label, iconName, variant, handler) => button(label, {
      variant,
      icon: iconName,
      focus: 'address:' + address.id + ':' + key,
      busy,
      onClick: handler,
    });
    const state = address.state;
    const hintId = 'pause-hint-' + address.id;
    const explained = (node) => {
      node.setAttribute('aria-describedby', hintId);
      return node;
    };
    if (state === 'stopped') {
      actions.appendChild(make('start', t('addresses.action.start'), 'play', 'primary', () => runAction(address.id, 'start')));
    } else if (state === 'waiting') {
      actions.appendChild(make('start', t('addresses.action.start'), 'play', 'primary', () => runAction(address.id, 'start')));
    } else if (state === 'serving') {
      actions.appendChild(explained(make('pause', t('addresses.action.pause'), 'pause', 'secondary', () => runAction(address.id, 'pause'))));
    } else if (state === 'paused') {
      actions.appendChild(explained(make('resume', t('addresses.action.resume'), 'play', 'primary', () => runAction(address.id, 'resume'))));
    }
    if (state === 'serving' || state === 'starting' || state === 'paused' || state === 'waiting') {
      actions.appendChild(make('stop', t('addresses.action.stop'), 'stop', 'danger', () => confirmStop(address)));
    }
    actions.appendChild(make('share', t('addresses.action.share'), 'share', 'secondary', () => setRoute('share', { addressId: address.id })));
    actions.appendChild(make('rename', t('addresses.action.rename'), 'edit', 'ghost', () => askRename(address)));
    if (state === 'stopped' || state === 'waiting') {
      actions.appendChild(make('remove', t('addresses.action.remove'), 'trash', 'danger', () => confirmRemove(address)));
    }
    card.appendChild(actions);
    if (state === 'serving' || state === 'paused') {
      card.appendChild(el('p', { id: hintId, class: 'hint-text pause-hint', text: t('addresses.pause.hint') }));
    }
    if (entry && entry.code) card.appendChild(errorPanel(entry.code, entry.retry));
    card.appendChild(sectionFor(address.id).element);
    return card;
  }

  function render(state) {
    const addresses = state.addresses || { status: 'loading', items: [] };
    paint(root, () => {
      clear(root);
      root.appendChild(screenTitle(t('screen.addresses.title')));
      if (addresses.status === 'loading') {
        root.appendChild(loadingPanel(t('addresses.loading')));
        return;
      }
      if (addresses.status === 'error') {
        const error = addresses.error || {};
        root.appendChild(errorPanel(codeOf(error), error.retry));
        return;
      }
      root.appendChild(el('div', { class: 'card-actions' }, [
        button(t('addresses.create.action'), {
          variant: 'primary',
          icon: 'plus',
          focus: 'addresses:create',
          busy: Boolean(creating && creating.busy),
          onClick: () => askCreate(),
        }),
      ]));
      if (creating && creating.code) root.appendChild(errorPanel(creating.code, creating.retry));
      root.appendChild(renderRouterMapping(addresses.routerMapping === true));
      const items = Array.isArray(addresses.items) ? addresses.items : [];
      // Even with no list left, the inboxes of gone addresses must go too.
      pruneSections(items);
      if (items.length === 0) {
        root.appendChild(emptyPanel(t('addresses.empty')));
        return;
      }
      let serving = 0;
      let paused = 0;
      let stopped = 0;
      for (const address of items) {
        if (address.state === 'serving' || address.state === 'starting') serving += 1;
        else if (address.state === 'paused') paused += 1;
        else stopped += 1;
      }
      root.appendChild(el('p', {
        class: 'summary-line',
        text: t('addresses.summary', { serving, paused, stopped }),
      }));
      const list = el('ul', { class: 'address-list' });
      for (const address of items) {
        list.appendChild(renderCard(address));
        sectionFor(address.id).update(state);
      }
      root.appendChild(list);
    });
  }

  return {
    element: root,
    update(state) {
      render(state);
    },
  };
}
