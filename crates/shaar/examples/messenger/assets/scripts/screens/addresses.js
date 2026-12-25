import { command, getState, setRoute } from '../state.js';
import { ADDRESS_STATE_KEYS, t } from '../strings/index.js';
import {
  askDialog,
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  loadingPanel,
  paint,
  peerText,
  screenTitle,
} from '../dom.js';

export function createAddressesScreen() {
  const root = el('section', { class: 'screen screen-addresses' });
  const pending = new Map();
  let creating = null;
  let mapping = null;

  function codeOf(error) {
    return error && error.code ? error.code : 'internal';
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
      for (const address of items) list.appendChild(renderCard(address));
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
