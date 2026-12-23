import { command, getState, openConversation, setSelectedAddress } from '../state.js';
import { CONTACT_STATE_KEYS, t } from '../strings/index.js';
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
} from '../dom.js';

const UNREAD_SHOWN_MAX = 99;
const PATH_KEYS = {
  direct: 'contacts.path.direct',
  standby: 'contacts.path.standby',
  no_route: 'contacts.path.no_route',
};

export function createContactsScreen() {
  const root = el('section', { class: 'screen screen-contacts' });
  const pending = new Map();

  function codeOf(error) {
    return error && error.code ? error.code : 'internal';
  }

  function runContact(addressId, contactId, action, name) {
    const key = addressId + ':' + contactId;
    const current = pending.get(key);
    if (current && current.busy) return;
    pending.set(key, { busy: true, code: null, retry: null });
    render(getState());
    let intent;
    if (action === 'accept') intent = { cmd: 'contact_accept', address_id: addressId, contact_id: contactId };
    else if (action === 'block') intent = { cmd: 'contact_block', address_id: addressId, contact_id: contactId };
    else if (action === 'remove') intent = { cmd: 'contact_remove', address_id: addressId, contact_id: contactId };
    else intent = { cmd: 'contact_rename', address_id: addressId, contact_id: contactId, name };
    command(intent).then(() => {
      pending.delete(key);
      render(getState());
    }).catch((error) => {
      pending.set(key, { busy: false, code: codeOf(error), retry: () => runContact(addressId, contactId, action, name) });
      render(getState());
    });
  }

  function askRename(addressId, contact) {
    askDialog({
      title: t('contacts.rename.title'),
      confirmLabel: t('common.confirm'),
      input: {
        label: t('contacts.rename.label'),
        value: contact.name || '',
        maxLength: 64,
        validate: (value) => {
          const trimmed = value.trim();
          if (!trimmed) return t('addresses.rename.empty');
          if (Array.from(trimmed).length > 64) return t('addresses.rename.too_long');
          return null;
        },
      },
    }).then((result) => {
      if (result.confirmed) runContact(addressId, contact.id, 'rename', result.value.trim());
    });
  }

  function confirmRemove(addressId, contact) {
    askDialog({
      title: t('contacts.confirm.remove.title'),
      body: t('contacts.confirm.remove.body'),
      confirmLabel: t('contacts.confirm.remove.confirm'),
      danger: true,
    }).then((result) => {
      if (result.confirmed) runContact(addressId, contact.id, 'remove');
    });
  }

  /* The count is seen as a number and read out as a sentence; absent means none. */
  function unreadMark(value) {
    const count = Number(value) || 0;
    if (count <= 0) return null;
    const over = count > UNREAD_SHOWN_MAX;
    return el('span', { class: 'badge badge-neutral unread-badge' }, [
      el('span', { 'aria-hidden': 'true', dir: 'ltr', text: over ? UNREAD_SHOWN_MAX + '+' : String(count) }),
      el('span', {
        class: 'visually-hidden',
        text: over
          ? t('contacts.unread_over', { limit: UNREAD_SHOWN_MAX })
          : t('contacts.unread', { count }),
      }),
    ]);
  }

  /* How a contact dialed now is reached; absent when nothing watches it. */
  function pathMark(path) {
    const key = PATH_KEYS[path];
    if (!key) return null;
    return el('p', { class: 'field-label contact-path', dataset: { path }, text: t(key) });
  }

  function renderCard(addressId, contact) {
    const key = addressId + ':' + contact.id;
    const entry = pending.get(key) || null;
    const busy = Boolean(entry && entry.busy);
    const card = el('li', {
      class: 'card contact-card',
      dataset: { state: contact.state || 'unknown', card: 'contact:' + contact.id },
    });
    card.appendChild(el('div', { class: 'card-heading' }, [
      peerText('h3', contact.name || t('common.unknown'), 'card-name'),
      unreadMark(contact.unread),
      el('span', {
        class: 'badge',
        dataset: { state: contact.state || 'unknown' },
        text: t(CONTACT_STATE_KEYS[contact.state] || 'common.unknown'),
      }),
    ]));
    const reached = pathMark(contact.path);
    if (reached) card.appendChild(reached);
    card.appendChild(el('div', { class: 'contact-fingerprint' }, [
      el('span', { class: 'field-label', text: t('contacts.fingerprint_label') }),
      monoText('p', contact.fingerprint || '', 'fingerprint'),
    ]));
    const actions = el('div', { class: 'card-actions' });
    const make = (action, label, iconName, variant, handler) => button(label, {
      variant,
      icon: iconName,
      focus: 'contact:' + contact.id + ':' + action,
      busy,
      onClick: handler,
    });
    actions.appendChild(make('open', t('contacts.open_conversation'), 'send', 'primary', () => openConversation(addressId, contact.id)));
    if (contact.state === 'pending') {
      actions.appendChild(make('accept', t('contacts.action.accept'), 'check', 'secondary', () => runContact(addressId, contact.id, 'accept')));
      actions.appendChild(make('block', t('contacts.action.block'), 'stop', 'danger', () => runContact(addressId, contact.id, 'block')));
    } else if (contact.state === 'active') {
      actions.appendChild(make('block', t('contacts.action.block'), 'stop', 'danger', () => runContact(addressId, contact.id, 'block')));
    } else if (contact.state === 'blocked') {
      actions.appendChild(make('unblock', t('contacts.action.unblock'), 'check', 'secondary', () => runContact(addressId, contact.id, 'accept')));
    }
    actions.appendChild(make('rename', t('contacts.action.rename'), 'edit', 'ghost', () => askRename(addressId, contact)));
    if (contact.state !== 'redirecting') {
      actions.appendChild(make('remove', t('contacts.action.remove'), 'trash', 'danger', () => confirmRemove(addressId, contact)));
    }
    card.appendChild(actions);
    if (entry && entry.code) card.appendChild(errorPanel(entry.code, entry.retry));
    return card;
  }

  function render(state) {
    const addresses = state.addresses || { status: 'loading', items: [] };
    const items = Array.isArray(addresses.items) ? addresses.items : [];
    const addressId = items.some((item) => item.id === state.selectedAddressId)
      ? state.selectedAddressId
      : (items.length ? items[0].id : null);
    paint(root, () => {
      clear(root);
      root.appendChild(screenTitle(t('screen.contacts.title')));
      if (addresses.status === 'loading') {
        root.appendChild(loadingPanel(t('addresses.loading')));
        return;
      }
      if (addresses.status === 'error') {
        const error = addresses.error || {};
        root.appendChild(errorPanel(codeOf(error), error.retry));
        return;
      }
      if (items.length === 0 || !addressId) {
        root.appendChild(emptyPanel(t('contacts.no_addresses')));
        return;
      }
      const select = el('select', {
        id: 'contacts-address',
        class: 'select-input',
        'data-focus': 'contacts:address',
        onChange: (event) => setSelectedAddress(event.target.value),
      });
      for (const address of items) {
        select.appendChild(el('option', { value: address.id, dir: 'auto', text: address.name || t('common.unknown') }));
      }
      select.value = addressId;
      root.appendChild(el('div', { class: 'field' }, [
        el('label', { class: 'field-label', for: 'contacts-address', text: t('contacts.address_label') }),
        select,
      ]));
      const entry = state.contacts ? state.contacts[addressId] : null;
      if (!entry || entry.status === 'loading') {
        root.appendChild(loadingPanel(t('contacts.loading')));
        return;
      }
      if (entry.status === 'error') {
        const error = entry.error || {};
        root.appendChild(errorPanel(codeOf(error), error.retry));
        return;
      }
      const contacts = Array.isArray(entry.items) ? entry.items : [];
      if (contacts.length === 0) {
        root.appendChild(emptyPanel(t('contacts.empty')));
        return;
      }
      const list = el('ul', { class: 'contact-list' });
      for (const contact of contacts) list.appendChild(renderCard(addressId, contact));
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
