/* What became of each started address change, and the notices of the contacts who
   changed theirs. */
import { command, dismissFollow, getState, rotationIntent } from '../state.js';
import {
  FOLLOW_KEYS,
  ROTATION_ACTION_KEYS,
  ROTATION_PHASE_KEYS,
  getLanguage,
  t,
} from '../strings/index.js';
import { askDialog, button, clear, el, errorPanel, isolate, warningPanel } from '../dom.js';

const WAITING = new Set(['preparing', 'offered']);
const NOT_MOVED = new Set(['preparing', 'offered', 'window_closed']);
/* Only a contact who moved loses nothing by leaving the old address: no confirmation. */
const ACTIONS = {
  preparing: ['cancel', 'retire'],
  offered: ['cancel', 'retire'],
  window_closed: ['again', 'retire'],
  moved: ['retire'],
  // A contact that had moved is not let back: the old address has nothing to give it.
  retired: ['let_back'],
};

function formatDate(seconds) {
  return new Date(seconds * 1000).toLocaleString(getLanguage(), { dateStyle: 'medium', timeStyle: 'short' });
}

function addressName(state, addressId) {
  const items = state.addresses && Array.isArray(state.addresses.items) ? state.addresses.items : [];
  const found = items.find((address) => address.id === addressId);
  return found && found.name ? found.name : t('common.unknown');
}

function findContact(state, rotationId, contactId) {
  const rotation = state.rotations.find((item) => item.id === rotationId);
  if (!rotation) return null;
  for (const group of rotation.groups) {
    const found = group.contacts.find((contact) => contact.id === contactId);
    if (found) return found;
  }
  return null;
}

/* `redraw` repaints the screen; `startAgain` preselects a contact for a new change. */
export function createProgress(redraw, startAgain) {
  const pending = new Map();

  function intentOf(rotationId, contactId, action) {
    if (action === 'cancel') return rotationIntent.cancel(rotationId, [contactId]);
    if (action === 'retire') return rotationIntent.retire(rotationId, contactId);
    // The cut is lifted on the address it was made on: the one the change left.
    const rotation = getState().rotations.find((item) => item.id === rotationId);
    return rotationIntent.letBack(rotation.addressId, contactId);
  }

  function run(rotationId, contactId, action) {
    const key = rotationId + ':' + contactId;
    const current = pending.get(key);
    if (current && current.busy) return;
    pending.set(key, { busy: true, code: null });
    redraw();
    command(intentOf(rotationId, contactId, action)).then(() => {
      pending.delete(key);
      redraw();
    }).catch((error) => {
      pending.set(key, { busy: false, code: error && error.code ? error.code : 'internal' });
      redraw();
    });
  }

  function retire(rotationId, contact) {
    if (contact.phase === 'moved') {
      run(rotationId, contact.id, 'retire');
      return;
    }
    const name = isolate(contact.name || t('common.unknown'));
    askDialog({
      title: t('rotation.retire.title', { name }),
      body: t('rotation.retire.body', { name }),
      confirmLabel: t('rotation.action.retire'),
      danger: true,
    }).then((result) => {
      if (!result.confirmed) return;
      // The dialog may have been open while the change went on.
      const now = findContact(getState(), rotationId, contact.id);
      if (now && (ACTIONS[now.phase] || []).indexOf('retire') !== -1) run(rotationId, contact.id, 'retire');
    });
  }

  function renderContact(rotation, contact) {
    const key = rotation.id + ':' + contact.id;
    const entry = pending.get(key) || null;
    const name = isolate(contact.name || t('common.unknown'));
    // A paused or stopped old address must not be said to work.
    const sentence = contact.phase === 'offered' && rotation.sourceDown
      ? t('rotation.progress.offered_held', { name })
      : t(ROTATION_PHASE_KEYS[contact.phase], { name });
    const row = el('li', { class: 'field', 'data-card': 'rotation:' + key }, [
      el('p', { class: 'panel-text', text: sentence }),
    ]);
    const actions = el('div', { class: 'card-actions' });
    for (const action of ACTIONS[contact.phase] || []) {
      const label = t(ROTATION_ACTION_KEYS[action]);
      const node = button(label, {
        variant: action === 'retire' ? 'danger' : 'secondary',
        focus: 'rotation:' + action + ':' + key,
        busy: Boolean(entry && entry.busy),
        onClick: () => {
          if (action === 'again') startAgain(rotation.addressId, contact.id);
          else if (action === 'retire') retire(rotation.id, contact);
          else run(rotation.id, contact.id, action);
        },
      });
      node.setAttribute('aria-label', t('rotation.action_for', { action: label, name }));
      actions.appendChild(node);
    }
    if (actions.firstChild) row.appendChild(actions);
    if (entry && entry.code) row.appendChild(errorPanel(entry.code));
    return row;
  }

  function renderGroup(state, rotation, group) {
    const node = el('li', { class: 'preview-group' });
    if (group.addressId) {
      const name = isolate(addressName(state, group.addressId));
      node.appendChild(el('p', { class: 'field-label', text: t('rotation.progress.group', { name }) }));
    }
    if (group.contacts.length > 1) node.appendChild(warningPanel(t('rotation.progress.shared')));
    if (group.down) {
      if (group.contacts.some((contact) => contact.phase === 'moved')) {
        node.appendChild(warningPanel(t('rotation.note.target_down')));
      }
      if (group.contacts.some((contact) => WAITING.has(contact.phase))) {
        node.appendChild(warningPanel(t('rotation.note.target_waits')));
      }
    }
    node.appendChild(el('ul', { class: 'check-list' },
      group.contacts.map((contact) => renderContact(rotation, contact))));
    return node;
  }

  function renderRotation(state, rotation) {
    const contacts = rotation.groups.flatMap((group) => group.contacts);
    const waiting = contacts.filter((contact) => WAITING.has(contact.phase)).length;
    const unmoved = contacts.filter((contact) => NOT_MOVED.has(contact.phase)).length;
    const name = isolate(addressName(state, rotation.addressId));
    const card = el('li', { class: 'card rotation-card' }, [
      el('h4', { class: 'card-title', text: t('rotation.progress.from', { name }) }),
    ]);
    if (!rotation.sourceDown) card.appendChild(el('p', { class: 'hint-text', text: t('rotation.old_key_note') }));
    if (waiting > 0 && rotation.windowEnd) {
      const date = formatDate(rotation.windowEnd);
      card.appendChild(el('p', { class: 'hint-text', text: t('rotation.progress.until', { date }) }));
    }
    if (rotation.sourceDown === 'paused' && waiting > 0) {
      card.appendChild(warningPanel(t('rotation.note.source_paused')));
    } else if (rotation.sourceDown === 'stopped' && unmoved > 0) {
      card.appendChild(warningPanel(t('rotation.note.source_stopped', { count: unmoved })));
    }
    card.appendChild(el('ul', { class: 'preview-groups' },
      rotation.groups.map((group) => renderGroup(state, rotation, group))));
    return card;
  }

  return {
    /* Null while no change has been started. */
    render(state) {
      if (state.rotations.length === 0) return null;
      const titleId = 'rotation-progress-title';
      return el('section', { class: 'field rotation-progress', 'aria-labelledby': titleId }, [
        el('h3', { id: titleId, class: 'fieldset-legend', text: t('rotation.progress_title') }),
        el('ul', { class: 'contact-list' }, state.rotations.map((rotation) => renderRotation(state, rotation))),
      ]);
    },
  };
}

const drawn = new WeakMap();

function followText(state, follow) {
  const entry = state.contacts[follow.addressId];
  const found = entry && entry.items.find((contact) => contact.id === follow.contactId);
  const name = isolate(found && found.name ? found.name : t('conversation.contact_unknown'));
  return t(FOLLOW_KEYS[follow.result], { name });
}

/* Redraws only when a notice changed, so that nothing is announced twice. */
export function renderFollows(host, state) {
  const texts = state.follows.map((follow) => followText(state, follow));
  const signature = [state.language].concat(
    state.follows.map((follow, at) => follow.addressId + ':' + follow.contactId + ':' + texts[at]),
  ).join('\n');
  if (drawn.get(host) === signature) return false;
  drawn.set(host, signature);
  clear(host);
  state.follows.forEach((follow, at) => {
    const dismiss = button(t('common.dismiss'), {
      variant: 'ghost',
      focus: 'follow:' + follow.addressId + ':' + follow.contactId,
      onClick: () => dismissFollow(follow),
    });
    host.appendChild(el('div', { class: 'notice' }, [el('p', { class: 'panel-text', text: texts[at] }), dismiss]));
  });
  return true;
}
