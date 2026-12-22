import {
  KEPT_OUT_CODE,
  NO_ROOM_CODE,
  applyEvent,
  command,
  getState,
  rotationIntent,
  setRotation,
  setRotationStart,
  setSelectedAddress,
} from '../state.js';
import { request } from '../bridge.js';
import { CONTACT_STATE_KEYS, TARGET_KEYS, WARNING_KEYS, t } from '../strings/index.js';
import {
  announce,
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  isolate,
  loadingPanel,
  paint,
  peerText,
  screenTitle,
  uniqueId,
} from '../dom.js';
import { createProgress } from './rotation_progress.js';

const MAX_ROTATION_CONTACTS = 64;
const MAX_ROTATION_GROUPS = 32;

const MODE_LABEL_KEYS = {
  per_contact: 'rotation.mode.per_contact',
  one_new_key: 'rotation.mode.one_new_key',
  partition: 'rotation.mode.partition',
};

const MODE_HINT_KEYS = {
  per_contact: 'rotation.mode_hint.per_contact',
  one_new_key: 'rotation.mode_hint.one_new_key',
  partition: 'rotation.mode_hint.partition',
};

function defaultRotation(addressId) {
  return {
    addressId,
    chosen: [],
    mode: 'per_contact',
    assignments: {},
    groupCount: 1,
    preview: null,
    status: 'idle',
    error: null,
  };
}

const NO_START = { addressId: null, status: 'idle', code: null };

export function createRotationScreen() {
  const root = el('section', { class: 'screen screen-rotation' });
  const progress = createProgress(() => render(getState()), startAgain);
  let problem = null;

  function codeOf(error) {
    return error && error.code ? error.code : 'internal';
  }

  function syncDefaults(state) {
    const addresses = state.addresses && Array.isArray(state.addresses.items) ? state.addresses.items : [];
    if (addresses.length === 0) return false;
    const rotation = state.rotation || defaultRotation(null);
    const known = addresses.some((item) => item.id === rotation.addressId);
    if (known && rotation.addressId) return false;
    const preferred = addresses.some((item) => item.id === state.selectedAddressId)
      ? state.selectedAddressId
      : addresses[0].id;
    setRotation(defaultRotation(preferred));
    return true;
  }

  /* Only an active contact can take part: a blocked or removed one leaves the choice. */
  function pruneChosen(state) {
    const rotation = state.rotation;
    const entry = state.contacts ? state.contacts[rotation.addressId] : null;
    if (!entry || entry.status !== 'ready') return false;
    const active = new Set(entry.items
      .filter((contact) => contact.state === 'active')
      .map((contact) => contact.id));
    const chosen = rotation.chosen.filter((id) => active.has(id));
    if (chosen.length === rotation.chosen.length) return false;
    const assignments = {};
    for (const id of chosen) assignments[id] = rotation.assignments[id];
    problem = null;
    setRotation(Object.assign({}, rotation, { chosen, assignments, preview: null, status: 'idle', error: null }));
    return true;
  }

  /* A change of the plan by the user drops what was said about the plan before it. */
  function changePlan(rotation) {
    problem = null;
    const started = getState().rotationStart;
    if (started.status === 'error') setRotationStart(NO_START);
    setRotation(rotation);
  }

  function changeAddress(addressId) {
    setSelectedAddress(addressId);
    changePlan(defaultRotation(addressId));
  }

  function startAgain(addressId, contactId) {
    setSelectedAddress(addressId);
    changePlan(Object.assign(defaultRotation(addressId), {
      chosen: [contactId],
      assignments: { [contactId]: 1 },
    }));
    const preview = root.querySelector('.rotation-preview-button');
    if (preview) preview.focus();
  }

  function toggleContact(contactId, checked) {
    const rotation = getState().rotation;
    let chosen = rotation.chosen.slice();
    const assignments = Object.assign({}, rotation.assignments);
    if (checked) {
      if (chosen.indexOf(contactId) === -1 && chosen.length >= MAX_ROTATION_CONTACTS) return;
      if (chosen.indexOf(contactId) === -1) chosen.push(contactId);
      if (!assignments[contactId]) assignments[contactId] = 1;
    } else {
      chosen = chosen.filter((id) => id !== contactId);
      delete assignments[contactId];
    }
    changePlan(Object.assign({}, rotation, { chosen, assignments, preview: null, status: 'idle', error: null }));
  }

  function changeMode(mode) {
    const rotation = getState().rotation;
    changePlan(Object.assign({}, rotation, { mode, preview: null, status: 'idle', error: null }));
  }

  function assignGroup(contactId, group) {
    const rotation = getState().rotation;
    if (!(group >= 1 && group <= rotation.groupCount)) return;
    const assignments = Object.assign({}, rotation.assignments, { [contactId]: group });
    changePlan(Object.assign({}, rotation, { assignments, preview: null, status: 'idle', error: null }));
  }

  function addGroup() {
    const rotation = getState().rotation;
    if (rotation.groupCount >= MAX_ROTATION_GROUPS) return;
    changePlan(Object.assign({}, rotation, {
      groupCount: rotation.groupCount + 1,
      preview: null,
      status: 'idle',
      error: null,
    }));
  }

  function buildGrouping(rotation) {
    if (rotation.mode === 'per_contact') return { kind: 'per_contact' };
    if (rotation.mode === 'one_new_key') return { kind: 'one_new_key' };
    const buckets = new Map();
    for (const contactId of rotation.chosen) {
      const group = rotation.assignments[contactId] || 1;
      if (!buckets.has(group)) buckets.set(group, []);
      buckets.get(group).push(contactId);
    }
    const numbers = Array.from(buckets.keys()).sort((left, right) => left - right);
    return { kind: 'partition', groups: numbers.map((number) => buckets.get(number)) };
  }

  function requestPreview() {
    const rotation = getState().rotation;
    if (!rotation.addressId) return;
    if (rotation.chosen.length === 0) {
      problem = t('rotation.choose_none');
      render(getState());
      return;
    }
    if (rotation.chosen.length > MAX_ROTATION_CONTACTS) {
      problem = t('rotation.choose_too_many', { limit: MAX_ROTATION_CONTACTS });
      render(getState());
      return;
    }
    const grouping = buildGrouping(rotation);
    if (grouping.kind === 'partition' && grouping.groups.length > MAX_ROTATION_GROUPS) {
      problem = t('rotation.group_limit', { limit: MAX_ROTATION_GROUPS });
      render(getState());
      return;
    }
    problem = null;
    const asked = Object.assign({}, rotation, { status: 'loading', error: null, preview: null });
    setRotation(asked);
    // Every change of the selection replaces this object: a late answer is then dropped.
    request({
      cmd: 'rotation_preview',
      address_id: rotation.addressId,
      chosen: rotation.chosen.slice(),
      grouping,
    }).then((event) => {
      if (getState().rotation === asked) applyEvent(event);
    }).catch((error) => {
      if (getState().rotation !== asked) return;
      const refused = { code: codeOf(error), contactId: error.contactId };
      setRotation(Object.assign({}, asked, { status: 'error', error: refused }));
    });
  }

  /* Sends what the preview was built from: every change of the selection drops it. */
  function start() {
    const state = getState();
    const rotation = state.rotation;
    if (state.rotationStart.status === 'sending' || !rotation.preview) return;
    const addressId = rotation.addressId;
    const intent = rotationIntent.start(addressId, rotation.chosen.slice(), buildGrouping(rotation));
    setRotationStart({ addressId, status: 'sending', code: null });
    command(intent).then(() => {
      setRotationStart(NO_START);
      // An unchanged plan is emptied, so that it cannot be started twice.
      if (getState().rotation === rotation) setRotation(defaultRotation(addressId));
      announce(t('rotation.started'));
    }).catch((error) => {
      setRotationStart({ addressId, status: 'error', code: codeOf(error), contactId: error.contactId });
    });
  }

  /* What the core says of a refused plan in words of its own; `contacts` names the one a
     refusal is about. */
  function refusalText(refused, contacts) {
    if (refused.code === NO_ROOM_CODE) return t('rotation.no_room');
    if (refused.code !== KEPT_OUT_CODE) return null;
    const found = contacts.find((contact) => contact.id === refused.contactId);
    return found && found.name ? t('rotation.kept_out', { name: isolate(found.name) }) : null;
  }

  function refusalPanel(refused, contacts, onRetry) {
    const text = refusalText(refused, contacts);
    if (text === null) return errorPanel(refused.code, onRetry);
    return el('div', { class: 'panel panel-error', role: 'alert' }, [
      el('p', { class: 'panel-text error-text', text }),
    ]);
  }

  function renderPreview(contacts, preview) {
    const panel = el('div', { class: 'card preview-card' }, [
      el('h3', { class: 'card-title', text: t('rotation.preview_title') }),
    ]);
    const groupsList = el('ul', { class: 'preview-groups' });
    const groups = Array.isArray(preview.groups) ? preview.groups : [];
    for (const group of groups) {
      const memberIds = Array.isArray(group.contacts) ? group.contacts : [];
      const targetLabel = t(TARGET_KEYS[group.target] || 'rotation.target.fresh');
      const members = el('ul', { class: 'preview-members' });
      for (const contactId of memberIds) {
        const found = contacts.find((contact) => contact.id === contactId);
        const name = found && found.name ? found.name : t('common.unknown');
        members.appendChild(el('li', {}, [peerText('span', name, 'member-name')]));
      }
      groupsList.appendChild(el('li', { class: 'preview-group' }, [
        el('div', { class: 'preview-head' }, [
          el('span', { class: 'badge badge-neutral', text: targetLabel }),
          el('span', { class: 'preview-count', text: t('rotation.group_count', { count: memberIds.length }) }),
        ]),
        members,
      ]));
    }
    panel.appendChild(groupsList);
    const warnings = Array.isArray(preview.warnings) ? preview.warnings : [];
    if (warnings.length > 0) {
      const warningList = el('ul', { class: 'warning-list' });
      for (const warning of warnings) {
        warningList.appendChild(el('li', { text: t(WARNING_KEYS[warning] || 'common.unknown') }));
      }
      panel.appendChild(el('div', { class: 'warning-box', role: 'note' }, [
        el('h4', { class: 'warning-title', text: t('rotation.warnings_title') }),
        warningList,
      ]));
    }
    const sending = getState().rotationStart.status === 'sending';
    panel.appendChild(el('div', { class: 'card-actions' }, [
      button(t(sending ? 'rotation.starting' : 'rotation.start'), {
        variant: 'primary',
        focus: 'rotation:start',
        busy: sending,
        onClick: () => start(),
      }),
    ]));
    return panel;
  }

  function render(state) {
    const addresses = state.addresses || { status: 'loading', items: [] };
    const items = Array.isArray(addresses.items) ? addresses.items : [];
    const rotation = state.rotation || defaultRotation(null);
    paint(root, () => {
      clear(root);
      root.appendChild(screenTitle(t('screen.rotation.title')));
      root.appendChild(el('p', { class: 'hint-text', text: t('rotation.intro') }));
      // Shown first and always: the plan below may have nothing left to offer.
      const started = progress.render(state);
      if (started) root.appendChild(started);
      if (addresses.status === 'loading') {
        root.appendChild(loadingPanel(t('addresses.loading')));
        return;
      }
      if (addresses.status === 'error') {
        const error = addresses.error || {};
        root.appendChild(errorPanel(codeOf(error), error.retry));
        return;
      }
      if (items.length === 0) {
        root.appendChild(emptyPanel(t('rotation.no_addresses')));
        return;
      }
      const addressSelect = el('select', {
        id: 'rotation-address',
        class: 'select-input',
        'data-focus': 'rotation:address',
        onChange: (event) => changeAddress(event.target.value),
      });
      for (const address of items) {
        addressSelect.appendChild(el('option', { value: address.id, dir: 'auto', text: address.name || t('common.unknown') }));
      }
      addressSelect.value = rotation.addressId;
      root.appendChild(el('div', { class: 'field' }, [
        el('label', { class: 'field-label', for: 'rotation-address', text: t('rotation.address_label') }),
        addressSelect,
      ]));
      const entry = state.contacts ? state.contacts[rotation.addressId] : null;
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
      const activeCount = contacts.filter((contact) => contact.state === 'active').length;
      if (contacts.length === 0 || activeCount === 0) {
        root.appendChild(emptyPanel(t('rotation.no_contacts')));
        return;
      }
      const chosenSet = new Set(rotation.chosen);
      const chooseFieldset = el('fieldset', { class: 'fieldset' }, [
        el('legend', { class: 'fieldset-legend', text: t('rotation.choose_label') }),
      ]);
      const chooseList = el('ul', { class: 'check-list' });
      for (const contact of contacts) {
        const isActive = contact.state === 'active';
        const checked = chosenSet.has(contact.id);
        const boxId = uniqueId('rotate-contact');
        const box = el('input', {
          id: boxId,
          type: 'checkbox',
          class: 'checkbox',
          'data-focus': 'rotation:contact:' + contact.id,
          checked,
          disabled: !isActive || (!checked && chosenSet.size >= MAX_ROTATION_CONTACTS),
          onChange: (event) => toggleContact(contact.id, event.target.checked),
        });
        const label = el('label', { class: 'check-label', for: boxId }, [
          peerText('span', contact.name || t('common.unknown'), 'check-name'),
          el('span', {
            class: 'badge',
            dataset: { state: contact.state || 'unknown' },
            text: t(CONTACT_STATE_KEYS[contact.state] || 'common.unknown'),
          }),
        ]);
        chooseList.appendChild(el('li', { class: 'check-row' }, [box, label]));
      }
      chooseFieldset.appendChild(chooseList);
      root.appendChild(chooseFieldset);
      const modeFieldset = el('fieldset', { class: 'fieldset' }, [
        el('legend', { class: 'fieldset-legend', text: t('rotation.mode_label') }),
      ]);
      for (const mode of ['per_contact', 'one_new_key', 'partition']) {
        const radioId = 'rotation-mode-' + mode;
        const radio = el('input', {
          id: radioId,
          type: 'radio',
          name: 'rotation-mode',
          value: mode,
          class: 'radio',
          'data-focus': 'rotation:mode:' + mode,
          checked: rotation.mode === mode,
          onChange: () => changeMode(mode),
        });
        modeFieldset.appendChild(el('div', { class: 'radio-row' }, [
          radio,
          el('label', { class: 'radio-label', for: radioId }, [
            el('span', { class: 'radio-title', text: t(MODE_LABEL_KEYS[mode]) }),
            el('span', { class: 'hint-text', text: t(MODE_HINT_KEYS[mode]) }),
          ]),
        ]));
      }
      if (rotation.mode !== 'per_contact') {
        modeFieldset.appendChild(el('p', { class: 'warning-text', role: 'note', text: t('rotation.shared_key_note') }));
      }
      modeFieldset.appendChild(el('p', { class: 'warning-text', role: 'note', text: t('rotation.old_key_note') }));
      root.appendChild(modeFieldset);
      if (rotation.mode === 'partition' && rotation.chosen.length > 0) {
        const groupFieldset = el('fieldset', { class: 'fieldset' }, [
          el('legend', { class: 'fieldset-legend', text: t('rotation.mode.partition') }),
        ]);
        for (const contact of contacts) {
          if (!chosenSet.has(contact.id)) continue;
          const name = contact.name || t('common.unknown');
          const selectId = uniqueId('rotation-group');
          const assign = el('select', {
            id: selectId,
            class: 'select-input',
            'aria-label': t('rotation.group_for', { name }),
            'data-focus': 'rotation:group:' + contact.id,
            onChange: (event) => assignGroup(contact.id, Number(event.target.value)),
          });
          for (let number = 1; number <= rotation.groupCount; number += 1) {
            assign.appendChild(el('option', { value: String(number), text: t('rotation.group', { number }) }));
          }
          assign.value = String(rotation.assignments[contact.id] || 1);
          groupFieldset.appendChild(el('div', { class: 'assign-row' }, [
            peerText('span', name, 'assign-name'),
            assign,
          ]));
        }
        groupFieldset.appendChild(el('div', { class: 'card-actions' }, [
          button(t('rotation.add_group'), {
            variant: 'secondary',
            icon: 'plus',
            focus: 'rotation:add-group',
            busy: rotation.groupCount >= MAX_ROTATION_GROUPS,
            onClick: () => addGroup(),
          }),
        ]));
        root.appendChild(groupFieldset);
      }
      if (problem) {
        root.appendChild(el('p', { class: 'field-error', role: 'alert', text: problem }));
      }
      const previewLoading = rotation.status === 'loading';
      const previewButton = button(previewLoading ? t('rotation.previewing') : t('rotation.preview'), {
        variant: 'primary',
        focus: 'rotation:preview',
        busy: previewLoading,
        onClick: () => requestPreview(),
      });
      previewButton.classList.add('rotation-preview-button');
      root.appendChild(el('div', { class: 'card-actions' }, [previewButton]));
      if (previewLoading) root.appendChild(loadingPanel(t('rotation.previewing')));
      else if (rotation.status === 'error' && rotation.error) {
        root.appendChild(refusalPanel(rotation.error, contacts, () => requestPreview()));
      }
      const refused = state.rotationStart;
      // No retry button: the user starts again from a preview.
      if (refused.status === 'error' && refused.addressId === rotation.addressId) {
        root.appendChild(refusalPanel(refused, contacts));
      }
      if (rotation.preview) root.appendChild(renderPreview(contacts, rotation.preview));
      else if (rotation.status === 'idle') root.appendChild(emptyPanel(t('rotation.preview_empty')));
    });
  }

  return {
    element: root,
    update(state) {
      if (syncDefaults(state) || pruneChosen(state)) return;
      render(state);
    },
  };
}
