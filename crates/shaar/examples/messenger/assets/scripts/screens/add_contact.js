import { applyEvent, command, getState, setImported, setRoute, setSelectedAddress } from '../state.js';
import { request } from '../bridge.js';
import { t } from '../strings/index.js';
import {
  announce,
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  loadingPanel,
  monoText,
  paint,
  screenTitle,
} from '../dom.js';

export function createAddContactScreen() {
  const root = el('section', { class: 'screen screen-add-contact' });
  let started = false;
  let codeDraft = '';
  let nameDraft = '';
  let addressChoice = null;
  let checkBusy = false;
  let checkError = null;
  let pickWait = null;
  let addBusy = false;
  let addError = null;

  function codeOf(error) {
    return error && error.code ? error.code : 'internal';
  }

  /* A checked code is offered only while the box still holds it. */
  function forgetImported() {
    addError = null;
    const imported = getState().imported;
    if (imported && imported.status !== 'idle') {
      setImported({ status: 'idle', code: null, fingerprint: null, error: null });
    }
  }

  function fillErrorSlot(slot, entry, retry) {
    clear(slot);
    if (!entry) return;
    if (entry.text) {
      slot.appendChild(el('div', { class: 'panel panel-error', role: 'alert' }, [
        el('p', { class: 'panel-text error-text', text: entry.text }),
      ]));
    } else {
      slot.appendChild(errorPanel(entry.code, retry));
    }
  }

  function checkCode() {
    if (checkBusy) return;
    checkError = null;
    forgetImported();
    const code = codeDraft.trim();
    if (!code) {
      checkError = { code: 'invalid_share_code', retry: checkCode };
      render(getState());
      return;
    }
    checkBusy = true;
    render(getState());
    request({ cmd: 'share_import', code }).then((event) => {
      checkBusy = false;
      // The screen may be gone, or the box may hold another code by now.
      if (!root.isConnected) return;
      if (codeDraft.trim() === code) {
        applyEvent(event);
        announce(t('add_contact.checked'));
      }
      render(getState());
    }).catch((error) => {
      checkBusy = false;
      if (codeDraft.trim() === code) checkError = { code: codeOf(error), retry: checkCode };
      render(getState());
    });
  }

  function pickPicture() {
    if (checkBusy) return;
    checkError = null;
    forgetImported();
    checkBusy = true;
    render(getState());
    // The core shows the file dialog and the user takes any time; leaving the screen ends
    // the wait.
    const wait = new AbortController();
    pickWait = wait;
    request({ cmd: 'share_pick_picture' }, wait.signal).then((event) => {
      checkBusy = false;
      codeDraft = event.code || codeDraft;
      applyEvent(event);
      announce(t('add_contact.checked'));
      render(getState());
    }).catch((error) => {
      checkBusy = false;
      if (wait.signal.aborted) return;
      const code = codeOf(error);
      // Closing the dialog is a choice, not a failure.
      if (code !== 'dialog_cancelled') checkError = { code, retry: pickPicture };
      render(getState());
    });
  }

  function addContact() {
    if (addBusy) return;
    const state = getState();
    const imported = state.imported || {};
    const addresses = state.addresses && Array.isArray(state.addresses.items) ? state.addresses.items : [];
    if (imported.status !== 'ready' || !imported.code) return;
    const name = nameDraft.trim();
    if (!name) {
      addError = { text: t('add_contact.name_required') };
      render(getState());
      return;
    }
    if (Array.from(name).length > 64) {
      addError = { text: t('add_contact.name_too_long') };
      render(getState());
      return;
    }
    let addressId = addressChoice;
    if (!addresses.some((item) => item.id === addressId)) addressId = addresses.length ? addresses[0].id : null;
    if (!addressId) {
      addError = { code: 'unknown_address' };
      render(getState());
      return;
    }
    addBusy = true;
    addError = null;
    render(getState());
    command({ cmd: 'contact_add', address_id: addressId, code: imported.code, name }).then(() => {
      addBusy = false;
      setSelectedAddress(addressId);
      setRoute('contacts', {});
      announce(t('add_contact.added'));
    }).catch((error) => {
      addBusy = false;
      addError = { code: codeOf(error) };
      render(getState());
    });
  }

  function renderImported(items, state, imported) {
    const panel = el('div', { class: 'card imported-card' });
    panel.appendChild(el('h3', { class: 'field-label', text: t('add_contact.fingerprint_label') }));
    panel.appendChild(monoText('p', imported.fingerprint || '', 'fingerprint'));
    panel.appendChild(el('p', { class: 'hint-text', text: t('add_contact.fingerprint_hint') }));
    const errorSlot = el('div', { class: 'add-error-slot' });
    const nameId = 'add-contact-name';
    const nameInput = el('input', {
      id: nameId,
      class: 'text-input',
      type: 'text',
      dir: 'auto',
      autocomplete: 'off',
      spellcheck: 'false',
      maxlength: 64,
      'data-focus': 'add:name',
      onInput: (event) => {
        nameDraft = event.target.value;
        if (addError && addError.text) {
          addError = null;
          fillErrorSlot(errorSlot, null, null);
        }
      },
    });
    nameInput.value = nameDraft;
    panel.appendChild(el('div', { class: 'field' }, [
      el('label', { class: 'field-label', for: nameId, text: t('add_contact.name_label') }),
      nameInput,
    ]));
    if (items.length === 0) {
      if (state.addresses && state.addresses.status === 'loading') panel.appendChild(loadingPanel(t('addresses.loading')));
      else panel.appendChild(emptyPanel(t('add_contact.no_addresses')));
    } else {
      const selectId = 'add-contact-address';
      const select = el('select', {
        id: selectId,
        class: 'select-input',
        'data-focus': 'add:address',
        onChange: (event) => { addressChoice = event.target.value; },
      });
      for (const address of items) {
        select.appendChild(el('option', { value: address.id, dir: 'auto', text: address.name || t('common.unknown') }));
      }
      select.value = addressChoice;
      panel.appendChild(el('div', { class: 'field' }, [
        el('label', { class: 'field-label', for: selectId, text: t('add_contact.address_label') }),
        select,
      ]));
      panel.appendChild(el('div', { class: 'card-actions' }, [
        button(addBusy ? t('common.working') : t('add_contact.confirm'), {
          variant: 'primary',
          icon: 'plus',
          focus: 'add:confirm',
          busy: addBusy,
          onClick: () => addContact(),
        }),
      ]));
    }
    panel.appendChild(errorSlot);
    fillErrorSlot(errorSlot, addError, () => addContact());
    return panel;
  }

  function render(state) {
    const imported = state.imported || { status: 'idle' };
    const addresses = state.addresses || { status: 'loading', items: [] };
    const items = Array.isArray(addresses.items) ? addresses.items : [];
    if (!items.some((item) => item.id === addressChoice)) {
      addressChoice = items.some((item) => item.id === state.selectedAddressId)
        ? state.selectedAddressId
        : (items.length ? items[0].id : null);
    }
    paint(root, () => {
      clear(root);
      root.appendChild(screenTitle(t('screen.add_contact.title')));
      const codeId = 'add-contact-code';
      const codeArea = el('textarea', {
        id: codeId,
        class: 'text-area',
        rows: 2,
        dir: 'ltr',
        autocomplete: 'off',
        spellcheck: 'false',
        'data-focus': 'add:code',
        onInput: (event) => {
          codeDraft = event.target.value;
          forgetImported();
        },
      });
      codeArea.value = codeDraft;
      const codeCard = el('div', { class: 'card' }, [
        el('div', { class: 'field' }, [
          el('label', { class: 'field-label', for: codeId, text: t('add_contact.code_label') }),
          codeArea,
          el('p', { class: 'hint-text', text: t('add_contact.code_hint') }),
        ]),
        el('div', { class: 'card-actions' }, [
          button(checkBusy ? t('common.working') : t('add_contact.check'), {
            variant: 'primary',
            icon: 'check',
            focus: 'add:check',
            busy: checkBusy,
            onClick: () => checkCode(),
          }),
          button(t('add_contact.pick_picture'), {
            variant: 'secondary',
            icon: 'plus',
            focus: 'add:picture',
            busy: checkBusy,
            onClick: () => pickPicture(),
          }),
        ]),
      ]);
      root.appendChild(codeCard);
      if (checkBusy) root.appendChild(loadingPanel(t('common.loading')));
      if (checkError) root.appendChild(errorPanel(checkError.code, checkError.retry));
      if (imported.status === 'ready') root.appendChild(renderImported(items, state, imported));
    });
  }

  return {
    element: root,
    update(state) {
      if (!started) {
        started = true;
        if (state.imported && state.imported.status !== 'idle') {
          forgetImported();
          return;
        }
      }
      render(state);
    },
    dispose() {
      if (pickWait) pickWait.abort();
    },
  };
}
