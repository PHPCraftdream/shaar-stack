// Export and import of the keys of the open store, in a dialog of its own below `host`. The
// message is `vault:keys_export` or `vault:keys_import`, the number of the request and the
// password, a newline between them.
import { getState } from '../state.js';
import { t } from '../strings/index.js';
import { clear, el, loadingPanel, showModal, uniqueId, warningPanel } from '../dom.js';
import { action, onEnter, passwordBox } from './fields.js';

const PROBLEM_KEYS = {
  'empty': 'vault.error.empty',
  'mismatch': 'vault.error.mismatch',
  'busy': 'keys.error.busy',
  'wrong': 'keys.error.wrong',
  'newer': 'keys.error.newer',
  'too_large': 'keys.error.too_large',
  'limit': 'keys.error.limit',
  'unavailable': 'keys.error.unavailable',
  'acceptance_pending': 'keys.error.acceptance_pending',
  'save_unconfirmed': 'keys.error.save_unconfirmed',
  'save_unknown': 'keys.error.save_unknown',
  'failed': 'keys.error.failed',
  'bridge_unavailable': 'error.bridge_unavailable',
};
// A contact in one of these has not yet moved to the new key.
const UNFINISHED = new Set(['preparing', 'offered', 'window_closed']);

function unfinishedChange() {
  return getState().rotations.some((rotation) => rotation.groups.some(
    (group) => group.contacts.some((contact) => UNFINISHED.has(contact.phase)),
  ));
}

const note = (text) => el('p', { class: 'hint-text', text });

export function createKeysBackup(host) {
  let dialog = null;
  const titleId = uniqueId('dialog-title');
  // 'menu', 'export', 'import' or 'done'.
  let view = 'menu';
  let boxes = [];
  // Random, as for a change of the password: a reloaded page must not take a late answer.
  let request = 0;
  let waiting = false;
  let problem = '';
  // What the finished request said.
  let result = '';

  function emptyBoxes() {
    for (const input of boxes) input.value = '';
    boxes = [];
  }

  function show(next) {
    emptyBoxes();
    view = next;
    problem = '';
    draw();
  }

  // Not while the core works: the request cannot be called back.
  function close() {
    if (!dialog || waiting) return;
    emptyBoxes();
    dialog.close();
    host.removeChild(dialog);
    dialog = null;
  }

  function send(password) {
    const ipc = window.ipc;
    if (!ipc || typeof ipc.postMessage !== 'function') {
      problem = 'bridge_unavailable';
    } else {
      waiting = true;
      problem = '';
      request = window.crypto.getRandomValues(new Uint32Array(1))[0];
      ipc.postMessage('vault:keys_' + view + '\n' + request + '\n' + password);
    }
    draw();
  }

  function refuse(code) {
    problem = code;
    draw();
  }

  const cancel = () => action('keys-back', t('common.back'), 'ghost', () => show('menu'));

  function menu() {
    return {
      children: [
        note(t('keys.note.history')),
        note(t('keys.note.forgotten')),
        warningPanel(t('keys.note.guess')),
        note(t('keys.note.one_device')),
        note(t('keys.note.stopped')),
        el('div', { class: 'dialog-actions' }, [
          action('keys-close', t('common.cancel'), 'ghost', close),
          action('keys-export', t('keys.export'), 'secondary', () => show('export')),
          action('keys-import', t('keys.import'), 'secondary', () => show('import')),
        ]),
      ],
    };
  }

  function exportForm() {
    const first = passwordBox('keys-password', t('keys.password'), 'password');
    const second = passwordBox('keys-repeat', t('vault.repeat'), 'password');
    boxes = [first.input, second.input];
    const submit = () => {
      const password = first.input.value;
      const repeated = second.input.value;
      emptyBoxes();
      if (!password) refuse('empty');
      else if (password !== repeated) refuse('mismatch');
      else send(password);
    };
    onEnter(second.input, submit);
    return {
      children: [
        note(t('keys.note.history')),
        note(t('keys.note.forgotten')),
        warningPanel(t('keys.note.guess')),
        note(t('keys.note.one_device')),
        unfinishedChange() ? warningPanel(t('keys.note.unfinished')) : null,
        first.field,
        second.field,
        el('div', { class: 'dialog-actions' }, [
          cancel(),
          action('keys-run', t('keys.export'), 'primary', submit),
        ]),
      ],
      input: first.input,
    };
  }

  function importForm() {
    const only = passwordBox('keys-password', t('keys.password'), 'password');
    boxes = [only.input];
    const submit = () => {
      const password = only.input.value;
      emptyBoxes();
      if (!password) refuse('empty');
      else send(password);
    };
    onEnter(only.input, submit);
    return {
      children: [
        note(t('keys.note.history')),
        note(t('keys.note.stopped')),
        note(t('keys.note.one_device')),
        only.field,
        el('div', { class: 'dialog-actions' }, [
          cancel(),
          action('keys-run', t('keys.import'), 'primary', submit),
        ]),
      ],
      input: only.input,
    };
  }

  function done() {
    return {
      children: [
        el('p', { class: 'dialog-text', role: 'status', text: result }),
        el('div', { class: 'dialog-actions' }, [
          action('keys-close', t('common.dismiss'), 'primary', close),
        ]),
      ],
    };
  }

  const VIEWS = { 'menu': menu, 'export': exportForm, 'import': importForm, 'done': done };

  function draw() {
    emptyBoxes();
    clear(dialog);
    const content = waiting ? { children: [loadingPanel(t('common.working'))] } : VIEWS[view]();
    const error = problem
      ? el('p', { class: 'field-error', role: 'alert', text: t(PROBLEM_KEYS[problem] || 'keys.error.failed') })
      : null;
    dialog.appendChild(el('div', { class: 'dialog-body' }, [
      el('h2', { id: titleId, class: 'dialog-title', text: t('keys.title') }),
      error,
      ...content.children,
    ]));
    if (content.input) content.input.focus();
  }

  function open() {
    if (dialog) return;
    view = 'menu';
    problem = '';
    dialog = el('dialog', { class: 'dialog', 'aria-labelledby': titleId });
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      close();
    });
    host.appendChild(dialog);
    draw();
    showModal(dialog);
  }

  function receive(reply) {
    if (!dialog || !waiting || reply.request !== request) return;
    waiting = false;
    const code = typeof reply.error === 'string' ? reply.error : 'failed';
    if (code === '') {
      result = view === 'export'
        ? t('keys.exported')
        : t('keys.imported', {
          addresses: reply.addresses,
          contacts: reply.contacts,
          skipped: reply.skipped,
        });
      view = 'done';
    }
    // A closed file dialog is no error.
    problem = code === 'cancelled' ? '' : code;
    draw();
    // A second Escape closes a dialog that refused the first one.
    if (!dialog.open) dialog.showModal();
  }

  return { open, receive };
}
