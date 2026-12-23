// The password screens: the gate and the change of the password. They talk to the core outside
// the typed bridge: `vault:<verb>`, then a newline and the argument. A password goes only into
// that message and is kept nowhere.
import { t } from './strings/index.js';
import { button, clear, el, loadingPanel, uniqueId, warningPanel } from './dom.js';

// Typed as it is in every language; the core checks it too.
export const RESET_WORD = 'START OVER';
const MAX_PASSWORD = 256;

const PROBLEM_KEYS = {
  'wrong': 'vault.error.wrong',
  'empty': 'vault.error.empty',
  'mismatch': 'vault.error.mismatch',
  'unconfirmed': 'vault.error.unconfirmed',
  'unprotected': 'vault.error.unprotected',
  'in_use': 'vault.error.in_use',
  'damaged': 'vault.error.damaged',
  'newer': 'vault.error.newer',
  'insecure': 'vault.error.insecure',
  'unreadable': 'vault.error.unreadable',
  'unwritable': 'vault.error.unwritable',
  'failed': 'vault.error.failed',
  'bridge_unavailable': 'error.bridge_unavailable',
};

const CHANGE_KEYS = {
  ...PROBLEM_KEYS,
  'unprotected': 'vault.change.unprotected',
  'unsynced': 'vault.change.unsynced',
  'failed': 'vault.change.failed',
};

function passwordBox(name, label, type) {
  const id = uniqueId('vault');
  const input = el('input', {
    id,
    class: 'text-input',
    type,
    dir: 'auto',
    autocomplete: 'off',
    spellcheck: 'false',
    maxlength: MAX_PASSWORD,
    'data-focus': 'vault:' + name,
  });
  const field = el('div', { class: 'field' }, [
    el('label', { class: 'field-label', for: id, text: label }),
    input,
  ]);
  return { input, field };
}

function action(name, label, variant, onClick) {
  return button(label, { variant, focus: 'vault:' + name, onClick });
}

function onEnter(input, run) {
  input.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' || event.isComposing) return;
    event.preventDefault();
    run();
  });
}

/* The change of the password of the open store, in a dialog of its own below `host`. It stays
   until the core has answered: a change cannot be called back. */
function createPasswordChange(host) {
  let dialog = null;
  // The password boxes of the form that is shown.
  let boxes = [];
  // The number of the change that is waited for. It is random: a reloaded page must not take
  // the answer to a request of the page before it for its own.
  let request = 0;
  let waiting = false;
  let done = false;
  let problem = '';

  function emptyBoxes() {
    for (const input of boxes) input.value = '';
    boxes = [];
  }

  function close() {
    if (!dialog || waiting) return;
    emptyBoxes();
    dialog.close();
    host.removeChild(dialog);
    dialog = null;
  }

  function send(passwords) {
    const ipc = window.ipc;
    if (!ipc || typeof ipc.postMessage !== 'function') {
      problem = 'bridge_unavailable';
    } else {
      waiting = true;
      problem = '';
      request = window.crypto.getRandomValues(new Uint32Array(1))[0];
      ipc.postMessage('vault:change\n' + request + '\n' + passwords);
    }
    draw();
  }

  function form() {
    const current = passwordBox('current', t('vault.change.current'), 'password');
    const first = passwordBox('new', t('vault.change.new'), 'password');
    const second = passwordBox('repeat', t('vault.repeat'), 'password');
    boxes = [current.input, first.input, second.input];
    const submit = () => {
      const old = current.input.value;
      const next = first.input.value;
      const repeated = second.input.value;
      emptyBoxes();
      if (next && next === repeated) send(old + '\n' + next);
      else {
        problem = next ? 'mismatch' : 'empty';
        draw();
      }
    };
    onEnter(second.input, submit);
    return {
      children: [
        warningPanel(t('vault.change.copies')),
        current.field,
        el('p', { class: 'hint-text', text: t('vault.change.none') }),
        first.field,
        second.field,
        el('div', { class: 'dialog-actions' }, [
          action('cancel', t('common.cancel'), 'ghost', close),
          action('change', t('vault.change.title'), 'primary', submit),
        ]),
      ],
      input: current.input,
    };
  }

  function result() {
    return {
      children: [
        problem ? null : el('p', { class: 'dialog-text', role: 'status', text: t('vault.change.done') }),
        warningPanel(t('vault.change.copies')),
        el('div', { class: 'dialog-actions' }, [
          action('close', t('common.dismiss'), 'primary', close),
        ]),
      ],
    };
  }

  function draw() {
    clear(dialog);
    const content = waiting
      ? { children: [loadingPanel(t('common.working'))] }
      : (done ? result() : form());
    const error = problem
      ? el('p', { class: 'field-error', role: 'alert', text: t(CHANGE_KEYS[problem] || 'vault.change.failed') })
      : null;
    dialog.appendChild(el('div', { class: 'dialog-body' }, [
      el('h2', { class: 'dialog-title', text: t('vault.change.title') }),
      error,
      ...content.children,
    ]));
    if (content.input) content.input.focus();
  }

  function open() {
    if (dialog) return;
    done = false;
    problem = '';
    dialog = el('dialog', { class: 'dialog' });
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      close();
    });
    host.appendChild(dialog);
    draw();
    dialog.showModal();
  }

  function receive(code, answered) {
    if (!dialog || !waiting || answered !== request) return;
    waiting = false;
    problem = typeof code === 'string' ? code : 'failed';
    // Unconfirmed by the disk is still a change that was made.
    done = problem === '' || problem === 'unsynced';
    draw();
    // A second Escape closes a dialog that refused the first one.
    if (!dialog.open) dialog.showModal();
  }

  return { open, receive };
}

/* Draws into `root` and calls `onOpen` once the store is open. `redraw` follows a change of
   the language and empties the boxes. `changePassword` asks for a new one below `host`. */
export function createGate(root, onOpen, host) {
  const change = createPasswordChange(host);
  // 'create', 'create_open', 'unlock', 'reset', 'stopped' or null before the first answer.
  let view = null;
  let problem = '';
  let waiting = true;
  let open = false;
  // The screen that starting over was asked from: 'unlock' or 'stopped'.
  let from = 'unlock';
  // What that screen said of the data: 'damaged' or nothing.
  let kept = '';

  function send(verb, argument) {
    const ipc = window.ipc;
    if (!ipc || typeof ipc.postMessage !== 'function') {
      waiting = false;
      problem = 'bridge_unavailable';
      view = view || 'stopped';
      draw();
      return;
    }
    waiting = true;
    problem = '';
    draw();
    ipc.postMessage('vault:' + verb + (argument === undefined ? '' : '\n' + argument));
  }

  function show(next, code = '') {
    if (next === 'reset' && view !== 'reset') {
      from = view;
      kept = problem === 'damaged' ? problem : '';
    }
    view = next;
    problem = code;
    draw();
  }

  function refuse(code) {
    problem = code;
    draw();
  }

  function createForm() {
    const first = passwordBox('password', t('vault.password'), 'password');
    const second = passwordBox('repeat', t('vault.repeat'), 'password');
    const submit = () => {
      const password = first.input.value;
      const repeated = second.input.value;
      first.input.value = '';
      second.input.value = '';
      if (!password) refuse('empty');
      else if (password !== repeated) refuse('mismatch');
      else send('create', password);
    };
    onEnter(second.input, submit);
    return {
      title: t('vault.create.title'),
      children: [
        el('p', { class: 'hint-text', text: t('vault.create.body') }),
        warningPanel(t('vault.create.warning')),
        first.field,
        second.field,
        action('create', t('vault.create.action'), 'primary', submit),
        action('without', t('vault.create.without'), 'ghost', () => show('create_open')),
      ],
      input: first.input,
    };
  }

  function createOpenForm() {
    return {
      title: t('vault.open.title'),
      children: [
        warningPanel(t('vault.open.warning')),
        action('back', t('common.back'), 'secondary', () => show('create')),
        action('confirm-open', t('vault.open.action'), 'danger', () => send('create_open')),
      ],
    };
  }

  function unlockForm() {
    const password = passwordBox('password', t('vault.password'), 'password');
    const submit = () => {
      const value = password.input.value;
      password.input.value = '';
      if (!value) refuse('empty');
      else send('unlock', value);
    };
    onEnter(password.input, submit);
    // For damaged data starting over is no matter of a forgotten password.
    const reset = problem === 'damaged' ? t('vault.reset.title') : t('vault.unlock.forgot');
    return {
      title: t('vault.unlock.title'),
      children: [
        password.field,
        action('unlock', t('vault.unlock.action'), 'primary', submit),
        action('forgot', reset, 'ghost', () => show('reset')),
      ],
      input: password.input,
    };
  }

  function resetForm() {
    const typed = passwordBox('word', t('vault.reset.label', { word: RESET_WORD }), 'text');
    const submit = () => {
      if (typed.input.value !== RESET_WORD) refuse('unconfirmed');
      else send('reset', typed.input.value);
    };
    onEnter(typed.input, submit);
    return {
      title: t('vault.reset.title'),
      children: [
        warningPanel(t('vault.reset.warning')),
        typed.field,
        action('back', t('common.back'), 'secondary', () => show(from, kept)),
        action('reset', t('vault.reset.action'), 'danger', submit),
      ],
      input: typed.input,
    };
  }

  function stoppedForm() {
    const children = [action('retry', t('common.retry'), 'primary', () => send('status'))];
    // Damaged data does not mend: it can be set aside.
    if (problem === 'damaged') {
      children.push(action('start-over', t('vault.reset.title'), 'ghost', () => show('reset')));
    }
    return { title: t('vault.stopped.title'), children };
  }

  const FORMS = {
    'create': createForm,
    'create_open': createOpenForm,
    'unlock': unlockForm,
    'reset': resetForm,
    'stopped': stoppedForm,
  };

  function draw(focus = true) {
    clear(root);
    if (open) return;
    if (waiting || !view) {
      root.appendChild(loadingPanel(t('common.working')));
      return;
    }
    const form = FORMS[view]();
    const error = problem
      ? el('p', { class: 'field-error', role: 'alert', text: t(PROBLEM_KEYS[problem] || 'vault.error.failed') })
      : null;
    root.appendChild(el('div', { class: 'gate-card' }, [
      el('h2', { class: 'screen-title', tabindex: '-1', text: form.title }),
      error,
      ...form.children,
    ]));
    if (focus && form.input) form.input.focus();
  }

  function receive(reply) {
    if (!reply || typeof reply !== 'object') return;
    if (reply.screen === 'changed') {
      change.receive(reply.error, reply.request);
      return;
    }
    if (open) return;
    waiting = false;
    if (reply.screen === 'open') {
      open = true;
      draw();
      onOpen();
      return;
    }
    // Starting over keeps its own screen while the core refuses the request.
    const stays = view === 'reset' && reply.screen === from && reply.error !== '';
    if (!stays) view = Object.prototype.hasOwnProperty.call(FORMS, reply.screen) ? reply.screen : 'stopped';
    problem = typeof reply.error === 'string' ? reply.error : 'failed';
    draw();
  }

  window.shaarVault = Object.freeze({ receive });
  send('status');
  return { redraw: () => draw(false), changePassword: change.open };
}
