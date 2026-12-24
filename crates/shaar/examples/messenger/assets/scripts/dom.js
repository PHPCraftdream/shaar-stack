import { t, describeError } from './strings/index.js';

let idCounter = 0;

export function uniqueId(prefix) {
  idCounter += 1;
  return prefix + '-' + idCounter;
}

function appendOne(node, child) {
  if (child === null || child === undefined || child === false) return;
  if (typeof child === 'string' || typeof child === 'number') {
    node.appendChild(document.createTextNode(String(child)));
    return;
  }
  node.appendChild(child);
}

function append(node, children) {
  if (children === null || children === undefined) return;
  if (Array.isArray(children)) {
    for (const child of children) appendOne(node, child);
    return;
  }
  appendOne(node, children);
}

function applyProps(node, props) {
  if (!props) return;
  for (const name of Object.keys(props)) {
    const value = props[name];
    if (value === null || value === undefined || value === false) continue;
    if (name === 'class') node.className = value;
    else if (name === 'text') node.textContent = String(value);
    else if (name === 'value') node.value = String(value);
    else if (name === 'checked') node.checked = Boolean(value);
    else if (name === 'dataset') {
      for (const key of Object.keys(value)) node.dataset[key] = String(value[key]);
    } else if (name.startsWith('on') && typeof value === 'function') {
      node.addEventListener(name.slice(2).toLowerCase(), value);
    } else if (value === true) {
      node.setAttribute(name, '');
    } else {
      node.setAttribute(name, String(value));
    }
  }
}

export function el(tag, props, children) {
  const node = document.createElement(tag);
  applyProps(node, props);
  append(node, children);
  return node;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function peerText(tag, text, className) {
  return el(tag, { class: className, dir: 'auto', text });
}

export function monoText(tag, text, className) {
  return el(tag, { class: className, dir: 'ltr', text });
}

export function icon(name) {
  return el('span', { class: 'icon icon-' + name, 'aria-hidden': 'true' });
}

export function setButtonLabel(node, label) {
  const span = node.querySelector('.button-label');
  if (span) span.textContent = label;
}

export function setButtonBusy(node, busy) {
  if (busy) {
    node.setAttribute('aria-disabled', 'true');
    node.setAttribute('aria-busy', 'true');
  } else {
    node.removeAttribute('aria-disabled');
    node.removeAttribute('aria-busy');
  }
}

export function button(label, options) {
  const settings = options || {};
  const props = {
    type: 'button',
    class: 'button' + (settings.variant ? ' button-' + settings.variant : ''),
    'data-focus': settings.focus || null,
  };
  if (settings.busy) {
    props['aria-disabled'] = 'true';
    props['aria-busy'] = 'true';
  }
  const labelNode = el('span', { class: 'button-label', text: label });
  const node = el('button', props, [settings.icon ? icon(settings.icon) : null, labelNode]);
  if (settings.onClick) {
    node.addEventListener('click', (event) => {
      if (node.getAttribute('aria-disabled') === 'true') {
        event.preventDefault();
        return;
      }
      settings.onClick(event);
    });
  }
  return node;
}

/* A screen title can take the focus: the shell puts it there on a new screen. */
export function screenTitle(text) {
  return el('h2', { class: 'screen-title', tabindex: '-1', 'data-focus': 'screen:title', text });
}

/* Rebuilds parts of `root` with `render` and keeps the focus inside: on the same control,
   else on another control of the same card (`data-card`), else on the screen title. */
export function paint(root, render) {
  const active = document.activeElement;
  if (!active || active === root || !root.contains(active)) {
    render();
    return;
  }
  const focusKey = active.getAttribute('data-focus');
  const card = active.closest('[data-card]');
  const cardKey = card ? card.getAttribute('data-card') : null;
  const selection = typeof active.selectionStart === 'number'
    ? [active.selectionStart, active.selectionEnd]
    : null;
  render();
  // A control that survived the render still has the focus.
  if (root.contains(active)) return;
  let next = focusKey ? root.querySelector('[data-focus="' + focusKey + '"]') : null;
  if (!next && cardKey) {
    const same = root.querySelector('[data-card="' + cardKey + '"]');
    next = same ? same.querySelector('[data-focus]') : null;
  }
  if (!next) next = root.querySelector('.screen-title');
  if (!next || typeof next.focus !== 'function') return;
  next.focus({ preventScroll: true });
  if (selection && next.getAttribute('data-focus') === focusKey
    && typeof next.setSelectionRange === 'function') {
    next.setSelectionRange(selection[0], selection[1]);
  }
}

export function loadingPanel(label, extraClass) {
  return el('div', { class: 'panel panel-loading' + (extraClass ? ' ' + extraClass : ''), role: 'status', 'aria-busy': 'true' }, [
    el('span', { class: 'spinner', 'aria-hidden': 'true' }),
    el('p', { class: 'panel-text', text: label }),
  ]);
}

export function emptyPanel(text, extraClass) {
  return el('div', { class: 'panel panel-empty' + (extraClass ? ' ' + extraClass : ''), role: 'status' }, [
    el('p', { class: 'panel-text', text }),
  ]);
}

export function errorPanel(code, onRetry) {
  const children = [el('p', { class: 'panel-text error-text', text: describeError(code) })];
  if (typeof onRetry === 'function') {
    children.push(button(t('common.retry'), { variant: 'secondary', icon: 'retry', onClick: onRetry }));
  }
  return el('div', { class: 'panel panel-error', role: 'alert' }, children);
}

export function warningPanel(text) {
  return el('p', { class: 'warning-text', role: 'note', text });
}

/* A name inside a sentence keeps its own direction and cannot reorder the sentence. */
export function isolate(text) {
  return '\u2068' + text + '\u2069';
}

export function announce(text) {
  const region = document.getElementById('live-region');
  if (!region) return;
  region.textContent = '';
  region.textContent = text;
}

const modalWatchers = new Set();

/* `watch` runs when a modal dialog covers the page; the returned call ends the watch. */
export function onModal(watch) {
  modalWatchers.add(watch);
  return () => modalWatchers.delete(watch);
}

export function showModal(dialog) {
  dialog.showModal();
  for (const watch of Array.from(modalWatchers)) watch();
}

export function askDialog(options) {
  return new Promise((resolve) => {
    const dialog = document.getElementById('dialog');
    if (!dialog) {
      resolve({ confirmed: false, value: '' });
      return;
    }
    clear(dialog);
    const titleId = uniqueId('dialog-title');
    const children = [el('h2', { id: titleId, class: 'dialog-title', text: options.title })];
    if (options.body) children.push(el('p', { class: 'dialog-text', text: options.body }));
    let input = null;
    if (options.input) {
      const inputId = uniqueId('dialog-input');
      children.push(el('label', { class: 'field-label', for: inputId, text: options.input.label }));
      input = el('input', {
        id: inputId,
        class: 'text-input',
        type: 'text',
        dir: 'auto',
        autocomplete: 'off',
        spellcheck: 'false',
        maxlength: options.input.maxLength || null,
      });
      input.value = options.input.value || '';
      children.push(input);
    }
    const errorNode = el('p', { class: 'field-error', role: 'alert', hidden: true });
    children.push(errorNode);
    let closed = false;
    let onCancel = null;
    const finish = (result) => {
      if (closed) return;
      closed = true;
      dialog.removeEventListener('cancel', onCancel);
      dialog.close();
      resolve(result);
    };
    onCancel = (event) => {
      event.preventDefault();
      finish({ confirmed: false, value: '' });
    };
    const cancelButton = button(options.cancelLabel || t('common.cancel'), {
      variant: 'ghost',
      onClick: () => finish({ confirmed: false, value: '' }),
    });
    const confirmButton = button(options.confirmLabel || t('common.confirm'), {
      variant: options.danger ? 'danger' : 'primary',
      focus: 'dialog-confirm',
      onClick: () => {
        const value = input ? input.value : '';
        if (options.input && typeof options.input.validate === 'function') {
          const problem = options.input.validate(value);
          if (problem) {
            errorNode.textContent = problem;
            errorNode.hidden = false;
            if (input) input.focus();
            return;
          }
        }
        finish({ confirmed: true, value });
      },
    });
    children.push(el('div', { class: 'dialog-actions' }, [cancelButton, confirmButton]));
    dialog.appendChild(el('div', { class: 'dialog-body' }, children));
    dialog.setAttribute('aria-labelledby', titleId);
    dialog.addEventListener('cancel', onCancel);
    if (input) {
      input.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && !event.isComposing) {
          event.preventDefault();
          confirmButton.click();
        }
      });
    }
    showModal(dialog);
    if (input) input.focus();
    else if (options.danger) cancelButton.focus();
    else confirmButton.focus();
  });
}
