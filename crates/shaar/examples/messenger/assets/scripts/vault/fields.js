// The controls that the password screens share.
import { button, el, uniqueId } from '../dom.js';

const MAX_PASSWORD = 256;

export function passwordBox(name, label, type) {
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

export function action(name, label, variant, onClick) {
  return button(label, { variant, focus: 'vault:' + name, onClick });
}

export function onEnter(input, run) {
  input.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' || event.isComposing) return;
    event.preventDefault();
    run();
  });
}
