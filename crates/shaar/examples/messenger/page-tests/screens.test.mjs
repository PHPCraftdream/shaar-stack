// The screens with the stand-in; the shell is one subscription that updates the screen.
import assert from 'node:assert/strict';
import test from 'node:test';
import { answer, body, gateSent, lastSent, sentCount } from './standin.mjs';
import { createGate, RESET_WORD } from '../assets/scripts/vault/unlock.js';
import * as state from '../assets/scripts/state.js';
import * as strings from '../assets/scripts/strings/index.js';
import { createAddContactScreen } from '../assets/scripts/screens/add_contact/screen.js';
import { createAddressesScreen } from '../assets/scripts/screens/addresses.js';
import { createContactsScreen } from '../assets/scripts/screens/contacts.js';
import { isolate } from '../assets/scripts/dom.js';
import { createConversationScreen } from '../assets/scripts/screens/conversation.js';
import { createRotationScreen } from '../assets/scripts/screens/rotation.js';
import { createShareScreen } from '../assets/scripts/screens/share.js';

const { t } = strings;

function mount(context, factory) {
  const screen = factory();
  body.appendChild(screen.element);
  const stop = state.subscribe((value) => screen.update(value));
  let open = true;
  const close = () => {
    if (!open) return;
    open = false;
    stop();
    if (screen.dispose) screen.dispose();
    body.removeChild(screen.element);
  };
  context.after(close);
  screen.update(state.getState());
  return { root: screen.element, close };
}

const byFocus = (root, focus) => root.find((node) => node.getAttribute('data-focus') === focus);
const byClass = (root, name) => root.find((node) => node.classList.contains(name));
const retryButton = (root) => root.find((node) => node.tag === 'button'
  && node.textContent === t('common.retry'));
const imported = () => state.getState().imported;
const code = (value) => ({ type: 'share_imported', code: value, fingerprint: 'f ' + value });
const refusal = (value) => ({ type: 'error', code: value });

function addContact(context) {
  state.setImported({ status: 'idle', code: null, fingerprint: null, error: null });
  state.dismissNotice();
  return mount(context, createAddContactScreen);
}

function type(root, text) {
  const box = byFocus(root, 'add:code');
  box.value = text;
  box.dispatch('input');
}

async function check(root, text) {
  type(root, text);
  byFocus(root, 'add:check').click();
  await answer(lastSent('share_import'), code(text));
}

test('Add contact offers only the code that the box still holds', async (context) => {
  const { root } = addContact(context);
  await check(root, 'shaar-one');
  assert.equal(imported().code, 'shaar-one');
  assert.ok(byClass(root, 'imported-card'));
  type(root, 'shaar-two');
  assert.equal(imported().status, 'idle');
  assert.ok(!byClass(root, 'imported-card'));
});

test('the answer for a code the box no longer holds is not offered', async (context) => {
  const { root } = addContact(context);
  type(root, 'shaar-one');
  byFocus(root, 'add:check').click();
  const asked = lastSent('share_import');
  type(root, 'shaar-two');
  await answer(asked, code('shaar-one'));
  assert.equal(imported().status, 'idle');
  assert.ok(!byClass(root, 'imported-card'));
});

test('the picture wait ends with the screen', async (context) => {
  const screen = addContact(context);
  byFocus(screen.root, 'add:picture').click();
  const asked = lastSent('share_pick_picture');
  screen.close();
  await answer(asked, code('shaar-late'));
  assert.equal(imported().status, 'idle');
});

test('a cancelled picture choice shows no error', async (context) => {
  const { root } = addContact(context);
  byFocus(root, 'add:picture').click();
  await answer(lastSent('share_pick_picture'), refusal('dialog_cancelled'));
  assert.ok(!byClass(root, 'panel-error'));
  assert.ok(!byClass(root, 'panel-loading'));
  assert.equal(state.getState().notice, null);
});

test('retry after a failed picture choice chooses a picture again', async (context) => {
  const { root } = addContact(context);
  byFocus(root, 'add:picture').click();
  await answer(lastSent('share_pick_picture'), refusal('no_qr_code'));
  const pictures = sentCount('share_pick_picture');
  const checks = sentCount('share_import');
  retryButton(root).click();
  assert.equal(sentCount('share_pick_picture'), pictures + 1);
  assert.equal(sentCount('share_import'), checks);
});

test('retry after a failed code check checks the code again', async (context) => {
  const { root } = addContact(context);
  type(root, 'shaar-one');
  byFocus(root, 'add:check').click();
  await answer(lastSent('share_import'), refusal('internal'));
  const checks = sentCount('share_import');
  retryButton(root).click();
  assert.equal(sentCount('share_import'), checks + 1);
  assert.equal(lastSent('share_import').code, 'shaar-one');
});

async function shareScreen(context, address) {
  state.setRoute('share', { addressId: address });
  const screen = mount(context, createShareScreen);
  await answer(lastSent('share_export'), { type: 'share_code', address_id: address, code: 'shaar-own' });
  return screen;
}

const save = (root) => byFocus(root, 'share:save').click();
const shows = (root, key) => root.textContent.includes(t(key));

test('Save picture names the address and no path, one dialog at a time', async (context) => {
  const { root } = await shareScreen(context, 'saved');
  const before = sentCount('share_save_picture');
  save(root);
  save(root);
  assert.equal(sentCount('share_save_picture'), before + 1);
  const asked = lastSent('share_save_picture');
  assert.deepEqual(Object.keys(asked).sort(), ['address_id', 'cmd', 'id']);
  assert.equal(asked.address_id, 'saved');
  assert.ok(!shows(root, 'share.saved'));
  await answer(asked, { type: 'share_picture_saved', address_id: 'saved' });
  assert.ok(shows(root, 'share.saved'));
  assert.equal(byFocus(root, 'share:save').getAttribute('aria-disabled'), null);
});

test('a cancelled save says nothing and a failed one says why', async (context) => {
  const { root } = await shareScreen(context, 'refused');
  save(root);
  await answer(lastSent('share_save_picture'), refusal('dialog_cancelled'));
  assert.ok(!byClass(root, 'field-error'));
  assert.ok(!shows(root, 'share.saved'));
  for (const code of ['picture_not_saved', 'unsupported']) {
    save(root);
    await answer(lastSent('share_save_picture'), refusal(code));
    assert.equal(byClass(root, 'field-error').textContent, t('error.' + code));
  }
});

test('the save wait ends with the screen', async (context) => {
  const screen = await shareScreen(context, 'left');
  save(screen.root);
  const asked = lastSent('share_save_picture');
  screen.close();
  await answer(asked, { type: 'share_picture_saved', address_id: 'left' });
  assert.ok(!shows(screen.root, 'share.saved'));
});

const contact = (id, status = 'active') => ({ id, name: id, state: status, fingerprint: id });
const contacts = (address, items) => ({ type: 'contacts', address_id: address, contacts: items });
const rotation = () => state.getState().rotation;
const preview = (address) => ({ type: 'rotation_preview', address_id: address, groups: [], warnings: [] });

test('a contact with unread messages is marked, in words for a screen reader', (context) => {
  context.after(() => strings.setLanguage('en'));
  state.setSelectedAddress('unread');
  state.applyEvent({ type: 'addresses', addresses: [{ id: 'unread', name: 'unread', state: 'serving' }] });
  const counted = (unread) => state.applyEvent(contacts('unread', [Object.assign(contact('a'), { unread })]));
  counted(undefined);
  const { root } = mount(context, createContactsScreen);
  assert.ok(!byClass(root, 'unread-badge'));
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    for (const [unread, seen, said] of [
      ['1', '1', t('contacts.unread', { count: 1 })],
      ['99', '99', t('contacts.unread', { count: 99 })],
      ['100', '99+', t('contacts.unread_over', { limit: 99 })],
    ]) {
      counted(unread);
      const [number, words] = byClass(root, 'unread-badge').childNodes;
      assert.equal(number.textContent, seen);
      assert.equal(number.getAttribute('aria-hidden'), 'true');
      assert.ok(words.classList.contains('visually-hidden'));
      assert.equal(words.textContent, said);
      assert.ok(!said.startsWith('contacts.'), language + ' lacks the text');
    }
  }
  // What follows the conversation_read of the conversation.
  counted(undefined);
  assert.ok(!byClass(root, 'unread-badge'));
});

const addresses = (...ids) => ({
  type: 'addresses',
  addresses: ids.map((id) => ({ id, name: id, state: 'serving' })),
});
const unreadContacts = (address, ...counts) => contacts(address, counts.map((unread, at) => (
  Object.assign(contact(address + at), { unread })
)));
const summed = (name, count) => t('contacts.address_unread', { name: isolate(name), count });

test('each address of the selector carries the unread sum of its contacts', (context) => {
  context.after(() => strings.setLanguage('en'));
  state.setSelectedAddress('sum-a');
  state.applyEvent(addresses('sum-a', 'sum-b'));
  state.applyEvent(unreadContacts('sum-a', '0'));
  state.applyEvent(unreadContacts('sum-b', '0', '0'));
  const { root } = mount(context, createContactsScreen);
  const said = () => byFocus(root, 'contacts:address').childNodes.map((option) => option.textContent);
  assert.deepEqual(said(), ['sum-a', 'sum-b']);

  // A message arrives for the address that is not shown.
  state.applyEvent(unreadContacts('sum-b', '2', '1'));
  assert.deepEqual(said(), ['sum-a', summed('sum-b', 3)]);
  state.applyEvent(unreadContacts('sum-b', '0', '1'));
  assert.deepEqual(said(), ['sum-a', summed('sum-b', 1)]);
  state.applyEvent(unreadContacts('sum-b', '98', '2'));
  const over = () => t('contacts.address_unread_over', { name: isolate('sum-b'), limit: 99 });
  assert.equal(said()[1], over());
  for (const language of ['ru', 'he', 'en']) {
    strings.setLanguage(language);
    state.setUiLanguage(language);
    assert.equal(said()[1], over());
    assert.ok(!said()[1].startsWith('contacts.'), language + ' lacks the text');
  }
  state.applyEvent(unreadContacts('sum-b', '0', '0'));
  assert.deepEqual(said(), ['sum-a', 'sum-b']);
});

test('the address selector keeps its element while the list under it changes', (context) => {
  state.setSelectedAddress('keep-a');
  state.applyEvent(addresses('keep-a', 'keep-b'));
  state.applyEvent(unreadContacts('keep-a', '0'));
  state.applyEvent(unreadContacts('keep-b', '0'));
  const { root } = mount(context, createContactsScreen);
  const select = byFocus(root, 'contacts:address');
  const field = select.parentNode;
  const options = Array.from(select.childNodes);
  const put = select.inserted.length;
  const kept = () => {
    assert.equal(byFocus(root, 'contacts:address'), select);
    // Never taken out of the page and put back.
    assert.equal(root.inserted.filter((node) => node === field).length, 1);
    assert.equal(select.inserted.length, put);
    options.forEach((option, at) => assert.equal(select.childNodes[at], option));
  };

  state.applyEvent(unreadContacts('keep-a', '0'));
  kept();
  state.applyEvent(unreadContacts('keep-b', '4'));
  kept();
  assert.equal(options[1].textContent, summed('keep-b', 4));
  state.setSelectedAddress('keep-b');
  kept();
  assert.equal(select.value, 'keep-b');
  assert.equal(root.childNodes.length, 3);

  // A new address replaces the options, in the same selector.
  state.applyEvent(addresses('keep-a', 'keep-b', 'keep-c'));
  assert.equal(byFocus(root, 'contacts:address'), select);
  assert.equal(select.childNodes.length, 3);
  assert.equal(select.value, 'keep-b');
  state.applyEvent(addresses());
  assert.ok(!byFocus(root, 'contacts:address'));
  assert.ok(root.textContent.includes(t('contacts.no_addresses')));
});

test('a contact shows how its dialed session runs, and nothing without one', (context) => {
  context.after(() => strings.setLanguage('en'));
  state.setSelectedAddress('reached');
  state.applyEvent({ type: 'addresses', addresses: [{ id: 'reached', name: 'reached', state: 'serving' }] });
  const reached = (path) => state.applyEvent(contacts('reached', [Object.assign(contact('a'), { path })]));
  reached(undefined);
  const { root } = mount(context, createContactsScreen);
  assert.ok(!byClass(root, 'contact-path'));
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    for (const path of ['direct', 'standby']) {
      reached(path);
      const said = byClass(root, 'contact-path').textContent;
      assert.equal(said, t('contacts.path.' + path));
      assert.ok(!said.startsWith('contacts.'), language + ' lacks the text');
    }
  }
  reached(undefined);
  assert.ok(!byClass(root, 'contact-path'));
});

function rotationScreen(context, address) {
  state.setRotation(Object.assign({}, rotation(), { addressId: null }));
  state.setSelectedAddress(address);
  state.applyEvent({ type: 'addresses', addresses: [{ id: address, name: address, state: 'serving' }] });
  state.applyEvent(contacts(address, [contact('a'), contact('b')]));
  return mount(context, createRotationScreen).root;
}

function choose(root, id) {
  const box = byFocus(root, 'rotation:contact:' + id);
  box.checked = true;
  box.dispatch('change');
}

test('the preview of an unchanged selection is shown', async (context) => {
  const root = rotationScreen(context, 'kept');
  choose(root, 'a');
  byFocus(root, 'rotation:preview').click();
  await answer(lastSent('rotation_preview'), preview('kept'));
  assert.equal(rotation().status, 'ready');
  assert.ok(byClass(root, 'preview-card'));
});

test('a late rotation preview for a changed selection is dropped', async (context) => {
  const root = rotationScreen(context, 'changed');
  choose(root, 'a');
  byFocus(root, 'rotation:preview').click();
  const asked = lastSent('rotation_preview');
  choose(root, 'b');
  await answer(asked, preview('changed'));
  assert.equal(rotation().preview, null);
  assert.equal(rotation().status, 'idle');
});

test('a late rotation refusal for a changed selection is dropped', async (context) => {
  const root = rotationScreen(context, 'refused');
  choose(root, 'a');
  byFocus(root, 'rotation:preview').click();
  const asked = lastSent('rotation_preview');
  choose(root, 'b');
  await answer(asked, refusal('rotation_refused'));
  assert.equal(rotation().status, 'idle');
  assert.equal(rotation().error, null);
});

test('a blocked contact leaves the rotation selection', (context) => {
  const root = rotationScreen(context, 'blocked');
  choose(root, 'a');
  choose(root, 'b');
  state.applyEvent(contacts('blocked', [contact('a'), contact('b', 'blocked')]));
  assert.deepEqual(rotation().chosen, ['a']);
  assert.deepEqual(Object.keys(rotation().assignments), ['a']);
});

test('a changed message does not move the later ones', async (context) => {
  const message = (id, status) => ({ id, state: status, direction: 'outgoing', text: id });
  const page = (middle) => ({
    type: 'conversation',
    address_id: 'talk',
    contact_id: 'c',
    messages: [message('m1', 'read'), message('m2', middle), message('m3', 'queued'), message('m4', 'queued')],
    has_more: false,
  });
  state.openConversation('talk', 'c');
  const { root } = mount(context, createConversationScreen);
  await answer(lastSent('conversation_page'), page('queued'));
  const list = byClass(root, 'messages');
  const before = list.childNodes.slice();
  list.inserted.length = 0;
  const stateNode = byClass(before[1], 'message-state');
  state.applyEvent(page('delivered'));
  const after = list.childNodes;
  assert.equal(after.length, 4);
  // Booleans and names only: a diff of two node graphs would not fit in memory.
  assert.deepEqual(after.map((node, at) => node === before[at]), [true, true, true, true]);
  assert.equal(list.inserted.length, 0, 'nothing is put into the log again');
  assert.ok(byClass(before[1], 'message-state') === stateNode, 'only the state text changes');
  assert.equal(stateNode.textContent, t('state.message.delivered'));
  assert.equal(before[1].dataset.state, 'delivered');
});

function gate(context) {
  gateSent.length = 0;
  const root = globalThis.document.createElement('div');
  body.appendChild(root);
  context.after(() => body.removeChild(root));
  let opened = 0;
  createGate(root, () => { opened += 1; }, body);
  const tell = (screen, error = '') => globalThis.window.shaarVault.receive({ screen, error });
  const fill = (name, value) => { byFocus(root, 'vault:' + name).value = value; };
  const press = (name) => byFocus(root, 'vault:' + name).click();
  const problem = () => {
    const node = byClass(root, 'field-error');
    return node ? node.textContent : '';
  };
  return { root, tell, fill, press, problem, opened: () => opened };
}

test('a new store wants the password twice and empties the boxes', (context) => {
  const { root, tell, fill, press, problem } = gate(context);
  assert.deepEqual(gateSent, ['vault:status']);
  tell('create');
  press('create');
  assert.equal(problem(), t('vault.error.empty'));
  fill('password', 'one');
  fill('repeat', 'two');
  press('create');
  assert.equal(problem(), t('vault.error.mismatch'));
  assert.equal(gateSent.length, 1);
  fill('password', 'secret words');
  fill('repeat', 'secret words');
  const box = byFocus(root, 'vault:password');
  press('create');
  assert.equal(box.value, '');
  assert.equal(gateSent.at(-1), 'vault:create\nsecret words');
  assert.ok(!byFocus(root, 'vault:password'));
});

test('a start without a password is a second, warned choice', (context) => {
  const { root, tell, press } = gate(context);
  tell('create');
  press('without');
  assert.equal(gateSent.length, 1);
  assert.equal(byClass(root, 'warning-text').textContent, t('vault.open.warning'));
  press('confirm-open');
  assert.equal(gateSent.at(-1), 'vault:create_open');
});

test('a wrong password is told and the open answer ends the gate', (context) => {
  const { root, tell, fill, press, problem, opened } = gate(context);
  tell('unlock');
  fill('password', 'bad');
  press('unlock');
  assert.equal(gateSent.at(-1), 'vault:unlock\nbad');
  tell('unlock', 'wrong');
  assert.equal(problem(), t('vault.error.wrong'));
  assert.equal(byFocus(root, 'vault:password').value, '');
  tell('open');
  tell('open');
  assert.equal(opened(), 1);
  assert.equal(root.childNodes.length, 0);
});

test('starting over needs the typed word', (context) => {
  const { tell, fill, press, problem } = gate(context);
  tell('unlock');
  press('forgot');
  fill('word', 'start over');
  press('reset');
  assert.equal(problem(), t('vault.error.unconfirmed'));
  assert.equal(gateSent.length, 1);
  fill('word', RESET_WORD);
  press('reset');
  assert.equal(gateSent.at(-1), 'vault:reset\n' + RESET_WORD);
});

test('a refused store offers only to ask again', (context) => {
  const { root, tell, press, problem } = gate(context);
  tell('stopped', 'in_use');
  assert.equal(problem(), t('vault.error.in_use'));
  assert.ok(!byFocus(root, 'vault:password'));
  press('retry');
  assert.equal(gateSent.at(-1), 'vault:status');
});

test('damaged data can be set aside with the same typed word', (context) => {
  const { root, tell, fill, press, problem } = gate(context);
  tell('stopped', 'damaged');
  press('start-over');
  press('back');
  assert.equal(problem(), t('vault.error.damaged'));
  press('start-over');
  fill('word', RESET_WORD);
  press('reset');
  assert.equal(gateSent.at(-1), 'vault:reset\n' + RESET_WORD);
  tell('stopped', 'in_use');
  assert.equal(problem(), t('vault.error.in_use'));
  assert.ok(byFocus(root, 'vault:word'));
  tell('create');
  assert.ok(byFocus(root, 'vault:repeat'));
});

test('damaged data behind a password names the start over, also after back', (context) => {
  const { root, tell, press, problem } = gate(context);
  const offer = () => byFocus(root, 'vault:forgot').textContent;
  tell('unlock');
  assert.equal(offer(), t('vault.unlock.forgot'));
  tell('unlock', 'damaged');
  assert.equal(offer(), t('vault.reset.title'));
  press('forgot');
  press('back');
  assert.equal(problem(), t('vault.error.damaged'));
  assert.equal(offer(), t('vault.reset.title'));
});

test('the open window changes the password and keeps none of it', (context) => {
  gateSent.length = 0;
  const root = globalThis.document.createElement('div');
  const host = globalThis.document.createElement('div');
  body.appendChild(host);
  context.after(() => body.removeChild(host));
  const screen = createGate(root, () => {}, host);
  // The number of the newest change the page posted.
  const asked = () => Number((gateSent.at(-1) || '').split('\n')[1]);
  const tell = (name, error = '', request = asked()) => globalThis.window.shaarVault
    .receive({ screen: name, error, request });
  const passwords = () => gateSent.at(-1).replace(/^vault:change\n\d+\n/, '');
  const box = (name) => byFocus(host, 'vault:' + name);
  const problem = () => {
    const node = byClass(host, 'field-error');
    return node ? node.textContent : '';
  };
  const submit = (old, next, repeated) => {
    box('current').value = old;
    box('new').value = next;
    box('repeat').value = repeated;
    const current = box('current');
    box('change').click();
    assert.equal(current.value, '');
  };
  tell('open');
  screen.changePassword();
  assert.equal(byClass(host, 'warning-text').textContent, t('vault.change.copies'));
  submit('old', '', '');
  assert.equal(problem(), t('vault.error.empty'));
  submit('old', 'one', 'two');
  assert.equal(problem(), t('vault.error.mismatch'));
  assert.deepEqual(gateSent, ['vault:status']);

  submit('bad', 'next', 'next');
  assert.equal(passwords(), 'bad\nnext');
  tell('changed', '', asked() + 1);
  assert.ok(!box('close') && !box('current'), 'the answer to another request is ignored');
  assert.ok(!box('current') && !box('cancel'), 'nothing to press while the core works');
  tell('changed', 'wrong');
  assert.equal(problem(), t('vault.error.wrong'));

  // A store without a password: the current one stays empty.
  submit('', 'next', 'next');
  assert.equal(passwords(), '\nnext');
  tell('changed');
  assert.equal(problem(), '');
  assert.equal(byClass(host, 'warning-text').textContent, t('vault.change.copies'));
  box('close').click();
  assert.equal(host.childNodes.length, 0);

  // Cancel leaves no password behind in the boxes it drops.
  screen.changePassword();
  const typed = ['current', 'new', 'repeat'].map(box);
  for (const input of typed) input.value = 'secret';
  box('cancel').click();
  assert.deepEqual(typed.map((input) => input.value), ['', '', '']);

  // Not confirmed by the disk: told, and shown as made.
  screen.changePassword();
  submit('old', 'next', 'next');
  tell('changed', 'unsynced');
  assert.equal(problem(), t('vault.change.unsynced'));
  assert.ok(box('close') && !box('current'));
  box('close').click();
  // A late answer finds no dialog.
  tell('changed', 'failed');
  assert.equal(host.childNodes.length, 0);
});

test('the router setting is off until the core says on, and a change is asked of it', async (context) => {
  state.applyEvent(addresses('router-a'));
  const { root } = mount(context, createAddressesScreen);
  const box = () => byFocus(root, 'addresses:router');
  assert.ok(!box().checked);
  assert.ok(root.textContent.includes(t('addresses.router.hint')));
  box().checked = true;
  box().dispatch('change');
  const asked = lastSent('router_mapping_set');
  assert.equal(asked.enabled, true);
  // Until the core answers, the box shows what is saved.
  assert.ok(!box().checked);
  await answer(asked, Object.assign(addresses('router-a'), { router_mapping: true }));
  assert.equal(box().checked, true);
  box().checked = false;
  box().dispatch('change');
  await answer(lastSent('router_mapping_set'), refusal('internal'));
  assert.equal(box().checked, true);
  assert.ok(byClass(root, 'panel-error'));
});

function keysDialog(context) {
  state.applyEvent({ type: 'rotations', items: [] });
  gateSent.length = 0;
  const root = globalThis.document.createElement('div');
  const host = globalThis.document.createElement('div');
  body.appendChild(host);
  context.after(() => body.removeChild(host));
  const screen = createGate(root, () => {}, host);
  globalThis.window.shaarVault.receive({ screen: 'open', error: '' });
  screen.keysBackup();
  const box = (name) => byFocus(host, 'vault:' + name);
  const asked = () => Number(gateSent.at(-1).split('\n')[1]);
  const tell = (error, counts = {}, request = asked()) => globalThis.window.shaarVault
    .receive({ screen: 'keys', error, request, ...counts });
  const submit = (...values) => {
    const boxes = ['keys-password', 'keys-repeat'].slice(0, values.length).map(box);
    boxes.forEach((input, at) => { input.value = values[at]; });
    box('keys-run').click();
    assert.deepEqual(boxes.map((input) => input.value), values.map(() => ''));
  };
  const problem = () => {
    const node = byClass(host, 'field-error');
    return node ? node.textContent : '';
  };
  return { host, box, tell, submit, problem };
}

test('the keys are exported under a password typed twice', (context) => {
  const { host, box, tell, submit, problem } = keysDialog(context);
  const notes = ['history', 'forgotten', 'guess', 'one_device', 'stopped'];
  for (const name of notes) assert.ok(host.textContent.includes(t('keys.note.' + name)), name);
  box('keys-export').click();
  assert.ok(!host.textContent.includes(t('keys.note.unfinished')));
  submit('', '');
  assert.equal(problem(), t('vault.error.empty'));
  submit('one', 'two');
  assert.equal(problem(), t('vault.error.mismatch'));
  assert.deepEqual(gateSent, ['vault:status']);

  submit('hush', 'hush');
  assert.match(gateSent.at(-1), /^vault:keys_export\n\d+\nhush$/);
  assert.ok(!box('keys-run') && !box('keys-back'), 'nothing to press while the core works');
  tell('', {}, -1);
  assert.ok(!box('keys-close'), 'the answer to another request is ignored');
  tell('cancelled');
  assert.equal(problem(), '');
  assert.equal(box('keys-password').value, '');
  submit('hush', 'hush');
  tell('');
  assert.ok(host.textContent.includes(t('keys.exported')));
  assert.ok(!host.textContent.includes('hush'));
  box('keys-close').click();
  assert.equal(host.childNodes.length, 0);
});

test('an import asks for the password once and shows the counts', (context) => {
  const { host, box, tell, submit, problem } = keysDialog(context);
  box('keys-import').click();
  assert.ok(!box('keys-repeat'));
  submit('');
  assert.equal(problem(), t('vault.error.empty'));
  submit('hush');
  assert.match(gateSent.at(-1), /^vault:keys_import\n\d+\nhush$/);
  tell('', { addresses: 4, contacts: 5, skipped: 6 });
  const counts = { addresses: 4, contacts: 5, skipped: 6 };
  assert.ok(host.textContent.includes(t('keys.imported', counts)));
});

test('every refusal of the keys has its text in every language', (context) => {
  const { box, tell, submit, problem } = keysDialog(context);
  context.after(() => strings.setLanguage('en'));
  box('keys-import').click();
  const codes = ['busy', 'wrong', 'newer', 'too_large', 'limit', 'unavailable', 'acceptance_pending', 'failed'];
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    for (const code of codes) {
      submit('hush');
      tell(code);
      assert.equal(problem(), t('keys.error.' + code), language + ' ' + code);
      assert.notEqual(problem(), 'keys.error.' + code);
    }
  }
  // Closing drops what was typed.
  const typed = box('keys-password');
  typed.value = 'hush';
  box('keys-back').click();
  assert.equal(typed.value, '');
});

test('an unfinished key change is told before an export', (context) => {
  const contacts = [{ contact_id: '1', name: 'Ada', progress: 'offered' }];
  // The dialog helper starts from no rotations, so the change is told after it.
  const { host, box } = keysDialog(context);
  state.applyEvent({
    type: 'rotations',
    items: [{ rotation_id: '0a', address_id: '1', groups: [{ address_id: '2', contacts }] }],
  });
  context.after(() => state.applyEvent({ type: 'rotations', items: [] }));
  box('keys-export').click();
  assert.ok(host.textContent.includes(t('keys.note.unfinished')));
});
