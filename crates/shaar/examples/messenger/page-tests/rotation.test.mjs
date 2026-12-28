// The address change: start, progress, its actions, a contact who moves, the notices,
// and the inbox of incoming contact requests under its address.
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  advance, answer, body, dialog, focused, lastSent, sentCount, settled,
  K1, K2, R_ADDR, R_FIRST, reqKey, reqRow, view,
} from './standin.mjs';
import * as state from '../assets/scripts/state.js';
import * as strings from '../assets/scripts/strings/index.js';
import { isolate } from '../assets/scripts/dom.js';
import { createConversationScreen } from '../assets/scripts/screens/conversation.js';
import { createAddressesScreen } from '../assets/scripts/screens/addresses.js';
import { createRotationScreen } from '../assets/scripts/screens/rotation.js';
import { renderFollows } from '../assets/scripts/screens/rotation_progress.js';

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

function all(node, match, found = []) {
  if (match(node)) found.push(node);
  for (const child of node.childNodes) all(child, match, found);
  return found;
}

const byFocus = (root, focus) => root.find((node) => node.getAttribute('data-focus') === focus);
const byClass = (root, name) => root.find((node) => node.classList.contains(name));
const row = (root, rotationId, contactId) => root.find(
  (node) => node.getAttribute('data-card') === 'rotation:' + rotationId + ':' + contactId,
);
const buttons = (node) => all(node, (child) => child.tag === 'button');
const says = (node, text) => node.textContent.includes(text);
const rotation = () => state.getState().rotation;

const contact = (id, status = 'active', name = 'N' + id) => ({ id, name, state: status, fingerprint: id });
const contacts = (address, items) => ({ type: 'contacts', address_id: address, contacts: items });
const member = (id, progress) => ({ contact_id: id, name: 'N' + id, progress });
const group = (address, members, status = 'serving') => ({ address_id: address, state: status, contacts: members });

function item(id, address, groups, extra) {
  return Object.assign({
    rotation_id: id, address_id: address, window_end: 2000000000, source_state: 'serving', groups,
  }, extra);
}

const rotations = (...items) => ({ type: 'rotations', items });

/* A screen on the source address `address`; the new address is `address` + '9'. */
function screenOn(context, address, items = [contact('1'), contact('2')]) {
  state.applyEvent(rotations());
  state.setRotationStart({ addressId: null, status: 'idle', code: null });
  state.setRotation(Object.assign({}, rotation(), { addressId: null }));
  state.setSelectedAddress(address);
  state.applyEvent({
    type: 'addresses',
    addresses: [
      { id: address, name: 'Home', state: 'serving' },
      { id: address + '9', name: 'Work', state: 'serving' },
    ],
  });
  state.applyEvent(contacts(address, items));
  return mount(context, createRotationScreen);
}

function choose(root, id) {
  const box = byFocus(root, 'rotation:contact:' + id);
  box.checked = true;
  box.dispatch('change');
}

async function preview(root, address) {
  byFocus(root, 'rotation:preview').click();
  await answer(lastSent('rotation_preview'), {
    type: 'rotation_preview', address_id: address, groups: [], warnings: [],
  });
}

async function readyToStart(context, address) {
  const screen = screenOn(context, address);
  choose(screen.root, '1');
  await preview(screen.root, address);
  return screen;
}

test('Start sends rotation_start once with what was chosen', async (context) => {
  const first = screenOn(context, '10');
  choose(first.root, '1');
  choose(first.root, '2');
  byFocus(first.root, 'rotation:mode:one_new_key').dispatch('change');
  await preview(first.root, '10');
  const before = sentCount('rotation_start');
  byFocus(first.root, 'rotation:start').click();
  byFocus(first.root, 'rotation:start').click();
  const asked = lastSent('rotation_start');
  assert.deepEqual(asked, {
    id: asked.id, cmd: 'rotation_start', address_id: '10', chosen: ['1', '2'], grouping: { kind: 'one_new_key' },
  });
  // A screen opened again while the answer is awaited must not send it once more.
  first.close();
  const { root } = mount(context, createRotationScreen);
  byFocus(root, 'rotation:start').click();
  assert.equal(sentCount('rotation_start'), before + 1);
  await answer(asked, rotations(item('r10', '10', [group('109', [member('1', 'planned')])])));
  assert.equal(state.getState().rotationStart.status, 'idle');
  assert.deepEqual(rotation().chosen, []);
  assert.ok(!byFocus(root, 'rotation:start'));
  assert.ok(row(root, 'r10', '1'));
});

test('Start sends explicit groups as they were assigned', async (context) => {
  const { root } = screenOn(context, '11');
  choose(root, '1');
  choose(root, '2');
  byFocus(root, 'rotation:mode:partition').dispatch('change');
  byFocus(root, 'rotation:add-group').click();
  const select = byFocus(root, 'rotation:group:2');
  select.value = '2';
  select.dispatch('change');
  await preview(root, '11');
  byFocus(root, 'rotation:start').click();
  const asked = lastSent('rotation_start');
  assert.deepEqual(asked.grouping, { kind: 'partition', groups: [['1'], ['2']] });
  await answer(asked, rotations());
});

test('a refusal for lack of room is said in words and nothing is sent again by itself', async (context) => {
  const { root } = await readyToStart(context, '12');
  byFocus(root, 'rotation:start').click();
  const before = sentCount('rotation_start');
  await answer(lastSent('rotation_start'), { type: 'error', code: 'too_many_running' });
  assert.ok(says(root, t('rotation.no_room')));
  assert.ok(!buttons(root).some((node) => node.textContent === t('common.retry')));
  assert.equal(sentCount('rotation_start'), before);
  assert.deepEqual(rotation().chosen, ['1']);
  assert.equal(byFocus(root, 'rotation:start').getAttribute('aria-disabled'), null);
  choose(root, '2');
  assert.ok(!says(root, t('rotation.no_room')));
});

test('a contact who is kept out is named, at the preview and at the start', async (context) => {
  const { root } = await readyToStart(context, '25');
  const refusal = { type: 'error', code: 'contact_kept_out', contact_id: '1' };
  const named = t('rotation.kept_out', { name: isolate('N1') });
  byFocus(root, 'rotation:start').click();
  await answer(lastSent('rotation_start'), refusal);
  assert.ok(says(root, named));
  choose(root, '2');
  assert.ok(!says(root, named));
  byFocus(root, 'rotation:preview').click();
  await answer(lastSent('rotation_preview'), refusal);
  assert.ok(says(root, named));
  // Without a contact that is listed, the general text stands.
  byFocus(root, 'rotation:preview').click();
  await answer(lastSent('rotation_preview'), { type: 'error', code: 'contact_kept_out' });
  assert.ok(says(root, t('error.contact_kept_out')));
});

test('another refusal of a start shows its own text', async (context) => {
  const { root } = await readyToStart(context, '13');
  byFocus(root, 'rotation:start').click();
  await answer(lastSent('rotation_start'), { type: 'error', code: 'rotation_refused' });
  assert.ok(says(root, t('error.rotation_refused')));
});

test('the answer to a start leaves a plan changed meanwhile alone', async (context) => {
  const { root } = await readyToStart(context, '14');
  byFocus(root, 'rotation:start').click();
  const asked = lastSent('rotation_start');
  choose(root, '2');
  await answer(asked, rotations());
  assert.deepEqual(rotation().chosen, ['1', '2']);
  assert.equal(state.getState().rotationStart.status, 'idle');
});

test('a start without an answer times out and the late answer is dropped', async (context) => {
  const { root } = await readyToStart(context, '15');
  byFocus(root, 'rotation:start').click();
  const asked = lastSent('rotation_start');
  advance(15000);
  await settled();
  assert.ok(says(root, t('error.timeout')));
  await answer(asked, { type: 'error', code: 'internal' });
  assert.equal(state.getState().rotationStart.code, 'timeout');
  assert.ok(!says(root, t('error.internal')));
});

test('every state of a contact has its sentence and its actions', (context) => {
  const { root } = screenOn(context, '16');
  const cases = [
    ['planned', 'preparing', ['cancel', 'retire']],
    ['offered', 'offered', ['cancel', 'retire']],
    ['moved', 'moved', ['retire']],
    ['window_closed', 'window_closed', ['again', 'retire']],
    ['cancelled', 'cancelled', []],
    ['cut', 'retired', ['let_back']],
    ['moved_cut', 'moved_retired', []],
    ['a_later_state', 'unknown', []],
  ];
  for (const [progress, phase, actions] of cases) {
    state.applyEvent(rotations(item('r', '16', [group('169', [member('1', progress)])])));
    const line = row(root, 'r', '1');
    const name = isolate('N1');
    assert.ok(says(line, t('rotation.progress.' + phase, { name })), progress);
    assert.deepEqual(buttons(line).map((node) => node.textContent),
      actions.map((action) => t('rotation.action.' + action)), progress);
    for (const node of buttons(line)) assert.ok(node.getAttribute('aria-label').includes(name), progress);
  }
});

test('progress says until when, that the old address works and who shares an address', (context) => {
  const { root } = screenOn(context, '17');
  const date = new Date(2000000000000).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' });
  const until = t('rotation.progress.until', { date });
  state.applyEvent(rotations(item('r', '17', [group('179', [member('1', 'offered'), member('2', 'moved')])])));
  assert.ok(says(root, until));
  assert.ok(says(root, t('rotation.old_key_note')));
  assert.ok(says(root, t('rotation.progress.shared')));
  assert.ok(says(root, t('rotation.progress.from', { name: isolate('Home') })));
  assert.ok(says(root, t('rotation.progress.group', { name: isolate('Work') })));
  // Text times in milliseconds are the same moment; nothing waits after all moved.
  state.applyEvent(rotations(item('r', '17', [group('179', [member('1', 'offered')])], { window_end: '2000000000000' })));
  assert.ok(says(root, until));
  assert.ok(!says(root, t('rotation.progress.shared')));
  state.applyEvent(rotations(item('r', '17', [group('179', [member('1', 'moved')])])));
  assert.ok(!says(root, until));
});

test('a pause or a stop says what it holds up', (context) => {
  const { root } = screenOn(context, '18');
  const show = (source, target, members) => state.applyEvent(rotations(
    item('r', '18', [group('189', members, target)], { source_state: source }),
  ));
  const notes = () => [
    t('rotation.note.source_paused'),
    t('rotation.note.source_stopped', { count: 1 }),
    t('rotation.note.target_down'),
    t('rotation.note.target_waits'),
  ].map((text) => says(root, text));
  const both = [member('1', 'offered'), member('2', 'moved')];
  // The planning form above keeps its own note about the address it plans from.
  const onCard = () => says(byClass(root, 'rotation-card'), t('rotation.old_key_note'));
  show('serving', 'serving', both);
  assert.deepEqual(notes(), [false, false, false, false]);
  assert.ok(onCard());
  show('paused', 'serving', both);
  assert.deepEqual(notes(), [true, false, false, false]);
  show('stopped', 'serving', both);
  assert.deepEqual(notes(), [false, true, false, false]);
  const name = isolate('N1');
  assert.ok(says(root, t('rotation.progress.offered_held', { name })));
  assert.ok(!says(root, t('rotation.progress.offered', { name })));
  assert.ok(!onCard(), 'a stopped address does not keep working');
  show('serving', 'stopped', both);
  assert.deepEqual(notes(), [false, false, true, true]);
  show('serving', 'paused', [member('1', 'offered')]);
  assert.deepEqual(notes(), [false, false, false, true]);
  show('paused', 'serving', [member('2', 'moved')]);
  assert.deepEqual(notes(), [false, false, false, false]);
});

test('cancel names one contact, is sent once and shows a refusal', async (context) => {
  const { root } = screenOn(context, '19');
  state.applyEvent(rotations(item('r19', '19', [group('199', [member('1', 'offered')])])));
  const click = () => byFocus(root, 'rotation:cancel:r19:1').click();
  const before = sentCount('rotation_cancel');
  click();
  click();
  assert.equal(sentCount('rotation_cancel'), before + 1);
  const asked = lastSent('rotation_cancel');
  assert.deepEqual(asked, { id: asked.id, cmd: 'rotation_cancel', rotation_id: 'r19', contact_ids: ['1'] });
  await answer(asked, { type: 'error', code: 'contact_busy' });
  assert.ok(says(row(root, 'r19', '1'), t('error.contact_busy')));
  click();
  await answer(lastSent('rotation_cancel'), rotations(item('r19', '19', [group('199', [member('1', 'cancelled')])])));
  assert.ok(says(root, t('rotation.progress.cancelled', { name: isolate('N1') })));
  assert.ok(!says(root, t('error.contact_busy')));
});

test('letting a contact back names the old address and is sent once', async (context) => {
  const { root } = screenOn(context, '24');
  state.applyEvent(rotations(item('r24', '24', [group('249', [member('1', 'cut')])])));
  const before = sentCount('rotation_let_back');
  const click = () => byFocus(root, 'rotation:let_back:r24:1').click();
  dialog.open = false;
  click();
  click();
  assert.equal(dialog.open, false, 'nothing is asked');
  assert.equal(sentCount('rotation_let_back'), before + 1);
  const asked = lastSent('rotation_let_back');
  assert.deepEqual(asked, { id: asked.id, cmd: 'rotation_let_back', address_id: '24', contact_id: '1' });
  await answer(asked, { type: 'error', code: 'rotation_refused' });
  assert.ok(says(row(root, 'r24', '1'), t('error.rotation_refused')));
  click();
  await answer(lastSent('rotation_let_back'), rotations(item('r24', '24', [group('249', [member('1', 'cancelled')])])));
  assert.ok(says(root, t('rotation.progress.cancelled', { name: isolate('N1') })));
  assert.ok(!byFocus(root, 'rotation:let_back:r24:1'));
});

test('removing a contact who has not moved asks first and names the contact', async (context) => {
  const { root } = screenOn(context, '20');
  state.applyEvent(rotations(item('r20', '20', [group('209', [member('1', 'offered')])])));
  const before = sentCount('rotation_retire');
  const name = isolate('N1');
  byFocus(root, 'rotation:retire:r20:1').click();
  assert.equal(dialog.open, true);
  assert.ok(says(dialog, t('rotation.retire.title', { name })));
  assert.ok(says(dialog, t('rotation.retire.body', { name })));
  assert.equal(focused.textContent, t('common.cancel'), 'the safe choice has the focus');
  focused.click();
  await settled();
  assert.equal(sentCount('rotation_retire'), before);
  byFocus(root, 'rotation:retire:r20:1').click();
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  const asked = lastSent('rotation_retire');
  assert.deepEqual(asked, { id: asked.id, cmd: 'rotation_retire', rotation_id: 'r20', contact_id: '1' });
  await answer(asked, rotations(item('r20', '20', [group('209', [member('1', 'cut')])])));
  assert.ok(says(root, t('rotation.progress.retired', { name })));
});

test('removing a moved contact from the old address asks nothing', async (context) => {
  const { root } = screenOn(context, '21');
  state.applyEvent(rotations(item('r21', '21', [group('219', [member('1', 'moved')])])));
  dialog.open = false;
  byFocus(root, 'rotation:retire:r21:1').click();
  assert.equal(dialog.open, false);
  assert.equal(lastSent('rotation_retire').rotation_id, 'r21');
  await answer(lastSent('rotation_retire'), rotations());
});

test('a confirmation for a change that has gone sends nothing', async (context) => {
  const { root } = screenOn(context, '22');
  state.applyEvent(rotations(item('r22', '22', [group('229', [member('1', 'offered')])])));
  const before = sentCount('rotation_retire');
  byFocus(root, 'rotation:retire:r22:1').click();
  state.applyEvent(rotations());
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  assert.equal(sentCount('rotation_retire'), before);
});

test('Start again chooses the contact who did not connect', (context) => {
  const { root } = screenOn(context, '23');
  state.applyEvent(rotations(item('r23', '23', [group('239', [member('2', 'window_closed')])])));
  byFocus(root, 'rotation:again:r23:2').click();
  assert.equal(rotation().addressId, '23');
  assert.deepEqual(rotation().chosen, ['2']);
  assert.ok(focused === byClass(root, 'rotation-preview-button'), 'the next step has the focus');
});

const message = (id) => ({ id, state: 'delivered', direction: 'incoming', text: 'text ' + id });
const page = (address, ids) => ({
  type: 'conversation', address_id: address, contact_id: '5', messages: ids.map(message), has_more: false,
});
const moved = (from, to) => ({ type: 'contact_moved', from_address_id: from, to_address_id: to, contact_id: '5' });

function talkOn(context, address) {
  state.applyEvent(contacts(address, [contact('5', 'redirecting', 'Ada')]));
  state.openConversation(address, '5');
  return mount(context, createConversationScreen).root;
}

function write(root, text) {
  const box = byClass(root, 'composer-input');
  box.value = text;
  box.dispatch('input');
  return box;
}

const sendButton = (root) => byFocus(root, 'conv:send');

test('an open conversation survives the move of its contact, with its draft', async (context) => {
  const root = talkOn(context, '30');
  await answer(lastSent('conversation_page'), page('30', ['m1']));
  const box = write(root, 'half a sentence');
  const identity = state.screenIdentity(state.getState());
  state.applyEvent(moved('30', '31'));
  assert.equal(state.screenIdentity(state.getState()), identity, 'the shell keeps the screen');
  assert.ok(byClass(root, 'composer-input') === box, 'the box is not drawn anew');
  assert.equal(box.value, 'half a sentence');
  assert.equal(byClass(root, 'screen-title').textContent, 'Ada');
  assert.ok(says(root, 'text m1'));
  assert.equal(state.getState().conversations['30:5'], undefined);
  assert.equal(state.getState().selectedAddressId, '31');
  assert.equal(lastSent('conversation_page').address_id, '31');
  await answer(lastSent('conversation_page'), page('31', ['m1', 'm2']));
  assert.ok(says(root, 'text m2'));
  sendButton(root).click();
  assert.equal(lastSent('send_text').address_id, '31');
  assert.equal(lastSent('send_text').text, 'half a sentence');
  await answer(lastSent('send_text'), page('31', ['m2']));
});

test('a send and a page under way at the move do not leave the screen stuck', async (context) => {
  const root = talkOn(context, '32');
  const oldPage = lastSent('conversation_page');
  write(root, 'on the way');
  sendButton(root).click();
  const oldSend = lastSent('send_text');
  state.applyEvent(moved('32', '33'));
  const newPage = lastSent('conversation_page');
  assert.equal(newPage.address_id, '33');
  await answer(oldPage, page('32', ['m1']));
  assert.equal(state.getState().conversations['32:5'], undefined, 'the old one stays gone');
  await answer(newPage, page('33', ['m1']));
  await answer(oldSend, { type: 'message_state', address_id: '33', contact_id: '5', message_id: 'm1', state: 'read' });
  assert.equal(byClass(root, 'composer-input').value, '');
  assert.equal(sendButton(root).getAttribute('aria-busy'), null);
});

test('a move of a contact that is not open changes no screen', () => {
  state.navigate('contacts');
  state.setSelectedAddress('34');
  state.applyEvent(contacts('34', [contact('5'), contact('6')]));
  state.applyEvent(moved('34', '35'));
  assert.equal(state.getState().route, 'contacts');
  assert.equal(state.getState().selectedAddressId, '34');
  assert.deepEqual(state.getState().contacts['34'].items.map((entry) => entry.id), ['6']);
  assert.deepEqual(state.getState().contacts['35'].items.map((entry) => entry.id), ['5']);
});

test('a contact who changed address gives a notice until it is dismissed', () => {
  const host = document.createElement('div');
  state.applyEvent(contacts('40', [contact('7', 'active', 'Ada')]));
  const followed = (id, result) => state.applyEvent({
    type: 'contact_followed', address_id: '40', contact_id: id, result,
  });
  followed('7', 'followed');
  followed('8', 'refused_other_contact');
  followed('9', 'a_later_result');
  assert.equal(renderFollows(host, state.getState()), true);
  assert.equal(host.childNodes.length, 2);
  assert.ok(says(host, t('rotation.followed', { name: isolate('Ada') })));
  assert.ok(says(host, t('rotation.follow_refused', { name: isolate(t('conversation.contact_unknown')) })));
  assert.equal(renderFollows(host, state.getState()), false, 'nothing is announced twice');
  byFocus(host, 'follow:40:7').click();
  assert.equal(renderFollows(host, state.getState()), true);
  assert.equal(host.childNodes.length, 1);
  for (let id = 100; id < 120; id += 1) followed(String(id), 'followed');
  assert.equal(state.getState().follows.length, 8);
});

test('malformed and unknown answers are dropped, and nothing is logged', (context) => {
  const logged = [];
  for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    context.mock.method(console, level, (...values) => logged.push(values));
  }
  const { root } = screenOn(context, '41');
  for (const items of [null, 'x', [null, 3, {}, { rotation_id: 'a"b', address_id: '41' }]]) {
    assert.equal(state.applyEvent({ type: 'rotations', items }), true);
    assert.deepEqual(state.getState().rotations, []);
  }
  const odd = member('1', 'constructor');
  odd.name = '<img src=x>';
  odd.key = 'SECRET-KEY';
  state.applyEvent(rotations(
    item('r', '41', [null, { contacts: 'x' }, group('419', [null, {}, odd], 'toString')],
      { source_state: '__proto__', window_end: 'soon', secret: 'SECRET-KEY' }),
  ));
  assert.ok(says(root, t('rotation.progress.unknown', { name: isolate('<img src=x>') })));
  assert.ok(!says(root, 'SECRET-KEY'));
  assert.equal(all(root, (node) => node.tag === 'img').length, 0);
  state.applyEvent({ type: 'contact_moved', from_address_id: '41' });
  state.applyEvent({ type: 'contact_followed', address_id: '41', contact_id: '1', result: 'constructor' });
  assert.equal(state.applyEvent({ type: 'a_later_event' }), false);
  assert.deepEqual(logged, []);
});

const focusIn = (root, name) => byFocus(root, 'requests:' + R_ADDR + ':' + name);

function inboxOn(context) {
  state.applyEvent({
    type: 'addresses',
    addresses: [{ id: R_ADDR, name: 'Home', state: 'serving' }],
  });
  return mount(context, createAddressesScreen);
}

async function answered(context, rows = [reqRow(K1)]) {
  const screen = inboxOn(context);
  await answer(lastSent('requests_read'), view(rows));
  return screen;
}

async function acceptRow(root, keyText, name = 'Ada') {
  focusIn(root, 'accept:' + keyText).click();
  const input = all(dialog, (node) => node.tag === 'input')[0];
  input.value = name;
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  return lastSent('requests_accept');
}

test('a row shows the local fingerprint, the first local time and the full key folded away', async (context) => {
  const { root } = await answered(context, [reqRow(K1), reqRow(K2)]);
  assert.ok(says(root, t('screen.requests.title')));
  assert.ok(says(root, K1.slice(0, 16)), 'the short fingerprint is on the row');
  assert.ok(says(root, K1), 'the full key sits in the details');
  const when = new Date(R_FIRST).toLocaleString(strings.getLanguage(), {
    dateStyle: 'medium', timeStyle: 'short',
  });
  assert.ok(says(root, t('requests.first') + ': ' + when));
  const section = byClass(root, 'requests-section');
  assert.ok(byClass(section, 'request-details'));
  assert.ok(says(root, t('requests.compare')));
  const labels = buttons(section).map((node) => node.textContent);
  assert.deepEqual(labels, [
    t('requests.refresh'), t('requests.accept'), t('requests.refuse'),
    t('requests.accept'), t('requests.refuse'),
  ]);
});

test('the first read error is said with a retry, not an endless load', async (context) => {
  state.applyEvent({ type: 'addresses', addresses: [] });
  assert.equal(state.getState().requests[R_ADDR], undefined, 'the cache goes with the addresses');
  const { root } = inboxOn(context);
  assert.equal(focusIn(root, 'switch'), null, 'no checkbox before the data');
  assert.ok(!says(root, t('requests.action.off')));
  await answer(lastSent('requests_read'), { type: 'error', code: 'address_busy' });
  assert.ok(says(root, t('error.address_busy')));
  assert.ok(!byClass(root, 'requests-loading'), 'nothing loads forever');
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view([reqRow(K1)]));
  assert.ok(!says(root, t('error.address_busy')));
  assert.ok(focusIn(root, 'switch'), 'the checkbox arrives with the data');
});

test('the switch is sent once with its side, off keeps the rows and busy disables the box', async (context) => {
  const { root } = await answered(context);
  const box = focusIn(root, 'switch');
  assert.equal(box.checked, true);
  const before = sentCount('requests_switch');
  box.checked = false;
  box.dispatch('change');
  box.checked = false;
  box.dispatch('change');
  assert.equal(sentCount('requests_switch'), before + 1, 'nothing is sent twice');
  const asked = lastSent('requests_switch');
  assert.deepEqual(asked, { id: asked.id, cmd: 'requests_switch', address_id: R_ADDR, on: false });
  assert.notEqual(focusIn(root, 'switch').getAttribute('disabled'), null, 'the box is disabled while it saves');
  await answer(asked, view([reqRow(K1)], { on: false }));
  assert.ok(says(root, t('requests.action.on')), 'the label says what it does next');
  assert.ok(says(root, K1.slice(0, 16)), 'off retains the existing rows');
  assert.equal(focusIn(root, 'switch').getAttribute('disabled'), null, 'the box is back once saved');
  const again = focusIn(root, 'switch');
  again.checked = true;
  again.dispatch('change');
  assert.equal(lastSent('requests_switch').on, true, 'and it is switched on again');
  await answer(lastSent('requests_switch'), view([reqRow(K1)]));
});

test('accept asks for a name, refuses a blank one, waits long and says it is saving', async (context) => {
  const { root } = await answered(context);
  focusIn(root, 'accept:' + K1).click();
  assert.equal(dialog.open, true);
  assert.ok(says(dialog, t('requests.name')));
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  assert.equal(dialog.open, true, 'an empty name keeps the dialog open');
  assert.ok(says(dialog, t('addresses.rename.empty')));
  const input = all(dialog, (node) => node.tag === 'input')[0];
  input.value = '   ';
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  assert.equal(sentCount('requests_accept'), 0, 'a blank name is not sent either');
  input.value = 'Ada';
  byFocus(dialog, 'dialog-confirm').click();
  await settled();
  const asked = lastSent('requests_accept');
  assert.deepEqual(asked, { id: asked.id, cmd: 'requests_accept', address_id: R_ADDR, key: K1, name: 'Ada' });
  assert.ok(says(root, t('requests.saving')));
  advance(20000);
  await settled();
  assert.ok(says(root, t('requests.saving')), 'an accept is still saving past the ordinary timeout');
  await answer(asked, view([], { accepting: true }));
  assert.ok(says(root, t('requests.saving')), 'the accepting of the core keeps the saving said');
  assert.ok(!says(root, K1.slice(0, 16)), 'the accepted row is gone at once');
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view([]));
});

test('a late failed save warns of its key without a refresh, and a reopen reads again', async (context) => {
  const first = await answered(context);
  const asked = await acceptRow(first.root, K1);
  advance(20000);
  await answer(asked, view([], { may_be_accepted_on_restart: [K1] }));
  assert.ok(says(first.root, t('requests.failed')));
  assert.ok(says(first.root, K1), 'the affected key is shown in full');
  assert.equal(focusIn(first.root, 'accept:' + K1), null, 'the row is gone with its accept');
  const reads = sentCount('requests_read');
  first.close();
  const reopened = inboxOn(context);
  assert.equal(sentCount('requests_read'), reads + 1, 'the reopen reads again');
  await answer(lastSent('requests_read'), view([], { may_be_accepted_on_restart: [K1] }));
  assert.ok(says(reopened.root, t('requests.failed')), 'the warning survives a reopen');
});

test('a refusal dismisses the row with a retry, and the key may ask again', async (context) => {
  const { root } = await answered(context);
  const before = sentCount('requests_refuse');
  focusIn(root, 'refuse:' + K1).click();
  focusIn(root, 'refuse:' + K1).click();
  assert.equal(sentCount('requests_refuse'), before + 1);
  const asked = lastSent('requests_refuse');
  assert.deepEqual(asked, { id: asked.id, cmd: 'requests_refuse', address_id: R_ADDR, key: K1 });
  await answer(asked, { type: 'error', code: 'contact_busy' });
  assert.ok(says(root, t('error.contact_busy')));
  assert.ok(focusIn(root, 'refuse:' + K1), 'a retry is offered');
  focusIn(root, 'refuse:' + K1).click();
  await answer(lastSent('requests_refuse'), view([]));
  assert.ok(!says(root, t('error.contact_busy')));
  assert.ok(says(root, t('requests.again')), 'also when the last row is gone');
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view([reqRow(K1)]));
  assert.ok(focusIn(root, 'accept:' + K1), 'the refused key is a row again');
});

test('full and lost are loss counters, and an empty inbox says so', async (context) => {
  const { root } = await answered(context);
  const many = [];
  for (let n = 0; n < 32; n += 1) many.push(reqRow(reqKey(n)));
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view(many.slice(1)));
  assert.ok(!says(root, t('requests.full')), '31 rows are not full');
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view(many));
  assert.ok(says(root, t('requests.full')));
  assert.ok(!says(root, t('requests.lost')));
  focusIn(root, 'refresh').click();
  await answer(lastSent('requests_read'), view([], { full: '1', overflow: '2' }));
  assert.ok(!says(root, t('requests.full')), 'an empty inbox is never said to be full');
  assert.ok(says(root, t('requests.lost')));
  assert.ok(says(root, t('requests.empty')));
  state.applyEvent(view([]));
  assert.ok(!says(root, t('requests.lost')), 'a stale indicator goes with the next answer');
  assert.equal(state.applyEvent({ type: 'requests', address_id: R_ADDR, rows: [{ key: 'zz' }] }), false);
  assert.equal(state.applyEvent({ type: 'requests', on: true, rows: [] }), false);
  state.applyEvent(view([{ key: K1, first_ms: 'soon' }, null, { key: K2, first_ms: String(R_FIRST) }]));
  assert.deepEqual(state.getState().requests[R_ADDR].rows.map((entry) => entry.key), [K2]);
});

test('a section of an address that is gone shows nothing, sends nothing and leaves no cache', async (context) => {
  const { root } = inboxOn(context);
  const asked = lastSent('requests_read');
  const before = sentCount('requests_read');
  state.applyEvent({
    type: 'addresses',
    addresses: [{ id: '71', name: 'Work', state: 'serving' }],
  });
  await answer(asked, view([reqRow(K1)]));
  await settled();
  assert.equal(lastSent('requests_read').address_id, '71', 'the new address reads its inbox');
  assert.equal(sentCount('requests_read'), before + 1, 'the new address asks one read, a stale section no more');
  state.applyEvent(view([reqRow(K1)]));
  assert.ok(!says(root, K1.slice(0, 16)), 'the dead section ignores a state change');
  assert.equal(state.getState().requests[R_ADDR], undefined, 'no stale cache is kept');
  await answer(lastSent('requests_read'), view([reqRow(K1)], { address_id: '71' }));
});

test('the export refusal keeps its own sentence, and Hebrew reads right to left', async (context) => {
  const sentences = new Set();
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    const text = t('keys.error.acceptance_pending');
    assert.notEqual(text, 'keys.error.acceptance_pending', language);
    sentences.add(text);
  }
  assert.equal(sentences.size, 3, 'each language has its own sentence');
  assert.equal(strings.directionFor('he'), 'rtl');
  assert.equal(strings.directionFor('en'), 'ltr');
  strings.setLanguage('he');
  state.applyEvent({
    type: 'addresses',
    addresses: [{ id: '72', name: 'Home', state: 'serving' }],
  });
  const { root } = mount(context, createAddressesScreen);
  await answer(lastSent('requests_read'), view([reqRow(K1)], { address_id: '72' }));
  const fingerprint = byClass(root, 'request-fingerprint');
  assert.ok(fingerprint, 'the Hebrew row renders');
  assert.ok(says(fingerprint, K1.slice(0, 16)));
  assert.equal(fingerprint.getAttribute('dir'), 'ltr', 'the key is read left to right');
  assert.equal(strings.directionFor(strings.getLanguage()), 'rtl');
  strings.setLanguage('en');
});
