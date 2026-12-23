// The logic of state.js and bridge.js. Namespace imports: a missing export fails its own
// case, not the whole file.
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  advance, answer, body, lastSent, outcome, sentCount, settled, withoutCore,
} from './standin.mjs';
import * as bridge from '../assets/scripts/bridge.js';
import * as state from '../assets/scripts/state.js';
import * as strings from '../assets/scripts/strings/index.js';
import { createContactsScreen } from '../assets/scripts/screens/contacts.js';
import { createConversationScreen } from '../assets/scripts/screens/conversation.js';

const message = (id, status = 'queued') => ({ id, state: status, direction: 'outgoing', text: id });

function page(address, messages, hasMore = false) {
  return { type: 'conversation', address_id: address, contact_id: 'c', messages, has_more: hasMore };
}

/* A conversation on an address of its own, so that cases share no cache. */
function open(address, messages, hasMore) {
  state.openConversation(address, 'c');
  state.applyEvent(page(address, messages, hasMore));
}

const cache = (address) => state.getState().conversations[address + ':c'];
const ids = (address) => cache(address).messages.map((entry) => entry.id);
const states = (address) => cache(address).messages.map((entry) => entry.state);

test('a newest page that shares no id replaces the cache and takes has_more', () => {
  open('gap', [message('m1'), message('m2')], false);
  state.applyEvent(page('gap', [message('m8'), message('m9')], true));
  assert.deepEqual(ids('gap'), ['m8', 'm9']);
  assert.equal(cache('gap').hasMore, true);
});

test('a newest page that shares an id joins the cache and keeps what it knew of older ones', () => {
  open('join', [message('m1'), message('m2')], false);
  state.applyEvent(page('join', [message('m2'), message('m3')], true));
  assert.deepEqual(ids('join'), ['m1', 'm2', 'm3']);
  assert.equal(cache('join').hasMore, false);
});

test('an older page goes in front of the cache it was asked for', async () => {
  open('older', [message('m5'), message('m6')], true);
  state.loadConversation('older', 'c', 'm5');
  await answer(lastSent('conversation_page'), page('older', [message('m3'), message('m4')], false));
  assert.deepEqual(ids('older'), ['m3', 'm4', 'm5', 'm6']);
  assert.equal(cache('older').hasMore, false);
  assert.equal(cache('older').loadingOlder, false);
});

test('a late older page is dropped after the cache was replaced', async () => {
  open('late', [message('m5'), message('m6')], true);
  state.loadConversation('late', 'c', 'm5');
  const asked = lastSent('conversation_page');
  state.applyEvent(page('late', [message('m9')], true));
  await answer(asked, page('late', [message('m3'), message('m4')], false));
  assert.deepEqual(ids('late'), ['m9']);
  assert.equal(cache('late').hasMore, true);
  assert.equal(cache('late').loadingOlder, false);
});

test('an older copy of a page never moves a message state backwards', () => {
  open('back', [message('m1', 'read'), message('m2', 'delivered'), message('m3', 'queued')]);
  state.applyEvent(page('back', [message('m1', 'delivered'), message('m2', 'queued'), message('m3', 'delivered')]));
  assert.deepEqual(states('back'), ['read', 'delivered', 'delivered']);
});

test('message_state moves a message forwards only, and failed replaces no arrival', () => {
  open('event', [message('m1'), message('m2'), message('m3')]);
  const set = (id, status) => state.applyEvent({
    type: 'message_state', address_id: 'event', contact_id: 'c', message_id: id, state: status,
  });
  set('m1', 'read');
  set('m1', 'delivered');
  set('m1', 'failed');
  set('m2', 'delivered');
  set('m2', 'queued');
  set('m2', 'failed');
  set('m3', 'failed');
  assert.deepEqual(states('event'), ['read', 'delivered', 'failed']);
});

test('a page that says failed replaces no arrival', () => {
  open('failed', [message('m1', 'delivered'), message('m2', 'read'), message('m3', 'queued')]);
  state.applyEvent(page('failed', [message('m1', 'failed'), message('m2', 'failed'), message('m3', 'failed')]));
  assert.deepEqual(states('failed'), ['delivered', 'read', 'failed']);
});

test('a read mark is sent once per message', () => {
  const before = sentCount('conversation_read');
  state.markRead('mark', 'c', 'm1');
  state.markRead('mark', 'c', 'm1');
  state.markRead('mark', 'c', 'm2');
  state.markRead('mark', 'c', 'm2');
  state.markRead('mark', 'c', 'm1');
  assert.equal(sentCount('conversation_read') - before, 2);
});

test('a read mark the window could not take is sent again', () => {
  const before = sentCount('conversation_read');
  withoutCore(() => state.markRead('retry', 'c', 'm1'));
  state.markRead('retry', 'c', 'm1');
  assert.equal(sentCount('conversation_read') - before, 1);
});

test('a cancelled dialog is silent, another error raises the notice', () => {
  state.dismissNotice();
  state.applyEvent({ type: 'error', code: 'dialog_cancelled' });
  assert.equal(state.getState().notice, null);
  state.applyEvent({ type: 'error', code: 'internal' });
  assert.deepEqual(state.getState().notice, { code: 'internal' });
});

test('a save dialog has no time limit', async () => {
  const saving = outcome(bridge.request({ cmd: 'share_save_picture', address_id: 'a1' }));
  const asked = lastSent('share_save_picture');
  advance(60000);
  await answer(asked, { type: 'share_picture_saved', address_id: 'a1' });
  assert.equal(saving.state, 'resolved');
});

test('the answer to a picture choice is kept after more than 15 s', async () => {
  const picture = outcome(bridge.request({ cmd: 'share_pick_picture' }));
  const asked = lastSent('share_pick_picture');
  advance(60000);
  await settled();
  assert.equal(picture.state, 'pending');
  await answer(asked, { type: 'share_imported', code: 'x', fingerprint: 'f' });
  assert.equal(picture.state, 'resolved');
  assert.equal(picture.value.code, 'x');
});

test('any other request times out at 15 s', async () => {
  const listing = outcome(bridge.request({ cmd: 'page_ready' }));
  advance(14999);
  await settled();
  assert.equal(listing.state, 'pending');
  advance(1);
  await settled();
  assert.deepEqual([listing.state, listing.code], ['rejected', 'timeout']);
});

test('a caller that drops its signal ends the wait', async () => {
  const wait = new AbortController();
  const picture = outcome(bridge.request({ cmd: 'share_pick_picture' }, wait.signal));
  wait.abort();
  await settled();
  assert.deepEqual([picture.state, picture.code], ['rejected', 'dropped']);
});

test('an error without an id does not touch a pending request', async (t) => {
  const pushed = [];
  t.after(bridge.onPush((event) => pushed.push(event.code)));
  const listing = outcome(bridge.request({ cmd: 'page_ready' }));
  const asked = lastSent('page_ready');
  window.shaarBridge.receive(JSON.stringify({ type: 'error', code: 'internal' }));
  await settled();
  assert.equal(listing.state, 'pending');
  assert.deepEqual(pushed, ['internal']);
  await answer(asked, { type: 'addresses', addresses: [] });
  assert.equal(listing.state, 'resolved');
});

const { t } = strings;

function mount(context, factory) {
  const screen = factory();
  body.appendChild(screen.element);
  const stop = state.subscribe((value) => screen.update(value));
  context.after(() => {
    stop();
    if (screen.dispose) screen.dispose();
    body.removeChild(screen.element);
  });
  screen.update(state.getState());
  return screen.element;
}

/* An address in `addressState` with contact "c" as `more` shapes it. */
function chat(address, addressState, more) {
  state.applyEvent({ type: 'addresses', addresses: [{ id: address, name: address, state: addressState }] });
  const contact = Object.assign({ id: 'c', name: 'c', state: 'active', fingerprint: 'c' }, more);
  state.applyEvent({ type: 'contacts', address_id: address, contacts: [contact] });
}

const startButton = (root) => root.find((node) => node.getAttribute('data-focus') === 'conv:start');
const linkText = (root) => root.find((node) => node.classList.contains('conversation-link')).textContent;
const says = (...keys) => keys.map((key) => t(key)).join('');

test('a conversation says why nothing is sent and offers to start a stopped address', async (context) => {
  chat('why', 'stopped');
  state.openConversation('why', 'c');
  const root = mount(context, createConversationScreen);
  assert.ok(linkText(root).startsWith(t('chat.not_started')));
  const before = sentCount('address_start');
  startButton(root).click();
  startButton(root).click();
  assert.equal(sentCount('address_start'), before + 1);
  await answer(lastSent('address_start'), { type: 'error', code: 'start_failed' });
  assert.ok(linkText(root).includes(t('error.start_failed')));
  startButton(root).click();
  await answer(lastSent('address_start'), {
    type: 'addresses',
    addresses: [{ id: 'why', name: 'why', state: 'serving' }],
  });
  assert.equal(linkText(root), says('chat.not_connected', 'chat.both_add'));
  assert.ok(!startButton(root));

  chat('why', 'starting');
  assert.equal(linkText(root), t('chat.starting'));
  chat('why', 'paused');
  assert.equal(linkText(root), says('chat.not_connected', 'chat.paused_closed'));
  assert.ok(!startButton(root));
  chat('why', 'serving', { state: 'pending' });
  assert.equal(linkText(root), t('chat.not_accepted'));
  chat('why', 'serving', { state: 'blocked' });
  assert.equal(linkText(root), t('chat.blocked'));
});

test('a connected chat shows its path, and that the address may be paused', (context) => {
  context.after(() => strings.setLanguage('en'));
  chat('live', 'serving', { path: 'open' });
  state.openConversation('live', 'c');
  const root = mount(context, createConversationScreen);
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    state.setUiLanguage(language);
    for (const path of ['direct', 'standby', 'open']) {
      chat('live', 'serving', { path });
      assert.equal(linkText(root), says('chat.path.' + path, 'chat.may_pause'));
      assert.ok(!linkText(root).includes('chat.'), language + ' lacks a text');
    }
  }
  chat('live', 'paused', { path: 'direct' });
  assert.equal(linkText(root), says('chat.path.direct', 'chat.paused_open'));
  chat('live', 'serving');
  assert.ok(!linkText(root).includes(t('chat.may_pause')));
});

test('an accepted contact without a session is reminded to add this side', (context) => {
  state.setSelectedAddress('remind');
  chat('remind', 'serving');
  const root = mount(context, createContactsScreen);
  const reminder = () => root.find((node) => node.classList.contains('contact-reminder'));
  assert.equal(reminder().textContent, t('chat.both_add'));
  chat('remind', 'serving', { path: 'open' });
  assert.ok(!reminder());
  assert.ok(root.textContent.includes(t('chat.path.open')));
  chat('remind', 'serving', { state: 'pending' });
  assert.ok(!reminder());
  assert.ok(root.find((node) => node.getAttribute('data-focus') === 'contact:c:accept'));
});
