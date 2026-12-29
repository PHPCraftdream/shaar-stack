// The logic of state.js, bridge.js and the camera scanner, and what a screen reader and the
// eye need of the page. Namespace imports: a missing export
// fails its own case, not the whole file.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  advance, answer, body, lastSent, outcome, sent, sentCount, settled, withoutCore,
} from './standin.mjs';
import * as bridge from '../assets/scripts/bridge.js';
import * as state from '../assets/scripts/state.js';
import {
  FRAME_SIDE, createScanner, encodeGray, frameGrabber,
} from '../assets/scripts/screens/add_contact/scanner.js';
import { createAddressesScreen } from '../assets/scripts/screens/addresses.js';
import { createAddContactScreen } from '../assets/scripts/screens/add_contact/screen.js';
import * as strings from '../assets/scripts/strings/index.js';
import { createContactsScreen } from '../assets/scripts/screens/contacts.js';
import { createConversationScreen } from '../assets/scripts/screens/conversation.js';
import { createGate } from '../assets/scripts/vault/unlock.js';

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

test('conversation snapshots cap ordinary history by entries and UTF-8 bytes while keeping protected rows', () => {
  const many = Array.from({ length: 1100 }, (_, at) => message('cap-' + at, 'delivered'));
  many[0] = { id: 'pending', state: 'queued', direction: 'outgoing', text: 'pending' };
  many[1] = { id: 'old-unread', state: 'delivered', direction: 'incoming', text: 'old-unread' };
  many[2] = { id: 'queued-oldest', state: 'queued', direction: 'outgoing', text: 'queued-oldest' };
  many[1099] = { id: 'recent-unread', state: 'delivered', direction: 'incoming', text: 'recent-unread' };
  open('bounded', many, true);
  assert.equal(cache('bounded').messages.length, 1000);
  assert.ok(ids('bounded').includes('pending'));
  assert.ok(ids('bounded').includes('queued-oldest'), 'oldest queued messages are protected');
  assert.ok(ids('bounded').includes('recent-unread'), 'recent unread messages survive eviction');
  assert.ok(!ids('bounded').includes('old-unread'), 'the oldest nonqueued message is evicted first');
  assert.equal(ids('bounded')[0], 'pending');
  const bytes = cache('bounded').messages.reduce((sum, item) => sum + new TextEncoder().encode(item.text).length, 0);
  assert.ok(bytes <= 2 * 1024 * 1024);
});

test('an older page over the bound leaves with its oldest messages', async () => {
  const many = Array.from({ length: 980 }, (_, at) => message('page-' + at, 'delivered'));
  open('bounded-page', many, true);
  const oldest = ids('bounded-page')[0];
  assert.equal(oldest, 'page-0', 'the retained oldest id is the paging cursor');
  state.loadConversation('bounded-page', 'c', oldest);
  const asked = lastSent('conversation_page');
  assert.equal(asked.before, oldest);
  const older = Array.from({ length: 50 }, (_, at) => message('prior-' + at, 'delivered'));
  await answer(asked, page('bounded-page', older.concat(message(oldest, 'delivered')), true));
  assert.equal(cache('bounded-page').messages.length, 1000);
  assert.equal(cache('bounded-page').messages[0].id, 'prior-30');
  assert.equal(cache('bounded-page').messages.at(-1).id, 'page-979');
  assert.equal(cache('bounded-page').hasMore, true);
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

test('an accept waits past the ordinary timeout and is given up in the end', async () => {
  const accept = outcome(bridge.request({ cmd: 'requests_accept' }));
  advance(119999);
  await settled();
  assert.equal(accept.state, 'pending');
  advance(1);
  await settled();
  assert.deepEqual([accept.state, accept.code], ['rejected', 'timeout']);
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

/* A camera whose stream the case hands out, and what it did. */
function camera(context, grab = () => 'AAAA') {
  const log = { changes: [], found: [], opened: [], asked: null };
  const tracks = [{ stopped: false, ended: null }];
  const stream = {
    getTracks: () => tracks.map((track) => ({
      stop: () => { track.stopped = true; },
      addEventListener: (type, handler) => { track.ended = handler; },
    })),
  };
  const video = { srcObject: null, play: () => null };
  const scanner = createScanner({
    video,
    grab,
    onChange: () => log.changes.push(scanner.status),
    onFound: (event) => log.found.push(event),
    media: () => ({
      getUserMedia: (constraints) => new Promise((resolve, reject) => {
        log.asked = constraints;
        log.opened.push({ resolve: () => resolve(stream), reject });
      }),
    }),
  });
  context.after(() => scanner.dispose());
  return { scanner, video, log, track: tracks[0] };
}

async function scanning(context, grab) {
  const made = camera(context, grab);
  made.scanner.start();
  made.log.opened[0].resolve();
  await settled();
  return made;
}

const frames = () => sentCount('share_scan_frame');
const reply = (event) => answer(lastSent('share_scan_frame'), event);
const noCode = { type: 'error', code: 'no_qr_code' };

test('the camera sends one frame at a time, after a pause', async (context) => {
  const before = frames();
  const { scanner, video, log } = await scanning(context);
  assert.deepEqual(log.asked, { video: { facingMode: 'environment' }, audio: false });
  assert.deepEqual(log.changes, ['starting', 'scanning']);
  assert.ok(video.srcObject);
  scanner.start();
  assert.equal(log.opened.length, 1);
  advance(249);
  assert.equal(frames(), before);
  advance(1);
  assert.equal(frames(), before + 1);
  assert.equal(lastSent('share_scan_frame').pixels, 'AAAA');
  advance(5000);
  assert.equal(frames(), before + 1);
  await reply(noCode);
  advance(250);
  assert.equal(frames(), before + 2);
});

test('a video without a picture sends nothing yet', async (context) => {
  const before = frames();
  let picture = null;
  await scanning(context, () => picture);
  advance(250);
  assert.equal(frames(), before);
  picture = 'AAAA';
  advance(250);
  assert.equal(frames(), before + 1);
});

test('a found address stops the camera and is handed on', async (context) => {
  const { scanner, video, log, track } = await scanning(context);
  advance(250);
  await reply({ type: 'share_imported', code: 'shaar-x', fingerprint: 'f' });
  assert.equal(log.found.length, 1);
  assert.equal(log.found[0].code, 'shaar-x');
  assert.equal(scanner.status, 'idle');
  assert.ok(track.stopped);
  assert.equal(video.srcObject, null);
});

test('another refusal stops the camera and names its code', async (context) => {
  const { scanner, track } = await scanning(context);
  advance(250);
  await reply({ type: 'error', code: 'invalid_share_code' });
  assert.deepEqual([scanner.status, scanner.code, track.stopped], ['refused', 'invalid_share_code', true]);
});

test('Stop drops the late answer of the frame in flight', async (context) => {
  const { scanner, log, track } = await scanning(context);
  advance(250);
  const asked = lastSent('share_scan_frame');
  const before = frames();
  scanner.stop();
  await answer(asked, { type: 'share_imported', code: 'shaar-late', fingerprint: 'f' });
  advance(60000);
  assert.deepEqual([scanner.status, track.stopped, log.found.length], ['idle', true, 0]);
  assert.equal(frames(), before);
});

test('a camera that opens after Stop is stopped at once', async (context) => {
  const { scanner, video, log, track } = camera(context);
  scanner.start();
  scanner.stop();
  log.opened[0].resolve();
  await settled();
  assert.deepEqual([scanner.status, track.stopped, video.srcObject], ['idle', true, null]);
});

test('the camera stops after a minute, also while it is still opening', async (context) => {
  const open = await scanning(context);
  advance(60000);
  assert.deepEqual([open.scanner.status, open.track.stopped], ['timeout', true]);
  const closed = camera(context);
  closed.scanner.start();
  advance(60000);
  assert.equal(closed.scanner.status, 'timeout');
});

test('a hidden window, a lost camera and a broken frame each stop the camera', async (context) => {
  const handlers = new Set();
  context.mock.method(document, 'addEventListener', (type, handler) => handlers.add(handler));
  context.mock.method(document, 'removeEventListener', (type, handler) => handlers.delete(handler));
  const hidden = await scanning(context);
  for (const handler of handlers) handler();
  assert.equal(hidden.scanner.status, 'scanning');
  document.hidden = true;
  context.after(() => { delete document.hidden; });
  for (const handler of Array.from(handlers)) handler();
  assert.deepEqual([hidden.scanner.status, hidden.track.stopped, handlers.size], ['idle', true, 0]);

  const lost = await scanning(context);
  lost.track.ended();
  assert.deepEqual([lost.scanner.status, lost.track.stopped], ['failed', true]);

  const broken = await scanning(context, () => { throw new Error('no canvas'); });
  advance(250);
  assert.deepEqual([broken.scanner.status, broken.track.stopped], ['failed', true]);
});

test('each refusal of the camera has its state', async (context) => {
  const cases = {
    NotFoundError: 'no_camera',
    OverconstrainedError: 'no_camera',
    NotAllowedError: 'denied',
    SecurityError: 'denied',
    NotReadableError: 'busy',
    AbortError: 'busy',
    TypeError: 'failed',
  };
  for (const [name, status] of Object.entries(cases)) {
    const { scanner, log } = camera(context);
    scanner.start();
    log.opened[0].reject({ name });
    await settled();
    assert.equal(scanner.status, status, name);
  }
  const absent = createScanner({
    video: {}, grab: () => null, onChange() {}, onFound() {}, media: () => undefined,
  });
  absent.start();
  await settled();
  assert.equal(absent.status, 'failed');
});

test('a frame is one gray byte a pixel in base64', () => {
  const pixels = Uint8ClampedArray.from([255, 255, 255, 255, 0, 0, 0, 255, 255, 0, 0, 255]);
  assert.deepEqual([...Buffer.from(encodeGray(pixels), 'base64')], [255, 0, 76]);
});

test('the grabbed frame is the middle square of the video', () => {
  const drawn = [];
  const context2d = {
    drawImage: (...parts) => drawn.push(parts.slice(1)),
    getImageData: (x, y, width, height) => ({ data: new Uint8ClampedArray(4 * width * height) }),
  };
  const video = { videoWidth: 0, videoHeight: 0 };
  const grab = frameGrabber(video, { getContext: () => context2d });
  assert.equal(grab(), null);
  Object.assign(video, { videoWidth: 640, videoHeight: 480 });
  assert.equal(Buffer.from(grab(), 'base64').length, FRAME_SIDE * FRAME_SIDE);
  assert.deepEqual(drawn, [[80, 0, 480, 480, 0, 0, FRAME_SIDE, FRAME_SIDE]]);
});

test('Add contact shows the camera state with its way out', async (context) => {
  let refuse = null;
  Object.defineProperty(navigator, 'mediaDevices', {
    configurable: true,
    value: { getUserMedia: () => new Promise((resolve, reject) => { refuse = reject; }) },
  });
  context.after(() => { delete navigator.mediaDevices; });
  state.setImported({ status: 'idle', code: null, fingerprint: null, error: null });
  const screen = createAddContactScreen();
  context.after(() => screen.dispose());
  screen.update(state.getState());
  const find = (focus) => screen.element.find((node) => node.getAttribute('data-focus') === focus);
  const shows = (key) => screen.element.textContent.includes(strings.t(key));

  find('add:scan').click();
  assert.ok(shows('scan.starting') && shows('scan.hint'));
  find('add:scan-stop').click();
  assert.ok(!shows('scan.hint'));

  find('add:scan').click();
  refuse({ name: 'NotAllowedError' });
  await settled();
  assert.ok(shows('scan.denied') && shows('common.retry'));
  assert.ok(!find('add:scan-stop'));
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

test('a waiting address can be started from its conversation', (context) => {
  chat('held', 'waiting');
  state.openConversation('held', 'c');
  const root = mount(context, createConversationScreen);
  assert.equal(linkText(root).startsWith(t('chat.not_started')), true);
  assert.ok(startButton(root));
});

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

test('a contact removed from the address says so and gets no hint to wait', (context) => {
  context.after(() => strings.setLanguage('en'));
  state.setSelectedAddress('cut');
  chat('cut', 'serving', { state: 'retired' });
  state.openConversation('cut', 'c');
  const list = mount(context, createContactsScreen);
  const talk = mount(context, createConversationScreen);
  const note = () => list.find((node) => node.classList.contains('contact-retired'));
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    state.setUiLanguage(language);
    chat('cut', 'serving', { state: 'retired' });
    assert.equal(note().textContent, t('chat.retired'));
    assert.equal(linkText(talk), t('chat.retired'));
    assert.ok(!t('chat.retired').includes('chat.'), language + ' lacks a text');
    assert.ok(!list.textContent.includes(t('chat.both_add')));
  }
  chat('cut', 'serving');
  assert.ok(!note());
  assert.ok(!linkText(talk).includes(t('chat.retired')));
  assert.ok(linkText(talk).includes(t('chat.both_add')));
});

test('a modal dialog of the vault stops the camera', async (context) => {
  const gate = createGate(document.createElement('div'), () => {}, document.createElement('div'));
  for (const open of [gate.changePassword, gate.keysBackup]) {
    const { scanner, track } = await scanning(context);
    open();
    assert.deepEqual([scanner.status, track.stopped], ['idle', true]);
  }
});

test('the message log is busy while a whole page is loaded and put in', async (context) => {
  state.openConversation('busy', 'c');
  const screen = createConversationScreen();
  body.appendChild(screen.element);
  const stop = state.subscribe((value) => screen.update(value));
  context.after(() => {
    stop();
    screen.dispose();
    body.removeChild(screen.element);
  });
  screen.update(state.getState());
  const list = screen.element.find((node) => node.classList.contains('messages'));
  const busy = () => list.getAttribute('aria-busy');
  const page = (ids, more) => ({
    type: 'conversation',
    address_id: 'busy',
    contact_id: 'c',
    messages: ids.map((id) => ({ id, state: 'read', direction: 'incoming', text: id })),
    has_more: more,
  });
  assert.equal(busy(), 'true');
  await answer(lastSent('conversation_page'), page(['m2', 'm3'], true));
  assert.equal(list.childNodes.length, 2);
  assert.equal(busy(), 'true', 'still busy just after the insertion');
  advance(100);
  assert.equal(busy(), null);
  screen.element.find((node) => node.getAttribute('data-focus') === 'conv:older').click();
  assert.equal(busy(), 'true');
  await answer(lastSent('conversation_page'), page(['m1'], false));
  assert.equal(list.childNodes.length, 3);
  advance(100);
  assert.equal(busy(), null);
  state.applyEvent(page(['m1', 'm2', 'm3', 'm4'], false));
  assert.equal(list.childNodes.length, 4);
  assert.equal(busy(), null, 'one new message is announced at once');
});

test('the password and keys dialogs are named by their titles', (context) => {
  const host = globalThis.document.createElement('div');
  body.appendChild(host);
  context.after(() => body.removeChild(host));
  const gate = createGate(globalThis.document.createElement('div'), () => {}, host);
  for (const show of [gate.changePassword, gate.keysBackup]) show();
  assert.equal(host.childNodes.length, 2);
  const names = host.childNodes.map((node) => {
    const title = node.find((child) => child.classList.contains('dialog-title'));
    assert.ok(title.getAttribute('id'));
    assert.equal(node.getAttribute('aria-labelledby'), title.getAttribute('id'));
    return title.getAttribute('id');
  });
  assert.notEqual(names[0], names[1]);
});

/* The contrast of two `#rrggbb` colours by WCAG. */
function contrast(first, second) {
  const luminance = (hex) => [1, 3, 5]
    .map((at) => parseInt(hex.slice(at, at + 2), 16) / 255)
    .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
    .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  const [low, high] = [luminance(first), luminance(second)].sort((a, b) => a - b);
  return (high + 0.05) / (low + 0.05);
}

test('field borders stand out by at least 3 to 1 in both themes', () => {
  const css = (name) => readFileSync(new URL('../assets/styles/' + name, import.meta.url), 'utf8');
  const themes = css('base.css').match(/:root \{[^}]*\}/g);
  assert.equal(themes.length, 2);
  for (const theme of themes) {
    const colour = (name) => theme.match(new RegExp('--' + name + ': (#[0-9a-f]{6});'))[1];
    for (const behind of ['bg', 'bg-elevated', 'bg-muted']) {
      assert.ok(contrast(colour('field-border'), colour(behind)) >= 3, behind);
    }
  }
  const fields = css('components.css').match(/\.text-input, \.text-area, \.select-input \{[^}]*\}/);
  assert.ok(fields[0].includes('var(--field-border)'));
});

test('pause is explained beside its control in every language', () => {
  const items = ['serving', 'paused', 'stopped'].map((now) => ({ id: now, name: now, state: now }));
  state.setAddresses({ status: 'ready', items, error: null });
  const screen = createAddressesScreen();
  for (const language of ['ru', 'he', 'en']) {
    strings.setLanguage(language);
    screen.update(state.getState());
    const hint = strings.t('addresses.pause.hint');
    assert.notEqual(hint, 'addresses.pause.hint', language);
    for (const [now, control] of [['serving', 'pause'], ['paused', 'resume']]) {
      const focus = 'address:' + now + ':' + control;
      const node = screen.element.find((child) => child.getAttribute('data-focus') === focus);
      const id = node.getAttribute('aria-describedby');
      const said = screen.element.find((child) => child.getAttribute('id') === id);
      assert.equal(said.textContent, hint, language + ' ' + now);
    }
    const stopped = screen.element.find((child) => child.getAttribute('id') === 'pause-hint-stopped');
    assert.equal(stopped, null);
  }
});

test('the saved language is applied as it arrives and an unknown one is not', () => {
  strings.setLanguage('en');
  state.setUiLanguage('en');
  for (const language of ['de', 'EN', undefined, 7]) {
    state.applyEvent({ type: 'language', language });
    assert.equal(state.getState().language, 'en', String(language));
    assert.equal(strings.getLanguage(), 'en', String(language));
  }
  state.applyEvent({ type: 'language', language: 'he' });
  assert.equal(state.getState().language, 'he');
  assert.equal(strings.getLanguage(), 'he');
});

// The last case: a picked language stays for the life of the module.
test('a picked language is saved, and the saved one no longer replaces it', async () => {
  const before = sentCount('language_set');
  state.chooseLanguage('ru');
  assert.equal(sentCount('language_set'), before, 'the store is not open yet');
  assert.equal(strings.getLanguage(), 'ru');
  const loaded = state.loadPage();
  assert.deepEqual(sent.slice(-2).map((message) => message.cmd), ['language_set', 'page_ready']);
  assert.equal(lastSent('language_set').language, 'ru');
  state.applyEvent({ type: 'language', language: 'he' });
  assert.equal(state.getState().language, 'ru');
  await answer(lastSent('page_ready'), { type: 'addresses', addresses: [] });
  await loaded;
  const chosen = state.chooseLanguage('en');
  assert.equal(lastSent('language_set').language, 'en');
  await answer(lastSent('language_set'), { type: 'error', code: 'limit_exceeded' });
  await chosen;
  assert.equal(state.getState().notice.code, 'limit_exceeded');
  state.dismissNotice();
});
