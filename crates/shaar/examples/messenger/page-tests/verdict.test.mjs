// The checks of the CI entry itself.
import assert from 'node:assert/strict';
import test from 'node:test';
import { declared, failure, tooOld } from './verdict.mjs';
import { answer, body, lastSent, sentCount } from './standin.mjs';
import * as state from '../assets/scripts/state.js';
import * as strings from '../assets/scripts/strings/index.js';
import { en } from '../assets/scripts/strings/en.js';
import { he } from '../assets/scripts/strings/he.js';
import { ru } from '../assets/scripts/strings/ru.js';
import { createConversationScreen } from '../assets/scripts/screens/conversation.js';

const { t } = strings;

function mount(context) {
  const screen = createConversationScreen();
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

function talkOn(context, address) {
  state.openConversation(address, 'c');
  return mount(context);
}

const byClass = (root, name) => root.find((node) => node.classList.contains(name));
const sendButton = (root) => root.find((node) => node.getAttribute('data-focus') === 'conv:send');
function write(root, text) {
  const box = byClass(root, 'composer-input');
  box.value = text;
  box.dispatch('input');
  return box;
}

function report(counts) {
  const all = Object.assign({ tests: 2, pass: 2, fail: 0, cancelled: 0, skipped: 0, todo: 0 }, counts);
  return Object.entries(all).map(([name, value]) => '# ' + name + ' ' + value + '\n').join('');
}

test('a node below the floor is refused', () => {
  for (const version of ['18.20.4', '20.19.0', '22.11.9']) assert.equal(tooOld(version), true, version);
  for (const version of ['22.12.0', '22.20.1', '23.0.0', '24.1.0']) assert.equal(tooOld(version), false, version);
});

test('only a top-level test call declares a case', () => {
  assert.equal(declared("test('a', f);\r\n  test('b', f);\ncontest('c');\ntest('d', f);\n"), 2);
});

test('a run counts only when every declared case passed', () => {
  assert.equal(failure(2, report({}), 0), null);
  assert.match(failure(0, report({ tests: 0, pass: 0 }), 0), /no test ran/);
  assert.match(failure(2, '', 0), /no test ran/);
  assert.match(failure(2, report({}), 1), /status 1/);
  assert.match(failure(2, report({}), null), /status null/);
  for (const counts of [{ tests: 1, pass: 1 }, { tests: 3, pass: 3 }, { pass: 1, skipped: 1 },
    { pass: 1, todo: 1 }, { pass: 1, fail: 1 }, { pass: 1, cancelled: 1 }]) {
    assert.match(failure(2, report(counts), 0), /2 cases declared/, JSON.stringify(counts));
  }
});

test('live Retry keeps failed A and its id while B stays drafted, in both typing orders', async (context) => {
  for (const [address, typeBeforeRefusal] of [['retry-before', true], ['retry-after', false]]) {
    const root = talkOn(context, address);
    const box = write(root, 'A');
    sendButton(root).click();
    const first = lastSent('send_text');
    assert.equal(first.text, 'A');
    if (typeBeforeRefusal) write(root, 'B');
    await answer(first, { type: 'error', code: 'internal' });
    if (!typeBeforeRefusal) write(root, 'B');
    assert.equal(box.value, 'B');
    const before = sentCount('send_text');
    root.find((node) => node.tag === 'button' && node.textContent === t('common.retry')).click();
    assert.equal(sentCount('send_text'), before + 1, 'the retry sends');
    const repeated = lastSent('send_text');
    assert.equal(repeated.message_id, first.message_id);
    assert.equal(repeated.text, 'A');
    assert.equal(box.value, 'B');
    await answer(repeated, { type: 'message_state', address_id: address, contact_id: 'c', message_id: first.message_id, state: 'queued' });
    sendButton(root).click();
    const next = lastSent('send_text');
    assert.equal(next.text, 'B');
    assert.notEqual(next.message_id, first.message_id);
    await answer(next, { type: 'message_state', address_id: address, contact_id: 'c', message_id: next.message_id, state: 'queued' });
  }
});

test('sliding 1100 short-message snapshots bound cache and DOM and preserve a visible anchor', (context) => {
  const address = 'sliding-page';
  const root = talkOn(context, address);
  const scroller = byClass(root, 'conversation-body');
  const list = byClass(root, 'messages');
  const cache = () => state.getState().conversations[address + ':c'].messages;
  const message = (id) => ({ id: 'slide-' + id, state: 'delivered', direction: 'incoming', text: 'x' });
  for (let start = 0; start <= 950; start += 50) {
    state.applyEvent({
      type: 'conversation', address_id: address, contact_id: 'c',
      messages: Array.from({ length: Math.min(100, 1100 - start) }, (_, at) => message(start + at)), has_more: true,
    });
    assert.equal(list.childNodes.length, cache().length);
    assert.ok(cache().length <= 1000);
  }
  assert.equal(cache().length, 1000);
  const anchor = list.childNodes[100];
  const anchorIndex = () => list.childNodes.indexOf(anchor);
  // Both offsets count from one ancestor, 40 above the scroller, as in the real page.
  scroller.offsetTop = 40;
  Object.defineProperty(anchor, 'offsetTop', { configurable: true, get: () => 40 + anchorIndex() * 10 });
  anchor.offsetHeight = 10;
  scroller.scrollTop = anchorIndex() * 10 - 5;
  scroller.clientHeight = 100;
  scroller.scrollHeight = list.childNodes.length * 10 + 100;
  const priorTop = scroller.scrollTop;
  const priorIndex = anchorIndex();
  state.applyEvent({
    type: 'conversation', address_id: address, contact_id: 'c',
    messages: Array.from({ length: 100 }, (_, at) => message(1000 + at)), has_more: true,
  });
  assert.ok(list.childNodes.includes(anchor));
  assert.equal(priorIndex - anchorIndex(), 50);
  assert.equal(scroller.scrollTop, priorTop - 500);
});

test('a page asked before a message that the core has dropped starts again from the newest page', async () => {
  const address = 'dropped-cursor';
  const row = (id) => ({ id, state: 'delivered', direction: 'incoming', text: id });
  const page = (ids, more) => ({
    type: 'conversation', address_id: address, contact_id: 'c', messages: ids.map(row), has_more: more,
  });
  const cache = () => state.getState().conversations[address + ':c'];
  state.openConversation(address, 'c');
  state.applyEvent(page(['m100', 'm101'], true));
  state.loadConversation(address, 'c', 'm100');
  await answer(lastSent('conversation_page'), page([], false));
  const again = lastSent('conversation_page');
  assert.equal(again.before, undefined, 'the newest page is asked for');
  await answer(again, page(['m102', 'm103'], true));
  assert.deepEqual(cache().messages.map((message) => message.id), ['m102', 'm103']);
  assert.equal(cache().hasMore, true, 'older messages are within reach again');
});

test('UTF-8 byte limit keeps 256 of 257 full-sized messages', () => {
  const address = 'utf8-cache';
  const text = '🙂'.repeat(2048);
  const messages = Array.from({ length: 257 }, (_, at) => ({
    id: 'utf8-' + at, state: 'delivered', direction: 'incoming', text,
  }));
  state.openConversation(address, 'c');
  state.applyEvent({ type: 'conversation', address_id: address, contact_id: 'c', messages, has_more: true });
  const retained = state.getState().conversations[address + ':c'].messages;
  assert.equal(retained.length, 256);
  assert.equal(retained.reduce((sum, message) => sum + new TextEncoder().encode(message.text).length, 0), 2 * 1024 * 1024);
});

test('not-saved stays live through errors, dismissal and language changes', () => {
  const localeTables = { en, ru, he };
  state.dismissNotice();
  state.applyEvent({ type: 'error', code: 'not_saved' });
  assert.deepEqual(state.getState().notice, { code: 'not_saved' });
  state.dismissNotice();
  state.applyEvent({ type: 'error', code: 'internal' });
  assert.deepEqual(state.getState().notice, { code: 'not_saved' });
  for (const language of ['en', 'ru', 'he']) {
    strings.setLanguage(language);
    state.setUiLanguage(language);
    assert.equal(strings.describeError('not_saved'), localeTables[language]['error.not_saved'], language);
    assert.equal(strings.describeError('rotation_unavailable'), localeTables[language]['error.rotation_unavailable'], language);
  }
  strings.setLanguage('en');
  state.setUiLanguage('en');
});
