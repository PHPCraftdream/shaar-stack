import {
  applyEvent,
  chooseLanguage,
  dismissNotice,
  loadPage,
  navigate,
  screenIdentity,
  setUiLanguage,
  subscribe,
} from './state.js';
import { onPush } from './bridge.js';
import {
  LANGUAGES,
  describeError,
  directionFor,
  setLanguage as setStringsLanguage,
  systemLanguage,
  t,
} from './strings/index.js';
import { announce, button, clear, el, setButtonLabel } from './dom.js';
import { createGate } from './vault/unlock.js';
import { createAddressesScreen } from './screens/addresses.js';
import { createAddContactScreen } from './screens/add_contact/screen.js';
import { createContactsScreen } from './screens/contacts.js';
import { createConversationScreen } from './screens/conversation.js';
import { createRotationScreen } from './screens/rotation.js';
import { renderFollows } from './screens/rotation_progress.js';
import { createShareScreen } from './screens/share.js';

const SCREEN_FACTORIES = {
  'addresses': createAddressesScreen,
  'share': createShareScreen,
  'add-contact': createAddContactScreen,
  'contacts': createContactsScreen,
  'conversation': createConversationScreen,
  'rotation': createRotationScreen,
};

const ROUTE_TITLES = {
  'addresses': 'screen.addresses.title',
  'share': 'screen.share.title',
  'add-contact': 'screen.add_contact.title',
  'contacts': 'screen.contacts.title',
  'conversation': 'screen.conversation.title',
  'rotation': 'screen.rotation.title',
};

const NAV_ITEMS = [
  { route: 'addresses', key: 'nav.addresses' },
  { route: 'add-contact', key: 'nav.add_contact' },
  { route: 'contacts', key: 'nav.contacts' },
  { route: 'rotation', key: 'nav.rotation' },
];

const topbar = document.getElementById('topbar');
const nav = document.getElementById('navigation');
const screenRoot = document.getElementById('screen');
const banner = document.getElementById('banner');
const notices = document.getElementById('notices');

const navButtons = new Map();
let currentScreen = null;
let currentRouteKey = null;
let currentLanguage = null;
let currentNotice = null;
let titleNode = null;
let languageLabel = null;
let languageSelect = null;
let skipButton = null;
let passwordButton = null;
let keysButton = null;
let gate = null;

onPush((event) => {
  applyEvent(event);
});

subscribe(renderShell);

buildSkip();
buildShell();
buildNavigation();

const initialLanguage = systemLanguage(typeof navigator !== 'undefined' ? navigator.language : 'en');
setStringsLanguage(initialLanguage);
setUiLanguage(initialLanguage);
// The core takes no command until the store is open. The saved language is inside the store,
// so the screens before it show the system's language or the one picked here.
gate = createGate(document.getElementById('gate'), () => {
  document.getElementById('gate').hidden = true;
  // Nothing of the workspace is shown before the saved language has arrived.
  loadPage().then(() => {
    document.getElementById('main').hidden = false;
    addVaultButtons();
  });
}, document.getElementById('app'));

function buildSkip() {
  skipButton = button(t('common.skip'), {
    variant: 'ghost',
    focus: 'skip',
    onClick: () => {
      const main = document.getElementById('main');
      if (main) main.focus();
    },
  });
  skipButton.classList.add('skip-control');
  document.body.insertBefore(skipButton, document.body.firstChild);
}

function buildShell() {
  clear(topbar);
  titleNode = el('h1', { class: 'app-title', text: t('app.title') });
  languageLabel = el('label', { class: 'visually-hidden', for: 'language-select', text: t('common.language') });
  languageSelect = el('select', { id: 'language-select', class: 'select-input', 'data-focus': 'language' });
  for (const language of LANGUAGES) {
    languageSelect.appendChild(el('option', { value: language.code, text: language.label }));
  }
  languageSelect.addEventListener('change', () => chooseLanguage(languageSelect.value));
  topbar.appendChild(el('div', { class: 'topbar-brand' }, [
    titleNode,
    el('div', { class: 'language-field' }, [languageLabel, languageSelect]),
  ]));
}

// Offered only over an open store.
function addVaultButtons() {
  passwordButton = button(t('vault.change.title'), {
    variant: 'ghost',
    focus: 'password',
    onClick: () => gate.changePassword(),
  });
  topbar.firstChild.appendChild(passwordButton);
  keysButton = button(t('keys.title'), {
    variant: 'ghost',
    focus: 'keys',
    onClick: () => gate.keysBackup(),
  });
  topbar.firstChild.appendChild(keysButton);
}

function buildNavigation() {
  clear(nav);
  for (const item of NAV_ITEMS) {
    const node = button(t(item.key), {
      variant: 'ghost',
      focus: 'nav:' + item.route,
      onClick: () => navigate(item.route),
    });
    node.classList.add('nav-button');
    node.dataset.route = item.route;
    navButtons.set(item.route, { node, key: item.key, label: node.querySelector('.button-label') });
    nav.appendChild(node);
  }
}

function refreshShellTexts() {
  document.title = t('app.title');
  if (titleNode) titleNode.textContent = t('app.title');
  if (languageLabel) languageLabel.textContent = t('common.language');
  if (skipButton) setButtonLabel(skipButton, t('common.skip'));
  if (passwordButton) setButtonLabel(passwordButton, t('vault.change.title'));
  if (keysButton) setButtonLabel(keysButton, t('keys.title'));
  nav.setAttribute('aria-label', t('nav.label'));
  for (const entry of navButtons.values()) {
    if (entry.label) entry.label.textContent = t(entry.key);
  }
}

function focusTitle() {
  const title = screenRoot.querySelector('.screen-title');
  if (title) title.focus();
}

function renderBanner(notice) {
  // The focus stays on the dismiss button, or moves to the screen when the banner closes.
  const held = banner.contains(document.activeElement);
  clear(banner);
  if (!notice || !notice.code) {
    banner.hidden = true;
    if (held) focusTitle();
    return;
  }
  banner.hidden = false;
  banner.appendChild(el('p', { class: 'banner-text', text: describeError(notice.code) }));
  if (notice.code === 'not_saved') {
    if (held) focusTitle();
    return;
  }
  const dismiss = button(t('common.dismiss'), {
    variant: 'ghost',
    focus: 'banner:dismiss',
    onClick: () => dismissNotice(),
  });
  banner.appendChild(dismiss);
  if (held) dismiss.focus();
}

function renderNotices(state) {
  const held = notices.contains(document.activeElement);
  if (!renderFollows(notices, state) || !held) return;
  const next = notices.querySelector('[data-focus]');
  if (next) next.focus();
  else focusTitle();
}

function renderShell(state) {
  const language = state.language;
  const languageChanged = language !== currentLanguage;
  currentLanguage = language;
  const html = document.documentElement;
  if (html.lang !== language) html.lang = language;
  const direction = directionFor(language);
  if (html.dir !== direction) html.dir = direction;
  if (languageSelect && languageSelect.value !== language) languageSelect.value = language;
  if (languageChanged) {
    refreshShellTexts();
    if (gate) gate.redraw();
  }
  for (const [route, entry] of navButtons) {
    if (state.route === route) entry.node.setAttribute('aria-current', 'page');
    else entry.node.removeAttribute('aria-current');
  }
  if (state.notice !== currentNotice || languageChanged) {
    currentNotice = state.notice;
    renderBanner(currentNotice);
  }
  renderNotices(state);
  const nextKey = screenIdentity(state);
  if (nextKey !== currentRouteKey) {
    const changed = currentRouteKey !== null;
    currentRouteKey = nextKey;
    if (currentScreen && typeof currentScreen.dispose === 'function') currentScreen.dispose();
    currentScreen = null;
    clear(screenRoot);
    const factory = SCREEN_FACTORIES[state.route];
    if (factory) {
      currentScreen = factory();
      screenRoot.appendChild(currentScreen.element);
      currentScreen.update(state);
    }
    // The focused control may be gone with the old screen; the first screen takes none.
    if (changed) focusTitle();
    const titleKey = ROUTE_TITLES[state.route];
    if (titleKey) announce(t(titleKey));
    return;
  }
  if (currentScreen && typeof currentScreen.update === 'function') {
    currentScreen.update(state);
  }
}
