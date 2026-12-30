import { en } from './en.js';
import { ru } from './ru.js';
import { he } from './he.js';

const TABLES = { en, ru, he };

export const LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'ru', label: 'Русский' },
  { code: 'he', label: 'עברית' },
];

export const ADDRESS_STATE_KEYS = {
  'starting': 'state.address.starting',
  'serving': 'state.address.serving',
  'paused': 'state.address.paused',
  'stopping': 'state.address.stopping',
  'stopped': 'state.address.stopped',
  'waiting': 'state.address.waiting',
  'failed': 'state.address.failed',
};

export const CONTACT_STATE_KEYS = {
  'pending': 'state.contact.pending',
  'active': 'state.contact.active',
  'blocked': 'state.contact.blocked',
  'redirecting': 'state.contact.redirecting',
  'moved': 'state.contact.moved',
  'retired': 'state.contact.retired',
};

export const MESSAGE_STATE_KEYS = {
  'queued': 'state.message.queued',
  'delivered': 'state.message.delivered',
  'read': 'state.message.read',
  'failed': 'state.message.failed',
};

export const DIRECTION_KEYS = {
  'incoming': 'conversation.direction.incoming',
  'outgoing': 'conversation.direction.outgoing',
};

export const TARGET_KEYS = {
  'fresh': 'rotation.target.fresh',
};

export const WARNING_KEYS = {
  'shared_key': 'rotation.warning.shared_key',
  'old_key_stays_valid': 'rotation.warning.old_key_stays_valid',
  'offline_window_seven_days': 'rotation.warning.offline_window_seven_days',
};

export const ROTATION_PHASE_KEYS = {
  'preparing': 'rotation.progress.preparing',
  'offered': 'rotation.progress.offered',
  'moved': 'rotation.progress.moved',
  'window_closed': 'rotation.progress.window_closed',
  'cancelled': 'rotation.progress.cancelled',
  'retired': 'rotation.progress.retired',
  'moved_retired': 'rotation.progress.moved_retired',
  'unknown': 'rotation.progress.unknown',
};

export const ROTATION_ACTION_KEYS = {
  'cancel': 'rotation.action.cancel',
  'retire': 'rotation.action.retire',
  'again': 'rotation.action.again',
  'let_back': 'rotation.action.let_back',
};

export const FOLLOW_KEYS = {
  'followed': 'rotation.followed',
  'refused': 'rotation.follow_refused',
  'failed': 'rotation.follow_failed',
};

export const ERROR_KEYS = {
  'message_too_large': 'error.message_too_large',
  'nesting_too_deep': 'error.nesting_too_deep',
  'malformed_json': 'error.malformed_json',
  'duplicate_key': 'error.duplicate_key',
  'unknown_field': 'error.unknown_field',
  'unknown_command': 'error.unknown_command',
  'unknown_event': 'error.unknown_event',
  'missing_field': 'error.missing_field',
  'wrong_type': 'error.wrong_type',
  'invalid_field': 'error.invalid_field',
  'limit_exceeded': 'error.limit_exceeded',
  'unknown_address': 'error.unknown_address',
  'unknown_contact': 'error.unknown_contact',
  'address_busy': 'error.address_busy',
  'contact_busy': 'error.contact_busy',
  'duplicate_contact': 'error.duplicate_contact',
  'contact_not_accepted': 'error.contact_not_accepted',
  'start_failed': 'error.start_failed',
  'invalid_share_code': 'error.invalid_share_code',
  'dialog_cancelled': 'error.dialog_cancelled',
  'no_qr_code': 'error.no_qr_code',
  'several_addresses': 'error.several_addresses',
  'picture_too_large': 'error.picture_too_large',
  'picture_not_saved': 'error.picture_not_saved',
  'not_saved': 'error.not_saved',
  'rotation_unavailable': 'error.rotation_unavailable',
  'rotation_refused': 'error.rotation_refused',
  'too_many_running': 'error.too_many_running',
  'contact_moved_away': 'error.contact_moved_away',
  'contact_has_moved': 'error.contact_has_moved',
  'contact_kept_out': 'error.contact_kept_out',
  'unsupported': 'error.unsupported',
  'internal': 'error.internal',
  'timeout': 'error.timeout',
  'bridge_unavailable': 'error.bridge_unavailable',
};

let current = 'en';

export function setLanguage(language) {
  if (Object.prototype.hasOwnProperty.call(TABLES, language)) {
    current = language;
  }
  return current;
}

export function getLanguage() {
  return current;
}

export function directionFor(language) {
  return language === 'he' ? 'rtl' : 'ltr';
}

export function systemLanguage(tag) {
  const value = String(tag || '').toLowerCase();
  if (value === 'ru' || value.startsWith('ru-')) return 'ru';
  if (value === 'he' || value.startsWith('he-') || value === 'iw' || value.startsWith('iw-')) return 'he';
  return 'en';
}

export function t(key, params) {
  const table = TABLES[current] || TABLES.en;
  let text = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : key;
  if (params) {
    for (const name of Object.keys(params)) {
      text = text.split('{' + name + '}').join(String(params[name]));
    }
  }
  return text;
}

export function describeError(code) {
  return t(ERROR_KEYS[code] || 'error.internal');
}
