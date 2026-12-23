import { command, getState, setRoute, setShare } from '../state.js';
import { request } from '../bridge.js';
import { describeError, t } from '../strings/index.js';
import {
  announce,
  button,
  clear,
  el,
  emptyPanel,
  errorPanel,
  loadingPanel,
  monoText,
  paint,
  peerText,
  screenTitle,
} from '../dom.js';

export function createShareScreen() {
  const root = el('section', { class: 'screen screen-share' });
  let started = false;
  // Ends the wait for the save dialog; present while one is asked for.
  let saveWait = null;
  let saveEnd = null;

  function load(addressId) {
    setShare({ addressId, status: 'loading', code: null, error: null });
    command({ cmd: 'share_export', address_id: addressId }).then(() => {
      /* the share_code answer updates the slice through applyEvent */
    }).catch((error) => {
      setShare({
        addressId,
        status: 'error',
        code: null,
        error: { code: error && error.code ? error.code : 'internal', retry: () => load(addressId) },
      });
    });
  }

  function copyCode(code, statusNode) {
    const clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== 'function') {
      statusNode.textContent = t('share.copy_failed');
      return;
    }
    clipboard.writeText(code).then(() => {
      statusNode.textContent = t('share.copied');
      announce(t('share.copied'));
    }).catch(() => {
      statusNode.textContent = t('share.copy_failed');
    });
  }

  /* The core shows the dialog and writes the file; no path reaches the page. */
  function savePicture(addressId) {
    if (saveWait) return;
    const wait = new AbortController();
    saveWait = wait;
    saveEnd = null;
    render(getState());
    request({ cmd: 'share_save_picture', address_id: addressId }, wait.signal).then(() => {
      saveWait = null;
      saveEnd = { code: null };
      announce(t('share.saved'));
      render(getState());
    }).catch((error) => {
      saveWait = null;
      if (wait.signal.aborted) return;
      const code = error && error.code ? error.code : 'internal';
      // Closing the dialog is a choice, not a failure.
      if (code !== 'dialog_cancelled') {
        saveEnd = { code };
        announce(describeError(code));
      }
      render(getState());
    });
  }

  function render(state) {
    const params = state.routeParams || {};
    const addressId = params.addressId || null;
    const share = state.share || { status: 'idle' };
    const addresses = state.addresses && Array.isArray(state.addresses.items) ? state.addresses.items : [];
    const address = addresses.find((item) => item.id === addressId) || null;
    paint(root, () => {
      clear(root);
      root.appendChild(el('div', { class: 'screen-header' }, [
        button(t('common.back'), {
          variant: 'ghost',
          icon: 'back',
          focus: 'share:back',
          onClick: () => setRoute('addresses', {}),
        }),
      ]));
      root.appendChild(screenTitle(t('screen.share.title')));
      if (address) root.appendChild(peerText('p', address.name || t('common.unknown'), 'screen-subtitle'));
      if (!addressId) {
        root.appendChild(emptyPanel(t('share.address_missing')));
        return;
      }
      if (share.addressId !== addressId || share.status === 'idle' || share.status === 'loading') {
        root.appendChild(loadingPanel(t('share.loading')));
        return;
      }
      if (share.status === 'error') {
        const error = share.error || {};
        root.appendChild(errorPanel(error.code || 'internal', error.retry));
        return;
      }
      const card = el('div', { class: 'card share-card' });
      card.appendChild(el('h3', { class: 'field-label', text: t('share.code_label') }));
      card.appendChild(monoText('p', share.code || '', 'share-code'));
      const status = el('span', { class: 'status-text', role: 'status' });
      card.appendChild(el('div', { class: 'card-actions' }, [
        button(t('share.copy'), {
          variant: 'primary',
          icon: 'copy',
          focus: 'share:copy',
          onClick: () => copyCode(share.code || '', status),
        }),
        button(t('share.save_picture'), {
          variant: 'secondary',
          focus: 'share:save',
          busy: Boolean(saveWait),
          onClick: () => savePicture(addressId),
        }),
      ]));
      card.appendChild(status);
      if (saveEnd) {
        card.appendChild(el('p', {
          class: saveEnd.code ? 'field-error' : 'status-text',
          role: 'status',
          text: saveEnd.code ? describeError(saveEnd.code) : t('share.saved'),
        }));
      }
      card.appendChild(el('p', { class: 'hint-text', text: t('share.hint') }));
      root.appendChild(card);
      root.appendChild(el('div', { class: 'qr-frame', role: 'img', 'aria-label': t('share.qr_label') }, [
        // The window serves the picture of an address beside the files of the page.
        el('img', {
          class: 'qr-image',
          alt: '',
          hidden: true,
          src: 'qr/' + encodeURIComponent(addressId) + '.png',
          onLoad: (event) => {
            event.target.hidden = false;
            event.target.nextSibling.hidden = true;
          },
        }),
        el('p', { class: 'qr-placeholder', text: t('share.qr_placeholder') }),
      ]));
    });
  }

  return {
    element: root,
    update(state) {
      if (!started) {
        started = true;
        const params = state.routeParams || {};
        if (params.addressId) load(params.addressId);
      }
      render(state);
    },
    dispose() {
      if (saveWait) saveWait.abort();
    },
  };
}
