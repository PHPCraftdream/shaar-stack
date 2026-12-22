import { command, setRoute, setShare } from '../state.js';
import { t } from '../strings/index.js';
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
} from '../dom.js';

export function createShareScreen() {
  const root = el('section', { class: 'screen screen-share' });
  let started = false;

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
      root.appendChild(el('h2', { class: 'screen-title', text: t('screen.share.title') }));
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
      ]));
      card.appendChild(status);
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
  };
}
