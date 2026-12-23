/* The camera of the Add contact screen: one frame at a time goes to the core until a frame
   shows an address. Every way out stops the camera. */
import { request } from '../../bridge.js';
import { onModal } from '../../dom.js';

/* Pixels per side of a frame, as the core takes it. */
export const FRAME_SIDE = 200;
const PAUSE_MS = 250;
const LIMIT_MS = 60000;

const FAILURES = {
  'NotFoundError': 'no_camera',
  'OverconstrainedError': 'no_camera',
  'NotAllowedError': 'denied',
  'SecurityError': 'denied',
  'NotReadableError': 'busy',
  'AbortError': 'busy',
};

/* The frame as the bridge takes it: one gray byte a pixel, in base64. */
export function encodeGray(rgba) {
  let gray = '';
  for (let at = 0; at < rgba.length; at += 4) {
    gray += String.fromCharCode((77 * rgba[at] + 150 * rgba[at + 1] + 29 * rgba[at + 2]) >> 8);
  }
  return btoa(gray);
}

/* Reads the middle square of the video through `canvas`; null before the first picture. */
export function frameGrabber(video, canvas) {
  return () => {
    const width = video.videoWidth;
    const height = video.videoHeight;
    if (!width || !height) return null;
    const side = Math.min(width, height);
    canvas.width = FRAME_SIDE;
    canvas.height = FRAME_SIDE;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    context.drawImage(video, (width - side) / 2, (height - side) / 2, side, side,
      0, 0, FRAME_SIDE, FRAME_SIDE);
    return encodeGray(context.getImageData(0, 0, FRAME_SIDE, FRAME_SIDE).data);
  };
}

function stopTracks(stream) {
  if (!stream) return;
  for (const track of stream.getTracks()) track.stop();
}

/* `status` is idle, starting, scanning, no_camera, denied, busy, failed, timeout, or refused
   with the `code` of the core. `onFound` gets the answer that names the address. */
export function createScanner({ video, grab, onChange, onFound, media = () => navigator.mediaDevices }) {
  let status = 'idle';
  let code = null;
  // The attempt in flight; whatever comes for an older one is dropped.
  let current = null;

  function set(next, errorCode) {
    status = next;
    code = errorCode || null;
    onChange();
  }

  function release() {
    const attempt = current;
    if (!attempt) return;
    current = null;
    window.clearTimeout(attempt.pause);
    window.clearTimeout(attempt.limit);
    attempt.wait.abort();
    attempt.unwatch();
    stopTracks(attempt.stream);
    video.srcObject = null;
    document.removeEventListener('visibilitychange', hidden);
  }

  function end(next, errorCode) {
    release();
    set(next, errorCode);
  }

  function stop() {
    if (status !== 'idle') end('idle');
  }

  function hidden() {
    if (document.hidden) stop();
  }

  function pause(attempt) {
    attempt.pause = window.setTimeout(() => send(attempt), PAUSE_MS);
  }

  function send(attempt) {
    let pixels;
    try {
      pixels = grab();
    } catch (error) {
      end('failed');
      return;
    }
    if (!pixels) {
      pause(attempt);
      return;
    }
    request({ cmd: 'share_scan_frame', pixels }, attempt.wait.signal).then((event) => {
      if (current !== attempt) return;
      end('idle');
      onFound(event);
    }).catch((error) => {
      if (current !== attempt) return;
      if (error.code === 'no_qr_code') pause(attempt);
      else end('refused', error.code || 'internal');
    });
  }

  function opened(attempt, stream) {
    if (current !== attempt) {
      // Given up while the camera was opening.
      stopTracks(stream);
      return;
    }
    attempt.stream = stream;
    for (const track of stream.getTracks()) {
      track.addEventListener('ended', () => {
        if (current === attempt) end('failed');
      });
    }
    video.srcObject = stream;
    // A picture that never plays ends by the time limit.
    const playing = video.play();
    if (playing) playing.catch(() => {});
    set('scanning');
    pause(attempt);
  }

  function start() {
    if (current) return;
    const attempt = { stream: null, pause: 0, limit: 0, wait: new AbortController() };
    current = attempt;
    attempt.limit = window.setTimeout(() => end('timeout'), LIMIT_MS);
    document.addEventListener('visibilitychange', hidden);
    attempt.unwatch = onModal(stop);
    set('starting');
    let opening;
    try {
      opening = media().getUserMedia({ video: { facingMode: 'environment' }, audio: false });
    } catch (error) {
      opening = Promise.reject(error);
    }
    opening.then((stream) => opened(attempt, stream), (error) => {
      if (current === attempt) end((error && FAILURES[error.name]) || 'failed');
    });
  }

  return {
    start,
    stop,
    // The screen is gone: nothing is drawn any more.
    dispose: release,
    get status() { return status; },
    get code() { return code; },
  };
}
