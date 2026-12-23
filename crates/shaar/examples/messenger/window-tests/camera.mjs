// The camera scan of the built window: the browser's fake camera for the permission and the
// stop, then a canvas that shows the application's own QR picture for the read.

/* Keeps every camera stream of the page for the checks. */
const WATCH = `(() => {
  const media = navigator.mediaDevices;
  const open = media.getUserMedia.bind(media);
  window.smokeStreams = [];
  media.getUserMedia = async (constraints) => {
    const stream = await open(constraints);
    window.smokeStreams.push(stream);
    return stream;
  };
  return window.isSecureContext;
})()`;

/* Copies the QR picture on the screen to a canvas that outlives the screen. */
const COPY_PICTURE = `(() => {
  const picture = document.querySelector('img.qr-image');
  const canvas = document.createElement('canvas');
  canvas.width = picture.naturalWidth;
  canvas.height = picture.naturalHeight;
  canvas.getContext('2d').drawImage(picture, 0, 0);
  window.smokePicture = canvas;
  return canvas.width > 0;
})()`;

/* A camera that shows the copied picture; redrawn, since a still canvas sends no frame. */
const SHOW_PICTURE = `(() => {
  const source = window.smokePicture;
  const canvas = document.createElement('canvas');
  canvas.width = source.width;
  canvas.height = source.height;
  const context = canvas.getContext('2d');
  navigator.mediaDevices.getUserMedia = async () => {
    const draw = () => context.drawImage(source, 0, 0);
    draw();
    setInterval(draw, 100);
    const stream = canvas.captureStream(10);
    window.smokeStreams.push(stream);
    return stream;
  };
  return true;
})()`;

const ended = (index) => `(() => {
  const stream = window.smokeStreams[${index}];
  return Boolean(stream) && stream.getTracks().every((track) => track.readyState === 'ended');
})()`;

/* Starts on the screen that shows the QR picture. */
export async function scanWithCamera({ click, waitFor }) {
  await waitFor('the copy of the picture', COPY_PICTURE);
  await click('[data-focus="nav:add-contact"]');
  await waitFor('a secure context', WATCH);

  await click('[data-focus="add:scan"]');
  await waitFor('the camera picture', `(() => {
    const video = document.querySelector('video.scan-view');
    return Boolean(video && video.videoWidth > 0 && window.smokeStreams.length === 1);
  })()`);
  await click('[data-focus="add:scan-stop"]');
  await waitFor('the camera released by Stop', ended(0));

  await waitFor('the picture camera', SHOW_PICTURE);
  await click('[data-focus="add:scan"]');
  await waitFor('the scanned fingerprint', `(() => {
    const found = document.querySelector('.imported-card .fingerprint');
    return Boolean(found && found.textContent && !document.querySelector('video.scan-view'));
  })()`);
  await waitFor('the camera released after the read', ended(1));
}
