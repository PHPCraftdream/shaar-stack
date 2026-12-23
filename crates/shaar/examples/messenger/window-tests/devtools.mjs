// A minimal DevTools protocol client over Node's global fetch and WebSocket.

/* The page target whose URL is `url`, or null while there is none. */
export async function pageTarget(port, url, timeout) {
  const reply = await fetch('http://127.0.0.1:' + port + '/json/list', {
    signal: AbortSignal.timeout(timeout),
  });
  const targets = await reply.json();
  return targets.find((target) => target.type === 'page' && target.url.startsWith(url)) || null;
}

/* Every wait, the handshake included, is bounded by the caller's `timeout`. */
export async function attach(address, timeout) {
  const socket = new WebSocket(address);
  const pending = new Map();
  let counter = 0;

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('DevTools socket: no handshake')), timeout);
    socket.addEventListener('open', () => {
      clearTimeout(timer);
      resolve();
    });
    socket.addEventListener('error', () => {
      clearTimeout(timer);
      reject(new Error('DevTools socket: refused'));
    });
  });
  socket.addEventListener('message', (message) => {
    const answer = JSON.parse(message.data);
    const entry = pending.get(answer.id);
    if (!entry) return;
    pending.delete(answer.id);
    clearTimeout(entry.timer);
    if (answer.error) entry.reject(new Error('DevTools: ' + answer.error.message));
    else entry.resolve(answer.result);
  });
  socket.addEventListener('close', () => {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error('DevTools socket: closed'));
    }
    pending.clear();
  });

  function send(method, params, wait) {
    if (socket.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('DevTools socket: closed'));
    }
    counter += 1;
    const id = counter;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('DevTools: no answer to ' + method));
      }, wait);
      pending.set(id, { resolve, reject, timer });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }

  return {
    /* The value of `expression` in the page. */
    async evaluate(expression, wait) {
      const result = await send('Runtime.evaluate', { expression, returnByValue: true }, wait);
      if (result.exceptionDetails) {
        throw new Error('page script: ' + result.exceptionDetails.text);
      }
      return result.result.value;
    },
    close: () => socket.close(),
  };
}
