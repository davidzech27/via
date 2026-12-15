// Injected by via into HTML pages: forwards console output and uncaught
// errors to the service's log, where `via logs <name>` shows them.
(() => {
  if (window.__via) return;
  window.__via = true;
  const queue = [];
  let timer;
  function display(value) {
    if (typeof value === 'string') return value;
    if (value instanceof Error) return value.stack || value.message;
    if (typeof Element !== 'undefined' && value instanceof Element) return value.outerHTML.slice(0, 2000);
    const seen = new WeakSet();
    try {
      const text = JSON.stringify(value, (_, item) => {
        if (typeof item === 'bigint') return String(item) + 'n';
        if (typeof item === 'function') return '[Function ' + (item.name || 'anonymous') + ']';
        if (item && typeof item === 'object') { if (seen.has(item)) return '[Circular]'; seen.add(item); }
        return item;
      });
      return text === undefined ? String(value) : text;
    } catch { return String(value); }
  }
  function flush() {
    timer = undefined;
    if (!queue.length) return;
    const body = JSON.stringify({ entries: queue.splice(0, 50) });
    try { fetch('/__via/log', { method: 'POST', body, keepalive: true, headers: { 'Content-Type': 'application/json' } }).catch(() => {}); } catch {}
    if (queue.length) timer = setTimeout(flush, 250);
  }
  function record(level, values) {
    let text;
    try { text = values.map(display).join(' '); } catch { text = '[unprintable]'; }
    queue.push({ level, text: text.slice(0, 16000) });
    if (queue.length > 200) queue.shift();
    if (!timer) timer = setTimeout(flush, 250);
  }
  for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
    const native = console[level];
    console[level] = function (...values) { record(level, values); return native.apply(this, values); };
  }
  addEventListener('error', event => {
    if (event.error || event.message) record('error', [event.error || `${event.message} (${event.filename}:${event.lineno})`]);
  });
  addEventListener('unhandledrejection', event => record('error', ['Unhandled rejection:', event.reason]));
  addEventListener('pagehide', flush);
})();
