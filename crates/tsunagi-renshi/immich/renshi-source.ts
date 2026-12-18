type Listener = (name: string) => void;

const listeners = new Map<string, Set<Listener>>();
const dirty = new Set<string>();
let timer: ReturnType<typeof setTimeout> | undefined;
let polling: ReturnType<typeof setInterval> | undefined;
let running = false;

function schedule() {
  if (!running && !timer) timer = setTimeout(refresh, 90);
}

async function refresh() {
  timer = undefined;
  if (document.hidden || running) return;
  running = true;
  try {
    while (dirty.size) {
      const ids = [...dirty].slice(0, 128);
      for (const id of ids) dirty.delete(id);
      const response = await fetch('/api/auth/renshi/availability', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids }), signal: AbortSignal.timeout(8000),
      });
      if (!response.ok) break;
      const rows: {id: string; name: string; offline: boolean}[] = await response.json();
      const names = new Map(rows.filter((item) => item.offline).map((item) => [item.id, item.name]));
      for (const id of ids) {
        for (const listener of listeners.get(id) ?? []) listener(names.get(id) ?? '');
      }
    }
  } catch {
    // The local API may be restarting. Retry on the next visibility poll.
  } finally {
    running = false;
  }
}

export function watchSource(id: string, listener: Listener) {
  listener('');
  const set = listeners.get(id) ?? new Set<Listener>();
  set.add(listener);
  listeners.set(id, set);
  dirty.add(id);
  schedule();
  polling ??= setInterval(() => {
    for (const key of listeners.keys()) dirty.add(key);
    schedule();
  }, 12000);
  return () => {
    set.delete(listener);
    if (!set.size) {
      listeners.delete(id);
      dirty.delete(id);
    }
    if (!listeners.size) {
      clearInterval(polling);
      polling = undefined;
    }
  };
}
