// Runs in the extension's isolated world before any page script. Two jobs that only work this early:
// 1. Register the password-lock listeners first, so a page cannot cancel the events before us
//    (listeners on the same target run in the order they were added).
// 2. Hand the page-world clipboard guard a per-load secret, so the page cannot fake its reports.
(() => {
  if (globalThis.__phishguardEarly) return;
  const state = (globalThis.__phishguardEarly = { secret: crypto.randomUUID(), guard: null });
  try {
    window.dispatchEvent(new CustomEvent('phishguard:hello', { detail: state.secret }));
  } catch {}
  for (const type of ['focusin', 'keydown', 'beforeinput', 'paste', 'drop', 'submit']) {
    window.addEventListener(type, (e) => state.guard?.(e), true);
  }
})();
