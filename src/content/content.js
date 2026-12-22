// PhishGuard content script: collects page signals for the service worker, shows the caution
// banner / notices, marks suspicious links and look-alike e-mail addresses.
(() => {
  if (window.__phishguardLoaded) return;
  window.__phishguardLoaded = true;

  const isTop = window === window.top;
  const send = (msg) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => {
          void chrome.runtime.lastError;
          resolve(r || null);
        });
      } catch {
        resolve(null);
      }
    });
  const hostOf = (url) => {
    try {
      return new URL(url, location.href).hostname;
    } catch {
      return '';
    }
  };
  const clip = (s, n) => String(s || '').replace(/\s+/g, ' ').trim().slice(0, n);

  // ── Signals ────────────────────────────────────────────────────────────────
  const CARD_NUMBER = /card.?num|cardnumber|cc.?num|ccnumber|kart.?n|kreditkarten?n|pan\b/i;
  const CARD_EXTRA = /cvv|cvc|csc|security.?code|expir|exp.?date|g[uü]venlik.?kod|pr[uü]fziffer/i;
  const USER_FIELD = /e-?mail|user|login|kullan[iı]c[iı]|benutzer|identifier|account/i;

  // Form fields can sit inside (open) shadow roots, which querySelectorAll does not enter.
  function deepFields() {
    const out = [...document.querySelectorAll('input, select, textarea')];
    const all = document.querySelectorAll('*');
    if (all.length > 20000) return out; // enormous documents: skip the deep walk
    const stack = [...all].filter((el) => el.shadowRoot).map((el) => el.shadowRoot);
    for (let n = 0; stack.length && n < 200; n++) {
      const sr = stack.pop();
      out.push(...sr.querySelectorAll('input, select, textarea'));
      for (const el of sr.querySelectorAll('*')) if (el.shadowRoot) stack.push(el.shadowRoot);
    }
    return out;
  }

  // A text field drawn with dots is a password field in everything but name.
  function isPasswordLike(node) {
    if (!(node instanceof HTMLInputElement)) return false;
    if (node.type === 'password') return true;
    if (node.type !== 'text' && node.type !== '') return false;
    try {
      const mask = getComputedStyle(node).webkitTextSecurity;
      return !!mask && mask !== 'none';
    } catch {
      return false;
    }
  }

  function collectSignals() {
    const fields = deepFields().filter((el) => el.type !== 'hidden').slice(0, 80);
    const inputs = fields.map((el) => ({
      type: (el.type || '').toLowerCase(),
      name: el.name || '',
      id: el.id || '',
      autocomplete: el.getAttribute('autocomplete') || '',
      placeholder: clip((el.getAttribute('placeholder') || '') + ' ' + (el.getAttribute('aria-label') || ''), 80),
    }));
    const desc = (i) => `${i.name} ${i.id} ${i.autocomplete} ${i.placeholder}`;
    const passwords = fields.filter(isPasswordLike);
    const cardNumber = inputs.some((i) => i.autocomplete === 'cc-number' || CARD_NUMBER.test(desc(i)));
    const cardExtras = inputs.filter((i) => /^cc-(csc|exp)/.test(i.autocomplete) || CARD_EXTRA.test(desc(i))).length;
    const emailField = fields.find((el) => el.type === 'email' || USER_FIELD.test(`${el.name} ${el.id} ${el.getAttribute('autocomplete') || ''}`));

    const anchor = passwords[0] || emailField || fields.find((el, i) => CARD_NUMBER.test(desc(inputs[i])));
    let formContext = '';
    if (anchor) {
      let box = anchor.closest('form') || anchor.parentElement;
      for (let i = 0; box && i < 4 && (box.innerText || '').length < 60 && box.parentElement; i++) box = box.parentElement;
      const buttons = [...(box || document).querySelectorAll('button, input[type=submit], input[type=button], [role=button]')]
        .map((b) => b.innerText || b.value || b.getAttribute('aria-label') || '').join(' ');
      formContext = clip((box?.innerText || '') + ' ' + buttons, 800);
    }

    const bodyText = document.body ? document.body.innerText || '' : '';
    const logoBits = [];
    for (const img of [...document.images].slice(0, 40)) {
      logoBits.push(img.alt, (img.currentSrc || img.src || '').startsWith('data:') ? '' : (img.currentSrc || img.src || '').split(/[/?#]/).slice(-2).join(' '), img.className, img.id);
    }
    for (const el of [...document.querySelectorAll('[class*="logo" i], [id*="logo" i], svg[aria-label], svg title')].slice(0, 30)) {
      logoBits.push(el.getAttribute?.('aria-label'), el.getAttribute?.('title'), el.getAttribute?.('alt'), typeof el.className === 'string' ? el.className : '', clip(el.textContent, 40));
    }

    const here = location.hostname;
    const hosts = (selector, attr) => [...new Set([...document.querySelectorAll(selector)].map((el) => hostOf(el[attr] || el.getAttribute(attr))).filter(Boolean))];
    return {
      title: clip(document.title, 200),
      text: clip(bodyText, 4000),
      textLen: bodyText.length,
      headings: clip([...document.querySelectorAll('h1, h2, h3, [role=heading]')].slice(0, 12).map((h) => h.innerText).join(' | '), 600),
      formContext,
      logoHints: clip(logoBits.filter(Boolean).join(' '), 1500),
      inputs,
      hasPassword: passwords.length > 0,
      hasEmailField: !!emailField,
      hasCard: cardNumber || cardExtras >= 2,
      resourceHosts: [...new Set([...hosts('script[src]', 'src'), ...hosts('link[rel~="stylesheet"][href]', 'href'), ...hosts('img[src]', 'src')])].filter((h) => h !== here).slice(0, 60),
      faviconHosts: hosts('link[rel~="icon"][href]', 'href').filter((h) => h !== here),
      formActionHosts: [...new Set([...document.forms].map((f) => hostOf(f.getAttribute('action') || '')).filter((h) => h && h !== here))],
      insecure: location.protocol === 'http:',
    };
  }
  const signatureOf = (s) => [s.inputs.length, s.hasPassword, s.hasCard, s.title, s.textLen >> 8, s.resourceHosts.length].join('|');

  // ── UI (closed shadow root so the page cannot read or restyle it) ──────────
  let root = null;
  let hostEl = null;
  function ui() {
    if (root) return root;
    const host = (hostEl = document.createElement('div'));
    // Inline !important beats anything a page stylesheet can do, so the page cannot hide or move this.
    const lock = { all: 'initial', position: 'fixed', 'z-index': '2147483647', top: '0', left: '0', width: '0', height: '0',
      display: 'block', opacity: '1', visibility: 'visible', 'pointer-events': 'auto', transform: 'none', filter: 'none', 'clip-path': 'none' };
    for (const [k, v] of Object.entries(lock)) host.style.setProperty(k, v, 'important');
    root = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = `
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .banner { position: fixed; top: 0; left: 0; right: 0; background: #fff4d6; color: #3d2c00; border-bottom: 2px solid #dc8a00;
        padding: 10px 16px; font-size: 14px; line-height: 1.4; box-shadow: 0 2px 12px rgba(0,0,0,.18); display: flex; gap: 12px; align-items: flex-start; }
      .banner b { display: block; font-size: 14px; }
      .banner .body { flex: 1; min-width: 0; }
      .banner ul { margin: 6px 0 0; padding-left: 18px; }
      .banner .hint { margin-top: 6px; font-size: 12px; opacity: .8; }
      .framed { position: fixed; inset: 0; background: #7a1a12; color: #fff; padding: 14px; font-size: 13px; line-height: 1.4; overflow: auto; }
      .framed b { display: block; font-size: 14px; margin-bottom: 6px; }
      .banner .host { font-family: ui-monospace, Menlo, monospace; background: rgba(0,0,0,.08); padding: 0 5px; border-radius: 4px; }
      button { font: inherit; font-size: 13px; border-radius: 6px; border: 1px solid rgba(0,0,0,.25); background: #fff; color: #222; padding: 5px 10px; cursor: pointer; white-space: nowrap; }
      button.primary { background: #1f2937; color: #fff; border-color: #1f2937; }
      button:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }
      .toast { position: fixed; right: 16px; bottom: 16px; width: 340px; max-width: calc(100vw - 32px); background: #1f2937; color: #fff; border-radius: 10px;
        padding: 12px 14px; font-size: 13px; line-height: 1.45; box-shadow: 0 8px 30px rgba(0,0,0,.35); border-left: 4px solid #dc8a00; }
      .toast.red { border-left-color: #f04438; }
      .toast b { display: block; margin-bottom: 2px; font-size: 13px; }
      .toast .x { position: absolute; top: 6px; right: 8px; background: none; border: 0; color: #cbd5e1; font-size: 16px; padding: 2px 6px; }
      .scrim { position: fixed; inset: 0; background: rgba(15,23,42,.55); display: flex; align-items: center; justify-content: center; }
      .modal { background: #fff; color: #111; width: 440px; max-width: calc(100vw - 32px); border-radius: 12px; padding: 20px; font-size: 14px; line-height: 1.45;
        border-top: 5px solid #d92d20; box-shadow: 0 20px 60px rgba(0,0,0,.4); }
      .modal h2 { margin: 0 0 8px; font-size: 17px; }
      .modal:focus { outline: none; }
      .scrim.solid { background: rgba(15,23,42,.82); }
      .modal .where { font-size: 18px; font-weight: 600; text-align: center; padding: 12px 8px; }
      button:disabled { opacity: .45; cursor: default; }
      .modal code { display: block; margin: 10px 0; padding: 8px; background: #f3f4f6; border-radius: 6px; word-break: break-all; font-size: 12px; }
      .modal .row { display: flex; gap: 8px; justify-content: flex-end; margin-top: 14px; }
    `;
    root.append(style);
    (document.documentElement || document.body).append(host);
    return root;
  }
  const el = (tag, props = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'class') node.className = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    }
    node.append(...children.filter((c) => c !== null && c !== undefined));
    return node;
  };

  let banner = null;
  let bannerDismissed = false;
  function showBanner(v) {
    if (bannerDismissed || !isTop) return;
    banner?.remove();
    const list = el('ul', {}, ...v.reasons.slice(0, 5).map((r) => el('li', {}, r)));
    banner = el('div', { class: 'banner', role: 'alert' },
      el('div', { class: 'body' }, el('b', {}, '⚠ ' + v.ui.title + ' — ', el('span', { class: 'host' }, v.host)), list, el('div', { class: 'hint' }, v.ui.hint)),
      el('button', {
        class: 'primary',
        onclick: () => {
          bannerDismissed = true;
          banner.remove();
        },
      }, v.ui.dismiss),
    );
    ui().append(banner);
  }

  const toasts = new Set();
  function showToast(key, title, text, red) {
    if (toasts.has(key) || !isTop) return;
    toasts.add(key);
    const node = el('div', { class: 'toast' + (red ? ' red' : ''), role: 'status' });
    node.style.bottom = 16 + (toasts.size - 1) * 12 + 'px';
    node.append(el('button', { class: 'x', 'aria-label': 'Close', onclick: () => node.remove() }, '×'), el('b', {}, title), text);
    ui().append(node);
    setTimeout(() => node.remove(), red ? 30000 : 12000);
  }

  // ── Page verdict loop ──────────────────────────────────────────────────────
  let lastSignature = null;
  let lastSensitive = '';
  let sends = 0;
  let linkScanOn = true;
  let frameBlocked = false;
  async function evaluate() {
    if (frameBlocked || !document.documentElement) return;
    if (hostEl && !hostEl.isConnected) (document.documentElement || document.body).append(hostEl); // page removed our UI: put it back
    const signals = collectSignals();
    if (!isTop && !signals.inputs.length) return; // nothing to judge inside passive sub-frames
    const sig = signatureOf(signals);
    if (sig === lastSignature) return;
    // Cosmetic churn is rate-limited, but a password or card field appearing is always re-judged,
    // so a page cannot exhaust the budget first and show its form afterwards.
    const sensitive = `${signals.hasPassword}|${signals.hasCard}|${signals.hasEmailField}`;
    if (sends >= 12 && (sensitive === lastSensitive || sends >= 60)) return;
    lastSignature = sig;
    lastSensitive = sensitive;
    sends++;
    const v = await send({ type: 'pg:pageSignals', signals });
    if (!v) return;
    linkScanOn = v.linkScan !== false;
    setLock(v.blocked || v.quiet || v.frameBlocked ? null : v.lock);
    if (v.frameBlocked) {
      // An embedded frame that imitates a brand: remove its content and say why.
      frameBlocked = true;
      document.documentElement.replaceChildren(document.createElement('head'), document.createElement('body'));
      hostEl = root = null;
      ui().append(el('div', { class: 'framed', role: 'alert' }, el('b', {}, '⛔ ' + v.title), ...v.reasons.slice(0, 3).map((r) => el('div', {}, r))));
      return;
    }
    if (v.blocked || v.quiet) return;
    if (v.level === 'caution') showBanner(v);
    if (v.notice) showToast('first-visit', v.notice.title, v.notice.text, false);
  }

  // ── Password lock: unknown site → sensitive fields are held until the address is confirmed ──
  let lock = null;
  let lockUi = null;
  const isSensitiveField = (node) => {
    if (!(node instanceof HTMLInputElement)) return false;
    if (isPasswordLike(node)) return true;
    const d = `${node.name} ${node.id} ${node.getAttribute('autocomplete') || ''} ${node.getAttribute('placeholder') || ''}`;
    return /^cc-(number|csc|exp)/.test(node.getAttribute('autocomplete') || '') || CARD_NUMBER.test(d) || CARD_EXTRA.test(d);
  };
  function setLock(next) {
    // Top page only: embedded payment and bank-confirmation frames belong to providers the browser
    // never visits directly, and a dialog naming their address would only confuse a real checkout.
    if (!isTop) next = null;
    lock = next || null;
    if (!lock) return lockUi?.remove();
    if (isSensitiveField(document.activeElement)) showLock(document.activeElement);
  }
  function showLock(field) {
    field?.blur?.();
    if (lockUi?.isConnected) return;
    const opened = Date.now();
    const go = el('button', { disabled: '' }, lock.go);
    go.addEventListener('click', async (e) => {
      if (!e.isTrusted || go.disabled) return; // a page script cannot confirm for the person
      // Something the page put in the browser's top layer could be covering this dialog while the
      // click falls through to the button. Refuse until it is gone.
      if (document.fullscreenElement || document.querySelector(':popover-open, dialog[open]')) return;
      await send({ type: 'pg:confirmSite' });
      lock = null;
      lockUi.remove();
      field?.focus?.();
    });
    const leave = el('button', { class: 'primary', onclick: () => {
      if (Date.now() - opened < 700) return; // a key that was already on its way to the password field
      window.stop();
      location.replace('about:blank');
    } }, lock.leave);
    const box = el('div', { class: 'modal', role: 'alertdialog', 'aria-modal': 'true', tabindex: '-1' },
      el('h2', {}, '🔒 ' + lock.title), el('code', { class: 'where' }, lock.host), el('div', {}, lock.text), el('div', { class: 'row' }, go, leave));
    lockUi = el('div', { class: 'scrim solid' }, box);
    ui().append(lockUi);
    box.focus(); // not a button: the next keystroke was meant for the password field
    setTimeout(() => go.removeAttribute('disabled'), 1500); // long enough to actually read the address
  }
  const guard = (e) => {
    if (!lock) return;
    let field = e.composedPath?.()[0];
    if (e.type === 'submit') {
      field = [...(e.target?.elements || [])].find((f) => isSensitiveField(f) && f.value);
      if (!field) return;
    } else if (!isSensitiveField(field)) return;
    if (e.type !== 'focusin') {
      e.preventDefault();
      e.stopImmediatePropagation();
    }
    showLock(field);
  };
  // early.js registered the listeners before any page script could; it calls this.
  if (globalThis.__phishguardEarly) globalThis.__phishguardEarly.guard = guard;
  else for (const type of ['focusin', 'keydown', 'beforeinput', 'paste', 'drop', 'submit']) window.addEventListener(type, guard, true);

  // ── Hidden clipboard commands ("ClickFix"), reported by clipboard-guard.js ───
  let clipShown = false;
  window.addEventListener('phishguard:clipboard', async (e) => {
    // Only the guard knows this page load's secret; anything else is the page pretending.
    const secret = globalThis.__phishguardEarly?.secret;
    const detail = typeof e.detail === 'string' ? e.detail : '';
    if (clipShown || !secret || !detail.startsWith(secret + '\n')) return;
    clipShown = true;
    const v = await send({ type: 'pg:clipboard', sample: detail.slice(secret.length + 1) });
    if (!v || v.quiet) return (clipShown = false);
    const box = el('div', { class: 'scrim solid' },
      el('div', { class: 'modal', role: 'alertdialog', 'aria-modal': 'true' },
        el('h2', {}, '⛔ ' + v.title), el('div', {}, v.text),
        el('div', { class: 'row' }, el('button', { class: 'primary', onclick: () => box.remove() }, v.dismiss))));
    ui().append(box);
    box.querySelector('button').focus();
  });

  // ── Links ──────────────────────────────────────────────────────────────────
  const checked = new WeakMap();
  let linkUi = null;
  async function scanLinks() {
    if (!linkScanOn) return;
    const batch = [];
    for (const a of document.querySelectorAll('a[href]')) {
      const href = a.href;
      if (typeof href !== 'string' || !/^(https?:|mailto:)/.test(href)) continue;
      if (checked.get(a) === href) continue;
      checked.set(a, href);
      if (a.hostname === location.hostname && !href.startsWith('mailto:')) continue;
      batch.push({ a, href, text: clip(a.textContent, 120) });
      if (batch.length >= 300) break;
    }
    if (!batch.length) return;
    const r = await send({ type: 'pg:analyzeLinks', links: batch.map(({ href, text }) => ({ href, text })) });
    if (!r) return;
    linkUi = r.ui || linkUi;
    for (const hit of r.results || []) {
      const a = batch[hit.i]?.a;
      if (!a) continue;
      a.dataset.phishguard = hit.level;
      a.dataset.phishguardReason = hit.reason;
      a.title = `${hit.level === 'danger' ? linkUi.tipDanger : linkUi.tipCaution}: ${hit.reason}`;
    }
  }

  function confirmLink(a) {
    const close = () => scrim.remove();
    const scrim = el('div', { class: 'scrim', onclick: (e) => e.target === scrim && close() },
      el('div', { class: 'modal', role: 'alertdialog', 'aria-modal': 'true' },
        el('h2', {}, '⛔ ' + linkUi.title),
        el('div', {}, a.dataset.phishguardReason || ''),
        el('code', {}, a.href),
        el('div', { class: 'row' },
          el('button', {
            onclick: () => {
              close();
              window.open(a.href, '_blank', 'noopener');
            },
          }, linkUi.open),
          el('button', { class: 'primary', onclick: close }, linkUi.cancel),
        ),
      ),
    );
    ui().append(scrim);
    scrim.querySelector('.primary').focus();
  }
  const onLinkClick = (e) => {
    if (e.type === 'auxclick' && e.button !== 1) return;
    const a = e.target instanceof Element ? e.target.closest('a[data-phishguard="danger"]') : null;
    if (!a || !linkUi) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    confirmLink(a);
  };
  document.addEventListener('click', onLinkClick, true);
  document.addEventListener('auxclick', onLinkClick, true);

  // ── Look-alike e-mail addresses in page text (webmail sender lines etc.) ───
  const EMAIL = /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,64}@((?:[\p{L}\p{N}-]{1,63}\.){1,8}[\p{L}\p{N}-]{2,24})/gu;
  const mailVerdicts = new Map(); // domain → flagged entry | false
  async function scanEmails() {
    if (!linkScanOn || !document.body || !globalThis.CSS?.highlights) return;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => (n.nodeValue.length < 5000 && n.nodeValue.includes('@') && !n.parentElement?.closest('script, style, textarea') ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT),
    });
    const found = [];
    for (let n = walker.nextNode(), count = 0; n && count < 2000; n = walker.nextNode(), count++) {
      for (const m of n.nodeValue.matchAll(EMAIL)) found.push({ node: n, start: m.index, end: m.index + m[0].length, domain: m[1].toLowerCase() });
    }
    const unknown = [...new Set(found.map((f) => f.domain))].filter((d) => !mailVerdicts.has(d));
    if (unknown.length) {
      const r = await send({ type: 'pg:analyzeEmails', domains: unknown });
      if (!r) return;
      for (const d of unknown) mailVerdicts.set(d, false);
      for (const f of r.flagged || []) mailVerdicts.set(f.domain, { ...f, title: r.title });
    }
    const ranges = [];
    for (const f of found) {
      const v = mailVerdicts.get(f.domain);
      if (!v) continue;
      try {
        const range = new Range();
        range.setStart(f.node, f.start);
        range.setEnd(f.node, f.end);
        ranges.push(range);
      } catch {}
      showToast('mail:' + f.domain, v.title, `${v.text} — ${v.reason}`, true);
    }
    if (ranges.length) CSS.highlights.set('phishguard-mail', new Highlight(...ranges));
    else CSS.highlights.delete('phishguard-mail');
  }

  // ── Scheduling ─────────────────────────────────────────────────────────────
  let timer = null;
  const runAll = () => {
    evaluate().then(scanLinks).then(scanEmails).catch(() => {});
  };
  const schedule = (ms) => {
    clearTimeout(timer);
    timer = setTimeout(runAll, ms);
  };
  runAll();
  setTimeout(runAll, 1500);
  new MutationObserver(() => schedule(1200)).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'href'] });

  // Settings changed, or the site was confirmed or trusted elsewhere: judge this page again.
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !(changes.settings || changes.known)) return;
      lastSignature = null;
      schedule(150);
    });
  } catch {}

  // The service worker cannot read blob: URLs created by this page; fetch them here on request.
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg?.type !== 'pg:fetchBlob' || !isTop || typeof msg.url !== 'string' || !msg.url.startsWith('blob:')) return;
    fetch(msg.url)
      .then((r) => r.arrayBuffer())
      .then((buf) => {
        if (buf.byteLength > 16 * 1024 * 1024) return sendResponse({ ok: false });
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
        sendResponse({ ok: true, b64: btoa(bin) });
      })
      .catch(() => sendResponse({ ok: false }));
    return true;
  });
})();
