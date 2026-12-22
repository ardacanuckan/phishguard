// Runs in the page's own JavaScript world, before any page script, so it can see what a page
// puts on the clipboard. "ClickFix" pages copy a command the visitor never sees and talk them into
// pasting it into the Run dialog or a terminal. Such a write is dropped and reported to the
// content script. What the person copies themselves (Ctrl+C, the context menu) is never touched.
(() => {
  let secret = '';
  window.addEventListener('phishguard:hello', (e) => {
    if (typeof e.detail === 'string') secret = e.detail;
  }, { once: true, capture: true });

  const CMD = new RegExp([
    String.raw`\b(powershell|pwsh|mshta|msiexec|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|conhost|osascript|schtasks)\b`,
    String.raw`\bcmd(\.exe)?\s*/[ck]\b`,
    String.raw`\b(iex|irm|iwr|invoke-(expression|webrequest|restmethod))\b`,
    String.raw`\b(curl|wget)\b[^\n]{0,300}(\||&&|;)\s*(sudo\s+)?(ba|z)?sh\b`,
    String.raw`base64\s+(-d|-D|--decode)[^\n]{0,80}\|\s*(ba|z)?sh\b`,
    String.raw`\b(ba|z)?sh\s+-c\b`,
  ].join('|'), 'i');
  // Compared without whitespace and prompt characters, so "$ curl …" on the page matches "curl …".
  const squash = (s) => s.replace(/[\s$>#]+/g, '').toLowerCase();
  const CODE = 'pre, code, kbd, samp, tt, textarea, input, [class*="code" i], [class*="command" i], [class*="snippet" i], [class*="terminal" i]';

  function onScreen(el) {
    try {
      if (el.checkVisibility && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
      const r = el.getBoundingClientRect();
      if (r.width < 20 || r.height < 8 || r.right <= 0 || r.left >= innerWidth) return false;
      const cs = getComputedStyle(el);
      return parseFloat(cs.fontSize) >= 8 && parseFloat(cs.opacity) > 0.2;
    } catch {
      return false;
    }
  }
  // Documentation pages offer "copy" buttons for install commands, and there the whole command is
  // printed in a code block the visitor can read. Anything else command-like is the attack.
  function printed(text) {
    const want = squash(text.slice(0, 4000));
    let n = 0;
    try {
      for (const el of document.querySelectorAll(CODE)) {
        if (++n > 4000) break;
        const raw = typeof el.value === 'string' ? el.value : el.innerText;
        if (!raw || raw.length < 8) continue;
        const have = squash(String(raw).slice(0, 100000));
        if (have.length >= want.length && have.includes(want) && onScreen(el)) return true;
      }
    } catch {}
    return false;
  }
  const hostile = (text) => typeof text === 'string' && text.length >= 8 && CMD.test(text.slice(0, 2000)) && !printed(text);
  const flag = (text) => {
    try {
      window.dispatchEvent(new CustomEvent('phishguard:clipboard', { detail: secret + '\n' + String(text).slice(0, 200) }));
    } catch {}
  };

  let scripted = 0; // inside document.execCommand('copy') called by the page
  const patched = new WeakSet();
  function patch(w) {
    try {
      if (!w || patched.has(w)) return;
      patched.add(w);
      // The person's own copy, cut or drag: leave it alone.
      const byUser = () => {
        const ev = w.event;
        return !scripted && !!ev && ev.isTrusted && /^(copy|cut|dragstart)$/.test(ev.type);
      };
      const clip = w.Clipboard?.prototype;
      if (clip) {
        const writeText = clip.writeText;
        const write = clip.write;
        clip.writeText = function (text) {
          if (hostile(String(text))) {
            flag(text);
            return Promise.resolve();
          }
          return writeText.call(this, text);
        };
        clip.write = async function (items) {
          try {
            for (const item of items || []) {
              if (!item.types?.includes('text/plain')) continue;
              const text = await (await item.getType('text/plain')).text();
              if (hostile(text)) return flag(text);
            }
          } catch {}
          return write.call(this, items);
        };
      }
      const setData = w.DataTransfer.prototype.setData;
      w.DataTransfer.prototype.setData = function (type, data) {
        if (!byUser() && /^text(\/plain)?$/i.test(String(type)) && hostile(String(data))) return flag(data);
        return setData.call(this, type, data);
      };
      const list = w.DataTransferItemList?.prototype;
      if (list) {
        const add = list.add;
        list.add = function (data, type) {
          if (!byUser() && typeof data === 'string' && /^text(\/plain)?$/i.test(String(type)) && hostile(data)) {
            flag(data);
            return null;
          }
          return add.apply(this, arguments);
        };
      }
      const execCommand = w.Document.prototype.execCommand;
      w.Document.prototype.execCommand = function (command, ...rest) {
        if (!/^(copy|cut)$/i.test(String(command))) return execCommand.call(this, command, ...rest);
        const el = this.activeElement;
        let text = String(this.getSelection?.() || '');
        if (el && typeof el.value === 'string' && typeof el.selectionStart === 'number') text = el.value.slice(el.selectionStart, el.selectionEnd) || text;
        if (hostile(text)) {
          flag(text);
          return false;
        }
        scripted++;
        try {
          return execCommand.call(this, command, ...rest);
        } finally {
          scripted--;
        }
      };
    } catch {}
  }
  patch(window);
  // A page could otherwise borrow untouched functions from a frame it has just created.
  try {
    for (const prop of ['contentWindow', 'contentDocument']) {
      const d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, prop);
      Object.defineProperty(HTMLIFrameElement.prototype, prop, {
        ...d,
        get() {
          const v = d.get.call(this);
          patch(prop === 'contentWindow' ? v : v?.defaultView);
          return v;
        },
      });
    }
  } catch {}
})();
