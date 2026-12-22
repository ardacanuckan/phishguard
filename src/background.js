// PhishGuard service worker: URL-stage blocking, page verdicts, link checks, download scanning.
import { analyzeUrl, unwrapUrl, finish } from './lib/url-analyzer.js';
import { analyzePage } from './lib/page-analyzer.js';
import { analyzeFile, analyzeFileMeta } from './lib/file-analyzer.js';
import { parseHost } from './lib/domains.js';
import { toUnicodeHost } from './lib/unicode.js';
import { t, describe } from './lib/messages.js';
import { loadSettings, saveSettings, makeCtx, cleanDomain } from './lib/settings.js';

const MAX_SCAN_BYTES = 50 * 1024 * 1024;
const EXT_ORIGIN = chrome.runtime.getURL('');
const PAGE = (name) => chrome.runtime.getURL(`src/pages/${name}`);

// ── State ────────────────────────────────────────────────────────────────────
const BYPASS_MS = 60 * 60_000; // "continue once" lasts an hour at most
let statePromise = null;
function getState() {
  statePromise ??= (async () => {
    const settings = await loadSettings();
    const { bypass = {} } = await chrome.storage.session.get('bypass');
    const live = Object.keys(bypass).filter((h) => Date.now() - bypass[h] < BYPASS_MS);
    return { settings, ctx: makeCtx(settings, live) };
  })();
  statePromise.catch(() => (statePromise = null)); // never cache a failed load
  return statePromise;
}
chrome.storage.onChanged.addListener((changes, area) => {
  if ((area === 'local' && changes.settings) || (area === 'session' && changes.bypass)) statePromise = null;
});

// Serialise read-modify-write updates of list-valued storage keys.
let writeChain = Promise.resolve();
function updateStored(area, key, fn, fallback) {
  writeChain = writeChain
    .then(async () => {
      const cur = (await chrome.storage[area].get(key))[key] ?? fallback;
      await chrome.storage[area].set({ [key]: fn(cur) });
    })
    .catch((e) => console.warn('PhishGuard storage', e));
  return writeChain;
}

const summarize = (res) => ({
  url: res.url,
  host: res.host,
  unicodeHost: res.unicodeHost,
  registrable: res.registrable,
  level: res.level,
  score: res.score,
  reasons: res.findings.map(describe),
  codes: res.findings.map((f) => f.code),
  brand: res.brand ? { name: res.brand.name, real: res.brand.primary } : null,
  official: res.official ? res.official.name : null,
  trusted: !!res.trusted,
  exempt: !!res.exempt,
});

// ── Incidents & team reporting ───────────────────────────────────────────────
async function logIncident(entry) {
  await updateStored('local', 'incidents', (list) => {
    const last = list[0];
    if (last && last.url === entry.url && entry.ts - last.ts < 10_000) return list;
    return [entry, ...list].slice(0, 200);
  }, []);
}

async function sendWebhook(text) {
  const { settings } = await getState();
  if (!/^https:\/\//i.test(settings.webhookUrl)) return false;
  try {
    const r = await fetch(settings.webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    return r.ok;
  } catch {
    return false;
  }
}

// Defang so chat tools do not turn the phishing URL into a clickable link.
const defang = (url) => String(url).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

async function report(url, reason) {
  return sendWebhook(t('report.text', { url: defang(url), reason }));
}

// ── Tab verdicts & badge ─────────────────────────────────────────────────────
async function setTabState(tabId, summary) {
  await chrome.storage.session.set({ ['tab:' + tabId]: summary });
  const badge =
    summary.level === 'danger' ? ['!', '#d92d20']
    : summary.level === 'caution' ? ['?', '#dc8a00']
    : summary.official ? ['✓', '#17803d']
    : ['', '#666666'];
  try {
    await chrome.action.setBadgeText({ tabId, text: badge[0] });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge[1] });
  } catch {}
}
chrome.tabs.onRemoved.addListener((tabId) => {
  recentBlocks.delete(tabId);
  chrome.storage.session.remove('tab:' + tabId);
});

const recentBlocks = new Map(); // tabId → { url, id, ts }

// Send the tab to the warning page and make sure it arrives. A redirect can be refused for a moment
// ("tabs cannot be edited right now") or lose a race with the navigation it is replacing, so the
// tab is checked again a few times and sent back if the blocked address is still showing.
async function showBlocked(tabId, blockedUrl, id) {
  const target = PAGE('blocked.html') + '?id=' + id;
  const attempt = async () => {
    try {
      const tab = await chrome.tabs.get(tabId);
      if ((tab.url || '').startsWith(EXT_ORIGIN) || (tab.pendingUrl || '').startsWith(EXT_ORIGIN)) return true;
      if (tab.url && tab.url !== blockedUrl && tab.pendingUrl !== blockedUrl) return true; // the person went elsewhere
      await chrome.tabs.update(tabId, { url: target });
    } catch {}
    return false;
  };
  if (await attempt()) return;
  for (const ms of [250, 800, 2000]) setTimeout(attempt, ms);
}
async function block(tabId, res, extra = {}) {
  // The URL stage, the commit check and the page stage can all fire for one navigation: block once.
  const prev = recentBlocks.get(tabId);
  if (prev && prev.url === res.url && Date.now() - prev.ts < 5000) {
    await showBlocked(tabId, res.url, prev.id);
    return;
  }
  const id = crypto.randomUUID();
  recentBlocks.set(tabId, { url: res.url, id, ts: Date.now() });
  const data = { ...summarize(res), id, ts: Date.now(), top: extra.top || null };
  await chrome.storage.session.set({ ['blocked:' + id]: data });
  await logIncident({ ts: data.ts, kind: 'page', url: res.url, host: res.unicodeHost, level: 'danger', brand: data.brand?.name || null, reason: data.reasons[0] || '' });
  await setTabState(tabId, data);
  await showBlocked(tabId, res.url, id);
  const { settings } = await getState();
  if (settings.autoReport) report(res.url, data.reasons[0] || '');
}

// ── URL stage: stop the navigation before the page renders ───────────────────
chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || d.tabId < 0 || (d.documentLifecycle && d.documentLifecycle !== 'active')) return;
  if (!/^https?:/.test(d.url)) return;
  const { settings, ctx } = await getState();
  if (!settings.enabled) return;
  const res = analyzeUrl(d.url, ctx);
  if (res.level === 'danger') await block(d.tabId, res);
});

chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0 || d.tabId < 0 || (d.documentLifecycle && d.documentLifecycle !== 'active')) return;
  if (d.url.startsWith(EXT_ORIGIN)) return;
  const { settings, ctx } = await getState();
  if (!/^https?:/.test(d.url)) return setTabState(d.tabId, { url: d.url, level: 'safe', exempt: true, reasons: [] });
  if (!settings.enabled) return setTabState(d.tabId, { url: d.url, level: 'safe', off: true, reasons: [] });
  const res = analyzeUrl(d.url, ctx);
  // The redirect issued in onBeforeNavigate can lose a race with the navigation itself; enforce it here too.
  if (res.level === 'danger') await block(d.tabId, res);
  else await setTabState(d.tabId, summarize(res));
});

// ── Page stage ───────────────────────────────────────────────────────────────
function sameSite(a, b) {
  try {
    return parseHost(new URL(a).hostname).registrable === parseHost(new URL(b).hostname).registrable;
  } catch {
    return false;
  }
}

async function isKnownSite(registrable, minAgeMs = 30 * 60_000) {
  const { known = {} } = await chrome.storage.local.get('known');
  if (known[registrable]) return true;
  try {
    // Only visits older than the cut-off are asked for; otherwise a site used every day returns
    // nothing but this week's pages and looks new.
    const cutoff = Date.now() - minAgeMs;
    const items = await chrome.history.search({ text: registrable, startTime: 0, endTime: cutoff, maxResults: 100 });
    return items.some((it) => {
      try {
        return parseHost(new URL(it.url).hostname).registrable === registrable && (it.lastVisitTime || 0) < cutoff;
      } catch {
        return false;
      }
    });
  } catch {
    return true; // if history is unavailable, stay quiet
  }
}
const markKnown = (registrable) =>
  updateStored('local', 'known', (k) => {
    const entries = Object.entries({ ...k, [registrable]: Date.now() });
    return Object.fromEntries(entries.sort((a, b) => b[1] - a[1]).slice(0, 2000));
  }, {});

async function domainAgeDays(registrable) {
  const { rdap = {} } = await chrome.storage.local.get('rdap');
  if (rdap[registrable] !== undefined) return rdap[registrable];
  let days = null;
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 4000);
    const r = await fetch('https://rdap.org/domain/' + encodeURIComponent(registrable), { signal: ctl.signal, credentials: 'omit' });
    clearTimeout(timer);
    if (r.ok) {
      const j = await r.json();
      const reg = (j.events || []).find((e) => e.eventAction === 'registration');
      if (reg) days = Math.max(0, Math.floor((Date.now() - Date.parse(reg.eventDate)) / 86_400_000));
    }
  } catch {}
  if (days !== null && Number.isFinite(days)) {
    updateStored('local', 'rdap', (c) => Object.fromEntries(Object.entries({ ...c, [registrable]: days }).slice(-500)), {});
  }
  return Number.isFinite(days) ? days : null;
}

const LOCK_HISTORY_MS = 3 * 24 * 3600_000;

// The person confirmed the address in the lock dialog. This only stops the dialog from coming back;
// it is not "trust": every phishing check keeps running on the site.
async function onConfirmSite(msg, sender) {
  const url = /^https?:/.test(sender.url || '') ? sender.url : sender.tab?.url || '';
  if (!/^https?:/.test(url)) return { ok: false };
  await markKnown(parseHost(new URL(url).hostname).registrable);
  return { ok: true };
}

// A page tried to copy a hidden command (see content/clipboard-guard.js). Logged, never sent to the
// team webhook by itself: the report would name a site on the word of a script running in it.
const clipSeen = new Map();
async function onClipboard(msg, sender) {
  const { settings } = await getState();
  if (!settings.enabled) return { quiet: true };
  // Name the frame that did it, not the page around it, and at most once per tab per half minute.
  const url = /^https?:/.test(sender.url || '') ? sender.url : sender.tab?.url || '';
  const tabId = sender.tab?.id;
  if (tabId === undefined || Date.now() - (clipSeen.get(tabId) || 0) < 30_000) return { quiet: true };
  clipSeen.set(tabId, Date.now());
  if (clipSeen.size > 500) clipSeen.clear();
  let host = '';
  try {
    host = toUnicodeHost(new URL(url).hostname);
  } catch {}
  const sample = String(msg.sample || '').slice(0, 200);
  await logIncident({ ts: Date.now(), kind: 'clipboard', url, host, level: 'danger', brand: null, reason: `${t('clip.reason')} ${sample}` });
  return { title: t('clip.title'), text: t('clip.text'), dismiss: t('clip.dismiss') };
}

async function onPageSignals(msg, sender) {
  const { settings, ctx } = await getState();
  const tabId = sender.tab?.id;
  let url = sender.url || '';
  if (url.startsWith('blob:')) url = url.slice(5); // blob:https://host/uuid → judge the creating origin
  // about:blank / srcdoc frames have no address of their own: they belong to the page around them.
  if (!/^https?:/.test(url)) url = sender.tab?.url || '';
  if (!settings.enabled || tabId === undefined || !/^https?:/.test(url)) return { quiet: true };
  const isTop = sender.frameId === 0;
  const urlRes = analyzeUrl(url, ctx);
  if (urlRes.exempt || urlRes.official || urlRes.trusted) {
    if (isTop) await setTabState(tabId, summarize(urlRes));
    return { quiet: true, linkScan: settings.linkScan };
  }
  const res = analyzePage(urlRes, msg.signals || {}, ctx);
  const sensitive = res.credentialForm || res.paymentForm;
  if (sensitive && settings.rdapCheck && res.level !== 'danger' && !res.dev && !res.shared) {
    const days = await domainAgeDays(res.registrable);
    if (days !== null && days < 90) {
      res.findings.push({ code: 'page.new_domain', weight: days < 30 ? 40 : 15, params: { days } });
      finish(res);
    }
  }
  if (res.level === 'danger') {
    // A frame with its own address is blanked in place: one bad embed must not take down the page around it.
    if (!isTop && /^https?:/.test(sender.url || '') && !sameSite(sender.url, sender.tab.url)) {
      const summary = summarize(res);
      await logIncident({ ts: Date.now(), kind: 'frame', url: res.url, host: res.unicodeHost, level: 'danger', brand: summary.brand?.name || null, reason: summary.reasons[0] || '' });
      return { frameBlocked: true, title: t('frame.blocked'), reasons: summary.reasons };
    }
    await block(tabId, res, { top: isTop ? null : sender.tab.url });
    return { blocked: true };
  }
  let notice = null;
  let lock = null;
  if (sensitive && settings.passwordLock && isTop) {
    // Whatever the page looks like: a site this browser has not used before does not get a password
    // or card number until the person has looked at the address. Sites visited before the last few
    // days count as used, so installing the extension does not lock everything.
    if (!(await isKnownSite(res.registrable, LOCK_HISTORY_MS))) {
      lock = { host: res.unicodeHost, title: t(res.credentialForm ? 'lock.title' : 'lock.card_title'), text: t('lock.text'), go: t('lock.continue'), leave: t('lock.leave') };
    }
  } else if (sensitive && isTop && res.level === 'safe' && settings.firstVisitNotice && !(await isKnownSite(res.registrable))) {
    notice = { title: t('toast.first_visit'), text: t('page.first_visit', { host: res.unicodeHost }) };
    markKnown(res.registrable);
  }
  const summary = summarize(res);
  if (isTop) await setTabState(tabId, summary);
  return {
    level: res.level,
    reasons: summary.reasons,
    host: res.unicodeHost,
    notice,
    lock,
    linkScan: settings.linkScan,
    ui: { title: t('banner.title'), hint: t('banner.hint'), dismiss: t('banner.dismiss') },
  };
}

// ── Links and e-mail addresses inside pages ──────────────────────────────────
// "Node.js", "setup.py", "README.md" look like domains but are file or product names.
const FILE_LIKE = /\.(js|ts|py|md|json|html?|css|txt|pdf|zip|sh|rb|go|rs|ya?ml|xml|csv|png|jpe?g|gif|svg|exe|docx?|xlsx?|pptx?)$/;
const DOMAIN_TEXT = /^(?:https?:\/\/)?((?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,})(?:[/:?#].*)?$/u;

function checkLink(link, ctx) {
  let target = link.href;
  if (target.startsWith('mailto:')) {
    const domain = target.slice(7).split('?')[0].split('@')[1];
    if (!domain) return null;
    target = 'https://' + domain;
  } else target = unwrapUrl(target);
  let res = analyzeUrl(target, ctx);
  if (target !== link.href && !link.href.startsWith('mailto:')) {
    // A redirect wrapper is judged too: the worse of wrapper and destination counts.
    const outer = analyzeUrl(link.href, ctx);
    if (outer.score > res.score) res = outer;
  }
  if (res.level !== 'safe') return { level: res.level, reason: describe(res.findings[0]) };
  // "www.netflix.com" written on a link that opens something else
  const shown = DOMAIN_TEXT.exec((link.text || '').trim().toLowerCase());
  if (shown && !FILE_LIKE.test(shown[1]) && !res.exempt && !link.href.startsWith('mailto:')) {
    try {
      const shownHost = new URL('https://' + shown[1]).hostname;
      const shownReg = parseHost(shownHost).registrable;
      const shownBrand = analyzeUrl('https://' + shownHost, ctx).official;
      const sameOwner = shownReg === res.registrable || (shownBrand && shownBrand === res.official);
      if (!sameOwner && shownHost.includes('.')) {
        // Showing a protected brand's address while going elsewhere is deliberate deception.
        return { level: shownBrand ? 'danger' : 'caution', reason: t('link.text_mismatch', { shown: toUnicodeHost(shownHost), actual: res.unicodeHost }) };
      }
    } catch {}
  }
  return null;
}

async function onAnalyzeLinks(msg) {
  const { settings, ctx } = await getState();
  if (!settings.enabled || !settings.linkScan) return { results: [] };
  const results = [];
  (msg.links || []).slice(0, 400).forEach((link, i) => {
    try {
      const v = checkLink(link, ctx);
      if (v) results.push({ i, ...v });
    } catch {}
  });
  return {
    results,
    ui: { title: t('link.danger_title'), cancel: t('link.cancel'), open: t('link.open'), tipDanger: t('link.tooltip_danger'), tipCaution: t('link.tooltip_caution') },
  };
}

async function onAnalyzeEmails(msg) {
  const { settings, ctx } = await getState();
  if (!settings.enabled || !settings.linkScan) return { flagged: [] };
  const flagged = [];
  for (const domain of (msg.domains || []).slice(0, 200)) {
    try {
      const res = analyzeUrl('https://' + domain, ctx);
      if (res.score >= 60) flagged.push({ domain, text: t('mail.lookalike_sender', { domain: res.unicodeHost }), reason: describe(res.findings[0]) });
    } catch {}
  }
  return { flagged, title: t('toast.mail') };
}

// ── Downloads ────────────────────────────────────────────────────────────────
const basename = (p) => String(p || '').split(/[\\/]/).pop();

function nameFromUrl(url) {
  try {
    const u = new URL(url);
    if (u.protocol === 'data:' || u.protocol === 'blob:') return '';
    return decodeURIComponent(u.pathname.split('/').pop() || '');
  } catch {
    return '';
  }
}

function nameFromDisposition(header) {
  if (!header) return '';
  const star = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ''));
    } catch {}
  }
  const plain = /filename\s*=\s*("?)([^";]+)\1/i.exec(header);
  return plain ? plain[2].trim() : '';
}

async function readCapped(response, cap) {
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

async function fetchBlobViaTab(url) {
  let origin;
  try {
    origin = new URL(url).origin;
  } catch {
    return null;
  }
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (!tab.url || !tab.url.startsWith(origin)) continue;
    try {
      const r = await chrome.tabs.sendMessage(tab.id, { type: 'pg:fetchBlob', url }, { frameId: 0 });
      if (r?.ok) return Uint8Array.from(atob(r.b64), (c) => c.charCodeAt(0));
    } catch {}
  }
  return null;
}

/** @returns {{bytes: Uint8Array|null, name: string, why?: 'too_large'|'unreadable'}} */
async function fetchDownload(item) {
  const url = item.finalUrl || item.url;
  if (item.totalBytes > MAX_SCAN_BYTES) return { bytes: null, name: '', why: 'too_large' };
  if (url.startsWith('blob:')) {
    const bytes = await fetchBlobViaTab(url);
    return { bytes, name: '', why: bytes ? undefined : 'unreadable' };
  }
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), FETCH_LIMIT_MS);
    // Cookies only when the download was started from the file's own site (or typed directly):
    // a page on another site must not be able to make us send an authenticated request.
    const credentials = !item.referrer || sameSite(item.referrer, url) ? 'include' : 'omit';
    const r = await fetch(url, { credentials, signal: ctl.signal, cache: 'force-cache' });
    if (!r.ok) {
      clearTimeout(timer);
      return { bytes: null, name: '', why: 'unreadable' };
    }
    const name = nameFromDisposition(r.headers.get('content-disposition'));
    if (+r.headers.get('content-length') > MAX_SCAN_BYTES) {
      ctl.abort();
      return { bytes: null, name, why: 'too_large' };
    }
    const bytes = await readCapped(r, MAX_SCAN_BYTES);
    clearTimeout(timer);
    return { bytes, name, why: bytes ? undefined : 'too_large' };
  } catch {
    return { bytes: null, name: '', why: 'unreadable' };
  }
}

async function virusTotal(sha256, apiKey) {
  try {
    const r = await fetch('https://www.virustotal.com/api/v3/files/' + sha256, { headers: { 'x-apikey': apiKey }, credentials: 'omit' });
    if (r.status === 404) return { code: 'vt.unknown', weight: 0, params: {} };
    if (!r.ok) return null;
    const stats = (await r.json())?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;
    const total = Object.values(stats).reduce((a, b) => a + (b || 0), 0);
    const count = (stats.malicious || 0) + (stats.suspicious || 0);
    if (count >= 3) return { code: 'vt.malicious', weight: 90, params: { count, total } };
    if (count >= 1) return { code: 'vt.suspicious', weight: 40, params: { count, total } };
    return { code: 'vt.clean', weight: 0, params: { total } };
  } catch {
    return null;
  }
}

function saveScan(scan) {
  return updateStored('session', 'scans', (list) => [scan, ...list.filter((s) => s.id !== scan.id)].slice(0, 30), []);
}

async function openPanel(focus) {
  const { panelWindowId } = await chrome.storage.session.get('panelWindowId');
  if (panelWindowId !== undefined) {
    try {
      await chrome.windows.update(panelWindowId, focus ? { focused: true, drawAttention: true } : {});
      return;
    } catch {}
  }
  const width = 430;
  let pos = { width, height: 760 };
  try {
    const w = await chrome.windows.getLastFocused();
    if (w && w.left !== undefined) pos = { width, height: Math.max(520, w.height), top: w.top, left: Math.max(0, w.left + w.width - width) };
  } catch {}
  const base = { url: PAGE('panel.html'), type: 'popup', focused: true };
  try {
    // Docked at the right edge of the browser window; let Chrome place it if that spot is off-screen.
    const win = await chrome.windows.create({ ...base, ...pos }).catch(() => chrome.windows.create({ ...base, width, height: 760 }));
    await chrome.storage.session.set({ panelWindowId: win.id });
  } catch (e) {
    console.warn('PhishGuard panel', e);
  }
}
chrome.windows.onRemoved.addListener(async (id) => {
  const { panelWindowId } = await chrome.storage.session.get('panelWindowId');
  if (panelWindowId === id) chrome.storage.session.remove('panelWindowId');
});

const fileVerdict = (result) => ({
  level: result.level,
  score: result.score,
  type: result.type,
  sha256: result.sha256,
  size: result.size,
  partial: !!result.partial,
  reasons: result.findings.map((f) => ({ text: describe(f), weight: f.weight })),
  urls: (result.urls || []).slice(0, 20),
});

function rescore(result) {
  result.findings.sort((a, b) => b.weight - a.weight);
  result.score = Math.min(100, result.findings.reduce((s, f) => s + f.weight, 0));
  result.level = result.score >= 80 ? 'danger' : result.score >= 40 ? 'caution' : 'clean';
  return result;
}

// Two hooks, one scan per download:
//  • onCreated starts the scan as early as possible.
//  • onDeterminingFilename lets us hold the file: Chrome does not give a download its final name
//    (and so does not finish it) until every listener has answered, so a bad file can be paused
//    before it ever appears in the Downloads folder.
const HOLD_LIMIT_MS = 25_000;
const FETCH_LIMIT_MS = 20_000; // must stay below the hold limit so a verdict exists before release
// File types that carry active content: if these cannot be inspected, say so loudly.
const OPAQUE_RISK = /\.(pdf|docx?|docm|xlsx?|xlsm|pptx?|pptm|rtf|zip|rar|7z|iso|img|html?|svg|one)$/i;
const tracked = new Map(); // downloadId → { done: Promise, setName(name) }
function track(item) {
  let entry = tracked.get(item.id);
  if (!entry) {
    let setName;
    const named = new Promise((resolve) => (setName = resolve));
    entry = { setName };
    tracked.set(item.id, entry);
    entry.done = handleDownload(item, named)
      .catch((e) => console.warn('PhishGuard download scan', e))
      .finally(() => setTimeout(() => tracked.delete(item.id), 60_000));
  }
  return entry;
}
chrome.downloads.onCreated.addListener((item) => {
  if (item.state === 'in_progress') track(item);
});
chrome.downloads.onDeterminingFilename.addListener((item, suggest) => {
  const entry = track(item);
  entry.setName(item.filename);
  let answered = false;
  const release = () => {
    if (!answered) {
      answered = true;
      suggest();
    }
  };
  const timer = setTimeout(release, HOLD_LIMIT_MS);
  entry.done.finally(() => {
    clearTimeout(timer);
    release();
  });
  return true; // suggest() is called asynchronously
});

async function handleDownload(item, named) {
  if (item.byExtensionId === chrome.runtime.id) return;
  const { settings, ctx } = await getState();
  if (!settings.enabled || !settings.scanDownloads) return;

  const url = item.finalUrl || item.url;
  if (await isAllowedOnce(url)) return;
  const scan = {
    id: 'dl-' + item.id, downloadId: item.id, ts: Date.now(), status: 'scanning', url,
    name: nameFromUrl(url) || 'download',
    source: /^https?:/.test(url) ? toUnicodeHost(new URL(url).hostname) : url.split(':')[0] + ':',
  };
  await saveScan(scan);
  if (settings.panelMode === 'always') openPanel(false);

  // The name Chrome will save under arrives through onDeterminingFilename, normally within milliseconds.
  const [fetched, suggested] = await Promise.all([
    fetchDownload(item),
    Promise.race([named, new Promise((resolve) => setTimeout(resolve, 500))]),
  ]);
  scan.name = basename(suggested) || fetched.name || scan.name;
  const meta = { name: scan.name, mime: item.mime, sourceUrl: url };
  const analyze = (u) => analyzeUrl(u, ctx);

  let result;
  if (fetched.bytes) result = await analyzeFile(fetched.bytes, meta, { analyzeUrl: analyze });
  else {
    result = analyzeFileMeta(meta);
    result.findings.push(
      fetched.why === 'too_large'
        ? { code: 'file.too_large', weight: OPAQUE_RISK.test(scan.name) ? 40 : 0, params: { limit: MAX_SCAN_BYTES / 1048576 } }
        : { code: 'file.unreadable', weight: OPAQUE_RISK.test(scan.name) ? 40 : 0, params: {} },
    );
  }
  if (item.referrer && /^https?:/.test(item.referrer) && analyze(item.referrer).level !== 'safe') {
    result.findings.push({ code: 'source.referrer_flagged', weight: 30, params: {} });
  }
  if (settings.vtApiKey && result.sha256) {
    const vt = await virusTotal(result.sha256, settings.vtApiKey);
    if (vt) result.findings.push(vt);
  }
  rescore(result);
  Object.assign(scan, fileVerdict(result));

  if (result.level === 'clean') scan.status = 'released';
  else {
    // Cancel while Chrome is still waiting for the file name: the file never reaches the Downloads
    // folder. (Pausing is not enough: a fully received file completes as soon as it is named.)
    const state = (await chrome.downloads.search({ id: item.id }))[0]?.state;
    if (state === 'in_progress') {
      try {
        await chrome.downloads.cancel(item.id);
        scan.status = 'blocked';
        scan.canRetry = /^https?:/.test(url);
      } catch {
        scan.status = 'completed';
      }
    } else scan.status = state === 'complete' ? 'completed' : 'cancelled';
  }
  await saveScan(scan);

  if (result.level !== 'clean') {
    await logIncident({ ts: Date.now(), kind: 'download', url, host: scan.name, level: result.level, brand: null, reason: scan.reasons[0]?.text || '' });
    openPanel(true);
    try {
      chrome.notifications.create('scan-' + item.id, {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon128.png'),
        title: t(result.level === 'danger' ? 'notify.download_danger' : 'notify.download_caution'),
        message: `${scan.name}\n${scan.reasons[0]?.text || ''}`,
        priority: 2,
      });
    } catch {}
    if (settings.autoReport && result.level === 'danger') report(url, `${scan.name}: ${scan.reasons[0]?.text || ''}`);
  }
}

const ALLOW_ONCE_MS = 10 * 60_000;
async function isAllowedOnce(url) {
  const { allowOnce = {} } = await chrome.storage.session.get('allowOnce');
  return Date.now() - (allowOnce[url] || 0) < ALLOW_ONCE_MS;
}

async function onDownloadAction({ scanId, action }) {
  const { scans = [] } = await chrome.storage.session.get('scans');
  const scan = scans.find((s) => s.id === scanId);
  if (!scan || scan.downloadId === undefined) return { ok: false };
  try {
    if (action === 'allow' && scan.status === 'blocked' && scan.canRetry) {
      // Remember the decision so a manual retry from the page is not stopped again either.
      await updateStored('session', 'allowOnce', (m) => ({ ...m, [scan.url]: Date.now() }), {});
      await chrome.downloads.erase({ id: scan.downloadId });
      await chrome.downloads.download({ url: scan.url });
      scan.status = 'released';
    } else if (action === 'delete' && scan.status === 'completed') {
      await chrome.downloads.removeFile(scan.downloadId).catch(() => {});
      await chrome.downloads.erase({ id: scan.downloadId });
      scan.status = 'removed';
    } else return { ok: false };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
  await saveScan(scan);
  return { ok: true };
}

// ── Message router ───────────────────────────────────────────────────────────
const fromExtensionPage = (sender) => !sender.tab || (sender.url || '').startsWith(EXT_ORIGIN);

async function setTrust(host, on) {
  host = cleanDomain(host) || String(host || '').toLowerCase();
  if (!host) return;
  // Serialised and read fresh, so two quick changes cannot overwrite each other.
  await updateStored('local', 'settings', (stored) => {
    const list = (stored.allowlist || []).filter((h) => h !== host);
    if (on) list.push(host);
    return { ...stored, allowlist: list };
  }, {});
  statePromise = null;
}

const handlers = {
  'pg:pageSignals': onPageSignals,
  'pg:analyzeLinks': onAnalyzeLinks,
  'pg:analyzeEmails': onAnalyzeEmails,
  'pg:confirmSite': onConfirmSite,
  'pg:clipboard': onClipboard,
};
// Deliberately nothing here can trust a site or change settings: a web page can overlay or
// script anything shown inside it, so those actions only exist on extension pages.

const pageHandlers = {
  'pg:getState': async (msg) => {
    const { settings } = await getState();
    const key = 'tab:' + msg.tabId;
    const got = await chrome.storage.session.get(key);
    const { incidents = [] } = await chrome.storage.local.get('incidents');
    return { enabled: settings.enabled, tab: got[key] || null, incidents: incidents.slice(0, 5), allowlist: settings.allowlist, hasWebhook: !!settings.webhookUrl };
  },
  'pg:setEnabled': async (msg) => ({ ok: !!(await saveSettings({ enabled: !!msg.enabled })) }),
  'pg:trust': async (msg) => {
    await setTrust(msg.host, msg.on !== false);
    return { ok: true };
  },
  'pg:bypass': async (msg) => {
    await updateStored('session', 'bypass', (b) => ({ ...b, [String(msg.host).toLowerCase()]: Date.now() }), {});
    statePromise = null;
    return { ok: true };
  },
  'pg:report': async (msg) => {
    await logIncident({ ts: Date.now(), kind: 'report', url: msg.url, host: msg.host || '', level: 'danger', brand: null, reason: msg.reason || 'reported by user' });
    return { sent: await report(msg.url, msg.reason || 'reported by user') };
  },
  'pg:testWebhook': async () => ({ sent: await sendWebhook(t('report.test')) }),
  'pg:openScanner': async () => {
    await openPanel(true);
    return { ok: true };
  },
  'pg:downloadAction': onDownloadAction,
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== 'string') return;
  const handler = handlers[msg.type] || (fromExtensionPage(sender) ? pageHandlers[msg.type] : null);
  if (!handler) return;
  Promise.resolve()
    .then(() => handler(msg, sender))
    .then((r) => sendResponse(r ?? null))
    .catch((e) => {
      console.warn('PhishGuard', msg.type, e);
      sendResponse(null);
    });
  return true;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: false }).catch(() => {});
});
