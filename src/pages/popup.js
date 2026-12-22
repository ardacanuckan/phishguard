import { t } from '../lib/messages.js';

const $ = (id) => document.getElementById(id);
const send = (msg) => chrome.runtime.sendMessage(msg);
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

for (const [id, key] of [['enabled-label', 'popup.enabled'], ['report', 'popup.report'], ['scanner', 'popup.scanner'], ['options', 'popup.options'], ['incidents-label', 'popup.incidents']]) {
  $(id).textContent = t(key);
}

async function render() {
  const state = await send({ type: 'pg:getState', tabId: tab?.id });
  const s = state?.tab;
  $('enabled').checked = !!state?.enabled;
  let host = '';
  try {
    host = new URL(tab.url).hostname;
  } catch {}
  const web = /^https?:/.test(tab?.url || '');
  const bare = host.replace(/^www\./, '');
  const trusted = !!state?.allowlist?.some((h) => h === host || h === bare || bare.endsWith('.' + h));

  let cls = '', title = t('level.safe');
  if (!state?.enabled) title = t('level.off');
  else if (!web || s?.exempt) title = t('level.exempt');
  else if (s?.level === 'danger') [cls, title] = ['danger', t('level.danger')];
  else if (s?.level === 'caution') [cls, title] = ['caution', t('level.caution')];
  else if (s?.official) [cls, title] = ['ok', t('level.official', { brand: s.official })];
  else if (s?.trusted || trusted) [cls, title] = ['ok', t('level.trusted')];
  $('status').className = cls;
  $('level').textContent = title;
  $('host').textContent = s?.unicodeHost && s.unicodeHost !== s.host ? `${s.unicodeHost}  (${s.host})` : s?.host || host;
  $('reasons').replaceChildren(...(s?.reasons || []).slice(0, 5).map((r) => Object.assign(document.createElement('li'), { textContent: r })));

  $('trust').hidden = $('report').hidden = !web;
  $('trust').textContent = t(trusted ? 'popup.untrust' : 'popup.trust');
  $('trust').onclick = async () => {
    await send({ type: 'pg:trust', host, on: !trusted });
    chrome.tabs.reload(tab.id);
    window.close();
  };
  $('incidents').replaceChildren(
    ...(state?.incidents?.length
      ? state.incidents.map((i) => Object.assign(document.createElement('div'), { textContent: `${new Date(i.ts).toLocaleString()} · ${i.host}`, title: i.reason }))
      : [Object.assign(document.createElement('div'), { textContent: t('popup.none'), className: 'muted' })]),
  );
}

$('enabled').addEventListener('change', async (e) => {
  await send({ type: 'pg:setEnabled', enabled: e.target.checked });
  render();
});
$('report').addEventListener('click', async () => {
  $('report').disabled = true;
  const r = await send({ type: 'pg:report', url: tab.url, host: new URL(tab.url).hostname, reason: 'reported by user' });
  $('msg').textContent = r?.sent ? t('popup.sent') : t('popup.logged');
});
$('scanner').addEventListener('click', async () => {
  // Prefer the real side panel (needs this click as the user gesture); fall back to a docked window.
  try {
    await chrome.sidePanel.open({ windowId: tab.windowId });
  } catch {
    await send({ type: 'pg:openScanner' });
  }
  window.close();
});
$('options').addEventListener('click', () => chrome.runtime.openOptionsPage());
render();
