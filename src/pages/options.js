import { t } from '../lib/messages.js';
import { loadSettings, saveSettings, parseBrandLines, cleanDomain } from '../lib/settings.js';

const $ = (id) => document.getElementById(id);
for (const node of document.querySelectorAll('[data-t]')) node.textContent = t(node.dataset.t);

const CHECKS = ['enabled', 'linkScan', 'passwordLock', 'firstVisitNotice', 'rdapCheck', 'scanDownloads', 'autoReport'];
const settings = await loadSettings();
for (const id of CHECKS) $(id).checked = !!settings[id];
$('panelMode').value = settings.panelMode;
$('vtApiKey').value = settings.vtApiKey;
$('webhookUrl').value = settings.webhookUrl;
$('customBrands').value = settings.customBrands.map((b) => `${b.name}: ${b.domains.join(', ')}`).join('\n');
$('allowlist').value = settings.allowlist.join('\n');

async function save() {
  const patch = Object.fromEntries(CHECKS.map((id) => [id, $(id).checked]));
  patch.panelMode = $('panelMode').value;
  patch.vtApiKey = $('vtApiKey').value.trim();
  patch.webhookUrl = $('webhookUrl').value.trim();
  patch.customBrands = parseBrandLines($('customBrands').value);
  patch.allowlist = [...new Set($('allowlist').value.split('\n').map(cleanDomain).filter(Boolean))];
  await saveSettings(patch);
  $('saved').textContent = t('opt.saved');
  setTimeout(() => ($('saved').textContent = ''), 2500);
}
$('save').addEventListener('click', save);
$('testWebhook').addEventListener('click', async () => {
  await save();
  const r = await chrome.runtime.sendMessage({ type: 'pg:testWebhook' });
  $('webhookMsg').textContent = r?.sent ? '✓' : '✗ not delivered — check the URL';
});

async function renderIncidents() {
  const { incidents = [] } = await chrome.storage.local.get('incidents');
  $('incidents').replaceChildren(
    ...(incidents.length
      ? incidents.slice(0, 50).map((i) => Object.assign(document.createElement('div'), { textContent: `${new Date(i.ts).toLocaleString()} · ${i.kind} · ${i.host} — ${i.reason}` }))
      : [Object.assign(document.createElement('div'), { textContent: t('popup.none'), className: 'muted' })]),
  );
}
$('clearIncidents').addEventListener('click', async () => {
  await chrome.storage.local.set({ incidents: [] });
  renderIncidents();
});
renderIncidents();
