import { t } from '../lib/messages.js';

const $ = (id) => document.getElementById(id);
const id = new URLSearchParams(location.search).get('id');
const key = 'blocked:' + id;
const data = (await chrome.storage.session.get(key))[key];
const send = (msg) => chrome.runtime.sendMessage(msg);

$('title').textContent = t('blocked.title');
$('subtitle').textContent = t('blocked.subtitle');
$('address-label').textContent = t('blocked.address');
$('why-label').textContent = t('blocked.why');
$('back').textContent = t('blocked.back');
$('report').textContent = t('blocked.report');
$('proceed').textContent = t('blocked.proceed');
$('trust').textContent = t('blocked.trust');

const leave = async () => {
  const tab = await chrome.tabs.getCurrent();
  await chrome.tabs.create({});
  if (tab) chrome.tabs.remove(tab.id);
};
$('back').addEventListener('click', leave);

if (!data) {
  $('reasons').append(Object.assign(document.createElement('li'), { textContent: 'Details for this block are no longer available.' }));
  for (const el of ['report', 'proceed', 'trust']) $(el).hidden = true;
} else {
  // Show the address the way the attacker wants it to look, with foreign characters marked.
  let foreign = false;
  for (const ch of data.unicodeHost || data.host) {
    if (/[^\x00-\x7f]/.test(ch)) {
      foreign = true;
      $('host').append(Object.assign(document.createElement('mark'), { textContent: ch }));
    } else $('host').append(ch);
  }
  if (data.unicodeHost !== data.host) $('puny').textContent = data.host;
  $('url').textContent = data.url.length > 300 ? data.url.slice(0, 300) + '…' : data.url;
  if (foreign) {
    $('unicode-note').hidden = false;
    $('unicode-note').textContent = t('blocked.unicode_note');
  }
  if (data.top) {
    $('frame-note').hidden = false;
    $('frame-note').textContent = t('blocked.frame', { top: data.top });
  }
  if (data.brand) {
    $('imitates').textContent = t('blocked.imitates', { brand: data.brand.name, real: data.brand.real });
    if (data.brand.real.includes('.')) {
      $('real').hidden = false;
      $('real').textContent = t('blocked.real', { brand: data.brand.name });
      $('real').href = 'https://' + data.brand.real;
    }
  }
  for (const r of data.reasons) $('reasons').append(Object.assign(document.createElement('li'), { textContent: r }));

  $('report').addEventListener('click', async () => {
    $('report').disabled = true;
    const r = await send({ type: 'pg:report', url: data.url, host: data.unicodeHost, reason: data.reasons[0] });
    $('report').textContent = r?.sent ? t('blocked.reported') : t('popup.logged');
  });
  $('proceed').addEventListener('click', async () => {
    await send({ type: 'pg:bypass', host: data.host });
    location.replace(data.top || data.url);
  });
  $('trust').addEventListener('click', async () => {
    await send({ type: 'pg:trust', host: data.host, on: true });
    location.replace(data.top || data.url);
  });
}
