// Settings storage shared by the service worker and the extension pages.
import { buildBrandIndex } from './brands.js';

export const DEFAULTS = {
  enabled: true,
  linkScan: true,
  firstVisitNotice: true,
  passwordLock: true, // unknown site + password/card field → typing is held until confirmed
  scanDownloads: true,
  panelMode: 'always', // 'always' | 'risky'
  rdapCheck: false,
  webhookUrl: '',
  autoReport: false,
  vtApiKey: '',
  customBrands: [], // [{name, domains: []}]
  allowlist: [], // hostnames or registrable domains
};

export async function loadSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULTS, ...(settings || {}) };
}

export async function saveSettings(patch) {
  const next = { ...(await loadSettings()), ...patch };
  await chrome.storage.local.set({ settings: next });
  return next;
}

/** Analyzer context: brand index + trusted hosts (permanent allowlist and session bypasses). */
export function makeCtx(settings, bypass = []) {
  return {
    index: buildBrandIndex(settings.customBrands),
    allow: new Set([...settings.allowlist, ...bypass].map((h) => String(h).trim().toLowerCase()).filter(Boolean)),
  };
}

/** Parse the "Name: a.com, b.com" lines of the options page. */
export function parseBrandLines(text) {
  return String(text || '')
    .split('\n')
    .map((line) => {
      const i = line.indexOf(':');
      if (i < 1) return null;
      const domains = line.slice(i + 1).split(/[,\s]+/).map(cleanDomain).filter(Boolean);
      const name = line.slice(0, i).trim();
      return name && domains.length ? { name, domains } : null;
    })
    .filter(Boolean);
}

export function cleanDomain(raw) {
  let d = String(raw || '').trim().toLowerCase();
  if (!d) return '';
  try {
    if (d.includes('/')) d = new URL(d.includes('://') ? d : 'https://' + d).hostname;
  } catch {}
  d = d.replace(/^\*\./, '').replace(/^www\./, '').replace(/\.$/, '');
  return /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(d) || /^xn--/.test(d) ? d : '';
}
