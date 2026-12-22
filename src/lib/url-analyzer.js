// URL stage: decide from the address alone whether a link imitates a protected brand.
import { toUnicodeHost, skeleton, leetFold, scriptsOf, hasNonAscii, editDistance } from './unicode.js';
import { parseHost, isIpHost, isPrivateHost, SUSPICIOUS_TLDS, USER_CONTENT_HOSTS } from './domains.js';
import { officialBrand } from './brands.js';

export const DANGER = 80;
export const CAUTION = 40;
export const levelOf = (score) => (score >= DANGER ? 'danger' : score >= CAUTION ? 'caution' : 'safe');

const AUTH_WORDS = new Set([
  'login', 'log-in', 'signin', 'sign-in', 'logon', 'secure', 'security', 'verify', 'verification', 'account',
  'accounts', 'update', 'auth', 'authenticate', 'sso', 'support', 'billing', 'payment', 'payments', 'pay',
  'wallet', 'confirm', 'password', 'recover', 'recovery', 'unlock', 'alert', 'portal', 'online', 'service',
  'webmail', 'mail', 'admin', 'banking', 'bank', 'id', 'access', 'validate', 'invoice', 'helpdesk', 'team',
  'giris', 'sube', 'internetsubesi', 'guvenlik', 'dogrulama', 'hesap', 'odeme',
  'anmelden', 'anmeldung', 'konto', 'sicherheit', 'kundenservice', 'bestaetigen', 'zahlung',
]);

const finding = (code, weight, params = {}) => ({ code, weight, params });

/** Best brand-imitation finding for one hostname, or null. */
function brandFinding(uHost, parsed, index) {
  const uLabels = uHost.split('.');
  const suffixLen = parsed.suffix ? parsed.suffix.split('.').length : 0;
  const sldRaw = uLabels[uLabels.length - suffixLen - 1] || '';
  const sld = skeleton(sldRaw);
  const sldLeet = leetFold(sld);
  const nonAscii = hasNonAscii(sldRaw);
  const countryTld = parsed.labels[parsed.labels.length - 1].length === 2;
  const ownerLabels = uLabels.slice(0, uLabels.length - suffixLen).map(skeleton);
  const split = (l) => [l, ...l.split(/[-_]/)].filter(Boolean);
  const tokens = new Set(ownerLabels.flatMap(split));
  const leetTokens = new Set([...tokens].map(leetFold));
  // tokens that were written with non-Latin look-alike characters
  const foreignTokens = new Set(
    uLabels.slice(0, uLabels.length - suffixLen).flatMap(split).filter(hasNonAscii).map(skeleton),
  );
  const owner = ownerLabels.join('.'); // everything left of the public suffix
  const embeds = (domain) => {
    for (let at = owner.indexOf(domain); at !== -1; at = owner.indexOf(domain, at + 1)) {
      const before = at === 0 || owner[at - 1] === '.';
      const after = owner[at + domain.length];
      if (before && (after === undefined || after === '.' || after === '-')) return true;
    }
    return false;
  };
  const hasAuthWord = [...tokens].some((t) => AUTH_WORDS.has(t));

  let best = null;
  const consider = (f, brand) => {
    if (!best || f.weight > best.f.weight) best = { f, brand };
  };

  // A real brand domain pasted in front of the attacker's domain: login.microsoftonline.com.evil.xyz
  for (const [domain, brand] of index.byDomain) {
    if (!domain.includes('.')) continue;
    if (embeds(domain)) {
      consider(finding('url.embedded_domain', 90, { brand: brand.name, real: domain }), brand);
    }
  }

  for (const { kw, brand, weak } of index.keywords) {
    const p = { brand: brand.name, real: brand.primary, label: sldRaw };
    if (sld === kw) {
      if (nonAscii) consider(finding('url.homograph', 95, p), brand);
      // Under a country ending this is very often the brand's own local site (airbnb.at, google.com.qa).
      else consider(finding('url.brand_other_tld', weak || countryTld ? 30 : 55, { ...p, country: countryTld }), brand);
      continue;
    }
    if (kw.length >= 4 && sldLeet === leetFold(kw)) {
      consider(finding(nonAscii ? 'url.homograph' : 'url.lookalike', nonAscii ? 95 : 80, p), brand);
      continue;
    }
    if (kw.length >= 5) {
      const max = kw.length >= 10 ? 2 : 1;
      if (Math.abs(sld.length - kw.length) <= max && editDistance(sld, kw, max) <= max) {
        consider(finding(nonAscii ? 'url.homograph' : 'url.typosquat', nonAscii ? 90 : weak ? 35 : 60, p), brand);
        continue;
      }
    }
    if (foreignTokens.has(kw) || (kw.length >= 5 && [...foreignTokens].some((t) => leetFold(t) === leetFold(kw)))) {
      consider(finding('url.homograph', 95, { ...p, label: uHost }), brand);
    } else if (tokens.has(kw)) {
      consider(finding('url.brand_token', weak ? 25 : 50, p), brand);
    } else if (kw.length >= 5 && leetTokens.has(leetFold(kw))) {
      consider(finding('url.lookalike', 80, p), brand);
    } else if (!weak && kw.length >= 7 && [...tokens].some((t) => Math.abs(t.length - kw.length) <= 1 && editDistance(t, kw, 1) <= 1)) {
      consider(finding('url.typosquat', 55, p), brand);
    } else if (kw.length >= 6 && ownerLabels.some((l) => l.includes(kw))) {
      consider(finding('url.brand_substring', weak ? 20 : 45, p), brand);
    }
  }
  if (best && hasAuthWord && best.f.weight < 80) {
    return { ...best, extra: finding('url.auth_keyword', 20) };
  }
  return best;
}

/**
 * @param {string} urlStr
 * @param {{index: ReturnType<import('./brands.js').buildBrandIndex>, allow?: Set<string>}} ctx
 */
export function analyzeUrl(urlStr, ctx) {
  const res = {
    url: urlStr, host: '', unicodeHost: '', registrable: '', official: null, brand: null, trusted: false,
    exempt: false, shared: false, dev: false, findings: [], score: 0, level: 'safe',
  };
  let u;
  try {
    u = new URL(urlStr);
  } catch {
    res.exempt = true;
    return res;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    res.exempt = true;
    return res;
  }
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  res.host = host;
  res.unicodeHost = toUnicodeHost(host);

  if (isIpHost(host)) {
    res.registrable = host;
    if (isPrivateHost(host)) res.exempt = true;
    else res.findings.push(finding('url.ip_host', 30, { host }));
    return finish(res);
  }
  if (host === 'localhost' || !host.includes('.')) {
    res.registrable = host;
    res.exempt = true;
    return res;
  }

  const parsed = parseHost(host);
  res.registrable = parsed.registrable;
  res.shared = parsed.shared;
  res.dev = parsed.dev;

  if (ctx.allow && (ctx.allow.has(host) || ctx.allow.has(parsed.registrable))) {
    res.trusted = true;
    return res;
  }
  const official = officialBrand(host, ctx.index);
  if (official) {
    res.official = official;
    return res;
  }

  // On user-content hosts the brand name in the address is the hoster's, not a claim by the page.
  const bf = USER_CONTENT_HOSTS.has(host) ? null : brandFinding(res.unicodeHost, parsed, ctx.index);
  if (bf) {
    res.brand = bf.brand;
    res.findings.push(bf.f);
    if (bf.extra) res.findings.push(bf.extra);
  }

  // Script mixing inside one label (Latin + Cyrillic etc.) is almost never legitimate.
  const mixed = res.unicodeHost.split('.').find((l) => {
    const s = scriptsOf(l);
    return s.length > 1 && s.includes('Latin');
  });
  if (mixed && !res.findings.some((f) => f.code === 'url.homograph')) {
    res.findings.push(finding('url.mixed_script', 45, { label: mixed, scripts: scriptsOf(mixed).join(' + ') }));
  }
  if (u.username) res.findings.push(finding('url.userinfo', 40, { user: decodeURIComponent(u.username).slice(0, 60) }));

  const tld = parsed.labels[parsed.labels.length - 1];
  if (SUSPICIOUS_TLDS.has(tld)) res.findings.push(finding('url.suspicious_tld', 15, { tld }));
  if (parsed.shared) res.findings.push(finding('url.shared_hosting', 10, { suffix: parsed.suffix }));
  if (parsed.subLabels.length >= 4) res.findings.push(finding('url.many_subdomains', 10));
  if (res.unicodeHost.length > 60) res.findings.push(finding('url.long_host', 10));
  const uSld = res.unicodeHost.split('.').slice(-parsed.suffix.split('.').length - 1)[0] || '';
  if ((uSld.match(/-/g) || []).length >= 3) res.findings.push(finding('url.many_hyphens', 10));
  if (u.port && !parsed.dev) res.findings.push(finding('url.odd_port', 10, { port: u.port }));

  // A real brand domain used as a folder name: evil.com/login.microsoftonline.com/...
  let path = u.pathname.toLowerCase();
  try {
    path = decodeURIComponent(path);
  } catch {}
  for (const seg of path.split('/')) {
    if (!seg.includes('.') || seg.length > 80) continue;
    const brand = officialBrand(seg, ctx.index);
    if (brand && /^[a-z0-9.-]+$/.test(seg) && !/\.(html?|php|aspx?|js|css|png|jpg|svg|pdf)$/.test(seg)) {
      res.findings.push(finding('url.path_brand', 25, { brand: brand.name, segment: seg }));
      res.brand ??= brand;
      break;
    }
  }
  return finish(res);
}

export function finish(res) {
  res.findings.sort((a, b) => b.weight - a.weight);
  res.score = Math.min(100, res.findings.reduce((s, f) => s + f.weight, 0));
  res.level = levelOf(res.score);
  return res;
}

/** Follow well-known mail-security / redirect wrappers to the real destination. */
export function unwrapUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const h = u.hostname;
    let inner = null;
    if (h.endsWith('.safelinks.protection.outlook.com')) inner = u.searchParams.get('url');
    else if (/^(www\.)?google\.(com|[a-z]{2}|com?\.[a-z]{2})$/.test(h) && u.pathname === '/url') inner = u.searchParams.get('q') || u.searchParams.get('url');
    else if (h === 'l.facebook.com' || h === 'lm.facebook.com' || h === 'l.instagram.com') inner = u.searchParams.get('u');
    else if (h === 'urldefense.com' || h === 'urldefense.proofpoint.com') {
      const m = /\/v3\/__(.+?)__;/.exec(u.pathname + u.search);
      inner = m ? m[1] : u.searchParams.get('u')?.replace(/-/g, '%').replace(/_/g, '/');
    } else if ((h === 'linkedin.com' || h.endsWith('.linkedin.com')) && u.pathname.startsWith('/redir/')) inner = u.searchParams.get('url');
    if (inner) {
      try {
        inner = decodeURIComponent(inner);
      } catch {}
      if (/^https?:\/\//i.test(inner)) return inner;
    }
  } catch {}
  return urlStr;
}
