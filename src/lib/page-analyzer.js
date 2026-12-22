// Page stage: does the *content* look like a known brand's login / payment page on a domain
// that the brand does not own?
import { skeleton } from './unicode.js';
import { parseHost } from './domains.js';
import { officialBrand } from './brands.js';
import { finish } from './url-analyzer.js';

const LOGIN_WORDS = /(log ?in|sign ?in|signin|anmeld|einloggen|giris|oturum|verify|verif|secure|banking|online|password|passwort|sifre|parola|account|konto|hesap|authenticate|2fa|otp)/;

const finding = (code, weight, params = {}) => ({ code, weight, params });

/**
 * How strongly the page presents itself as `brand`.
 * `identity` = at least one signal that is about the page itself (title, real-login field names,
 * hot-linked brand assets) rather than a passing mention such as a "Sign in with Google" button.
 */
function brandEvidence(brand, s, sk, raw, articleLike) {
  let score = 0;
  let identity = false;
  const why = [];
  const has = (text) => brand.nameRes.some((re) => re.test(text));

  if (brand.inputs.length && s.inputs.some((i) => brand.inputs.includes(i.name) || brand.inputs.includes(i.id))) {
    score += 5; identity = true; why.push('fields');
  }
  if (brand.phrases.some((p) => sk.text.includes(p) || sk.placeholders.includes(p))) {
    score += 4; identity = true; why.push('phrases');
  }
  if (brand.res.length && s.resourceHosts.some((h) => brand.res.includes(h))) {
    score += 4; identity = true; why.push('assets');
  }
  if (s.faviconHosts.some((h) => brand.domains.some((d) => h === d || h.endsWith('.' + d)))) {
    score += 3; identity = true; why.push('favicon');
  }
  if (!articleLike) {
    if (has(sk.title)) {
      score += LOGIN_WORDS.test(sk.title) ? 4 : 2; identity = true; why.push('title');
    }
    if (has(sk.formContext) || has(sk.headings)) { score += 2; why.push('form'); }
    if (has(sk.logoHints)) { score += 2; why.push('logo'); }
    if (has(sk.text)) { score += 1; why.push('text'); }
    // The name only appears after undoing look-alike letters ("Mіcrоsоft"): deliberate evasion.
    if ((has(sk.title) && !has(raw.title)) || (has(sk.formContext) && !has(raw.formContext)) || (has(sk.headings) && !has(raw.headings))) {
      score += 3; identity = true; why.push('obfuscated');
    }
  }
  return { brand, score, identity, why };
}

/**
 * @param {ReturnType<import('./url-analyzer.js').analyzeUrl>} urlRes result of the URL stage
 * @param {object} s signals collected by the content script
 * @param {{index:object}} ctx
 */
export function analyzePage(urlRes, s, ctx) {
  const res = { ...urlRes, findings: [...urlRes.findings], impersonated: null, credentialForm: false, paymentForm: false };
  if (urlRes.exempt || urlRes.official || urlRes.trusted) return res;

  const sk = {
    title: skeleton(s.title || ''),
    text: skeleton(s.text || ''),
    headings: skeleton(s.headings || ''),
    formContext: skeleton(s.formContext || ''),
    logoHints: skeleton(s.logoHints || ''),
    placeholders: skeleton((s.inputs || []).map((i) => i.placeholder || '').join(' | ')),
  };
  const plain = (v) => String(v || '').toLowerCase().normalize('NFKC');
  const raw = { title: plain(s.title), formContext: plain(s.formContext), headings: plain(s.headings) };
  s = { inputs: [], resourceHosts: [], faviconHosts: [], formActionHosts: [], ...s };
  s.inputs = s.inputs.map((i) => ({ ...i, name: (i.name || '').toLowerCase(), id: (i.id || '').toLowerCase() }));

  const articleLike = (s.textLen || 0) > 4000;
  let best = null;
  for (const brand of ctx.index.brands) {
    const ev = brandEvidence(brand, s, sk, raw, articleLike);
    if (ev.score && (!best || ev.score > best.score || (ev.score === best.score && ev.identity && !best.identity))) best = ev;
  }
  const strongFields = best && (best.why.includes('fields') || best.why.includes('phrases'));
  const loginText = /(sign ?in|log ?in|anmelden|einloggen|giris yap|oturum ac|next|weiter|continue|devam|ileri)/.test(sk.formContext);
  const credentialForm = !!(s.hasPassword || strongFields || (s.hasEmailField && loginText && !articleLike));
  const paymentForm = !!s.hasCard;
  res.credentialForm = credentialForm;
  res.paymentForm = paymentForm;
  const sensitive = credentialForm || paymentForm;

  const foreignForm = s.formActionHosts.find((h) => parseHost(h).registrable !== urlRes.registrable && !officialBrand(h, ctx.index));
  const sameAsUrlBrand = best && urlRes.brand && best.brand.name === urlRes.brand.name;
  // The brand's own name under a country ending (airbnb.at): probably the real local site, so
  // looking like the brand is expected there. The URL finding alone decides.
  const localSite = sameAsUrlBrand && urlRes.findings.some((f) => f.code === 'url.brand_other_tld' && f.params.country);
  // Self-hosted / federated brands: the page looking like the product proves nothing by itself.
  const WEAK_URL = ['url.brand_token', 'url.brand_substring', 'url.shared_hosting'];
  const urlOddness = urlRes.findings.filter((f) => !WEAK_URL.includes(f.code)).reduce((n, f) => n + f.weight, 0);
  const softOk = !best?.brand.soft || urlOddness >= 25 || !!foreignForm;
  if (best && (localSite || !softOk)) best = null;

  if (best && sensitive && best.identity && (best.score >= 5 || (sameAsUrlBrand && best.score >= 3))) {
    res.impersonated = best.brand;
    if (!(urlRes.level === 'danger' && urlRes.brand)) res.brand = best.brand;
    res.findings.push(finding('page.impersonation', 85, {
      brand: best.brand.name, real: best.brand.primary, kind: credentialForm ? 'login' : 'payment',
    }));
  } else if (best && sensitive && best.identity && best.score >= 3) {
    res.brand ??= best.brand;
    res.findings.push(finding('page.brand_lookalike', 45, { brand: best.brand.name, real: best.brand.primary }));
  }

  const countrySite = urlRes.findings.some((f) => f.code === 'url.brand_other_tld' && f.params.country);
  if (sensitive && urlRes.brand && !res.impersonated && !countrySite && !(urlRes.brand.soft && urlOddness < 25)) {
    res.findings.push(finding('page.sensitive_on_suspect', 30, { brand: urlRes.brand.name }));
  } else if (sensitive && !urlRes.brand && urlRes.score >= 25) {
    res.findings.push(finding('page.sensitive_on_odd_url', 20));
  }
  if (credentialForm && urlRes.shared) res.findings.push(finding('page.login_on_shared_hosting', 25, { suffix: parseHost(urlRes.host).suffix }));

  if (sensitive && foreignForm) res.findings.push(finding('page.form_cross_domain', 20, { target: foreignForm }));
  if (s.insecure && !urlRes.dev) {
    if (paymentForm) res.findings.push(finding('page.insecure_card', 40));
    else if (s.hasPassword) res.findings.push(finding('page.insecure_password', 25));
  }
  return finish(res);
}
