import test from 'node:test';
import assert from 'node:assert/strict';
import { buildBrandIndex } from '../src/lib/brands.js';
import { analyzeUrl, unwrapUrl } from '../src/lib/url-analyzer.js';
import { analyzePage } from '../src/lib/page-analyzer.js';
import { punyDecode, toUnicodeHost, skeleton, editDistance } from '../src/lib/unicode.js';
import { parseHost } from '../src/lib/domains.js';

const ctx = { index: buildBrandIndex(), allow: new Set(['trusted-partner.example.org']) };
const url = (u) => analyzeUrl(u, ctx);
const codes = (r) => r.findings.map((f) => f.code);

test('punycode + skeleton basics', () => {
  assert.equal(punyDecode('mnchen-3ya'), 'münchen');
  assert.equal(toUnicodeHost('xn--80ak6aa92e.com'), 'аррӏе.com');
  assert.equal(skeleton('nеtflіх'), 'netflix');
  assert.equal(skeleton('Mіcrоsоft'), 'microsoft');
  assert.equal(skeleton('İş Bankası'), 'is bankasi');
  assert.equal(editDistance('paypal', 'paypla'), 1);
  assert.equal(editDistance('microsoft', 'mircosoft'), 1);
});

test('registrable domain parsing', () => {
  assert.equal(parseHost('a.b.garanti.com.tr').registrable, 'garanti.com.tr');
  assert.equal(parseHost('evil.github.io').registrable, 'evil.github.io');
  assert.equal(parseHost('x.blob.core.windows.net').registrable, 'x.blob.core.windows.net');
  assert.equal(parseHost('login.account-verify.localhost').registrable, 'account-verify.localhost');
});

test('official sites are recognised and never flagged', () => {
  for (const u of [
    'https://login.microsoftonline.com/common/oauth2/authorize', 'https://www.netflix.com/login',
    'https://www.paypal.com/signin', 'https://accounts.google.com/', 'https://contoso.sharepoint.com/sites/x',
    'https://internetsubesi.garantibbva.com.tr/', 'https://www.amazon.com.tr/', 'https://github.com/login',
    'https://banking.ing.de/', 'https://meine.deutsche-bank.de/', 'https://outlook.office.com/mail/',
  ]) {
    const r = url(u);
    assert.ok(r.official, u);
    assert.equal(r.level, 'safe', u);
  }
});

test('homograph attacks are blocked from the URL alone', () => {
  const cases = [
    ['https://nеtflіх.com/login', 'Netflix'], // Cyrillic е і х
    ['https://xn--80ak6aa92e.com/', 'Apple'], // аррӏе.com, fully Cyrillic
    ['https://mіcrosoft.com/', 'Microsoft'], // Cyrillic і
    ['https://paypaļ.com/', 'PayPal'], // diacritic
    ['https://gοogle.com/', 'Google'], // Greek omicron
    ['https://nеtflіх.account-check.localhost:8377/x', 'Netflix'],
  ];
  for (const [u, brand] of cases) {
    const r = url(u);
    assert.equal(r.level, 'danger', u);
    assert.equal(r.brand?.name, brand, u);
    assert.ok(codes(r).includes('url.homograph'), u);
  }
});

test('look-alike, embedded-domain and typo domains', () => {
  assert.equal(url('https://paypa1.com/').level, 'danger');
  assert.equal(url('https://rnicrosoft.com/').level, 'danger');
  assert.equal(url('https://micr0soft-support.com/').brand?.name, 'Microsoft');
  const emb = url('https://login.microsoftonline.com.secure-auth.xyz/common');
  assert.equal(emb.level, 'danger');
  assert.ok(codes(emb).includes('url.embedded_domain'));
  assert.equal(url('https://paypal.com-account-verify.info/').level, 'danger');
  assert.equal(url('https://www.paypal.com.xyz/').level, 'danger');
  const typo = url('https://netfllix.com/');
  assert.equal(typo.level, 'caution');
  assert.ok(codes(typo).includes('url.typosquat'));
  const token = url('https://microsoft-login.secure-portal.net/');
  assert.equal(token.level, 'caution');
  assert.equal(token.brand.name, 'Microsoft');
  assert.equal(url('https://docusign.documents-view.top/sign').level, 'caution');
  assert.equal(url('https://user:pw@paypal.com@evil.example.net/').level !== 'safe', true);
});

test('ordinary sites stay quiet', () => {
  for (const u of [
    'https://www.wikipedia.org/', 'https://news.ycombinator.com/', 'https://www.zeit.de/index',
    'https://müller.de/', 'https://яндекс.рф/', 'https://x.com.tr/', 'https://t.co.uk/', 'https://apple-farm.co.uk/',
    'https://amazon-rainforest.org/', 'https://www.stripes.com/', 'https://my-app.vercel.app/', 'https://example.shop/',
    'https://berliner-sparkasse.de/', 'https://www.bahn.de/', 'https://outlook-magazine.com/',
    'http://192.168.1.1/admin', 'http://localhost:3000/login', 'https://trusted-partner.example.org/paypal-login',
    'https://example.com/?redirect=https://github.com/login', 'https://linear.app/', 'https://www.figma.com/login',
  ]) {
    assert.equal(url(u).level, 'safe', `${u} → ${JSON.stringify(codes(url(u)))}`);
  }
});

test('mail redirect wrappers are unwrapped', () => {
  const inner = 'https://paypa1.com/x';
  assert.equal(unwrapUrl('https://eur01.safelinks.protection.outlook.com/?url=' + encodeURIComponent(inner) + '&data=1'), inner);
  assert.equal(unwrapUrl('https://www.google.com/url?q=' + encodeURIComponent(inner)), inner);
  assert.equal(unwrapUrl('https://example.com/a'), 'https://example.com/a');
});

const msClone = {
  title: 'Sign in to your account', textLen: 180, text: 'Microsoft Sign in Email, phone, or Skype No account? Create one! Can’t access your account? Next',
  headings: 'Sign in', formContext: 'Sign in Email, phone, or Skype Next', logoHints: 'microsoft_logo.svg',
  inputs: [{ type: 'email', name: 'loginfmt', id: 'i0116', placeholder: 'Email, phone, or Skype' }],
  hasPassword: false, hasEmailField: true, hasCard: false, resourceHosts: [], faviconHosts: [], formActionHosts: [],
};

test('a Microsoft login clone on an unrelated domain is impersonation', () => {
  const r = analyzePage(url('https://sharedocs-portal.com/auth'), msClone, ctx);
  assert.equal(r.level, 'danger');
  assert.equal(r.impersonated.name, 'Microsoft');
});

test('the same content on the real domain is fine', () => {
  assert.equal(analyzePage(url('https://login.microsoftonline.com/'), msClone, ctx).level, 'safe');
});

test('homoglyphs in page text do not hide the brand', () => {
  const s = { ...msClone, inputs: [{ type: 'password', name: 'p', id: 'p' }], hasPassword: true, title: 'Mіcrоsоft 365 – Sіgn іn', text: 'Sign in to continue', formContext: 'Sign in', logoHints: '' };
  assert.equal(analyzePage(url('https://docs-share.net/'), s, ctx).level, 'danger');
});

test('fake PayPal payment page', () => {
  const s = {
    title: 'PayPal – Secure payment', textLen: 300, text: 'Pay with your card. PayPal', headings: 'Confirm your card', formContext: 'Card number Expiry CVV Pay now',
    logoHints: 'paypal logo', inputs: [{ type: 'text', name: 'cardnumber', id: 'cc', autocomplete: 'cc-number' }], hasCard: true, hasPassword: false,
    resourceHosts: [], faviconHosts: [], formActionHosts: [],
  };
  const r = analyzePage(url('https://checkout-secure-pay.com/'), s, ctx);
  assert.equal(r.level, 'danger');
  assert.equal(r.impersonated.name, 'PayPal');
});

test('legit third-party pages that merely mention brands are not blocked', () => {
  // SaaS login with "Sign in with Google / Microsoft" buttons
  const saas = {
    title: 'Log in – Acme Analytics', textLen: 260, text: 'Log in to Acme. Continue with Google. Continue with Microsoft. Email Password Forgot password?',
    headings: 'Welcome back', formContext: 'Continue with Google Continue with Microsoft Email Password Log in', logoHints: 'google microsoft acme',
    inputs: [{ type: 'email', name: 'email', id: 'email' }, { type: 'password', name: 'password', id: 'password' }],
    hasPassword: true, hasEmailField: true, hasCard: false, resourceHosts: ['accounts.google.com'], faviconHosts: [], formActionHosts: [],
  };
  assert.equal(analyzePage(url('https://app.acme-analytics.io/login'), saas, ctx).level, 'safe');
  // Shop checkout showing a PayPal logo next to the card form
  const shop = {
    title: 'Checkout – Nordic Bikes', textLen: 900, text: 'Order summary … pay by card or PayPal', headings: 'Payment', formContext: 'Card number Expiry CVC or pay with PayPal',
    logoHints: 'visa mastercard paypal', inputs: [{ type: 'text', name: 'cardnumber', autocomplete: 'cc-number' }], hasCard: true, hasPassword: false,
    resourceHosts: [], faviconHosts: [], formActionHosts: [],
  };
  assert.equal(analyzePage(url('https://nordic-bikes.com/checkout'), shop, ctx).level, 'safe');
  // Long article about Microsoft with a newsletter login in the header
  const article = {
    title: 'Microsoft Outlook sign-in outage explained', textLen: 9000, text: 'microsoft '.repeat(50), headings: 'Microsoft outage', formContext: 'Email Password Sign in',
    logoHints: '', inputs: [{ type: 'password', name: 'pw' }], hasPassword: true, hasEmailField: true, resourceHosts: [], faviconHosts: [], formActionHosts: [],
  };
  assert.equal(analyzePage(url('https://technews.example.com/a'), article, ctx).level, 'safe');
});

test('custom brands from settings are protected too', () => {
  const c = { index: buildBrandIndex([{ name: 'Acme Fund', domains: ['acmefund.vc'] }]) };
  assert.ok(analyzeUrl('https://portal.acmefund.vc/', c).official);
  assert.equal(analyzeUrl('https://acmefund-vc.com/login', c).brand?.name, 'Acme Fund');
  assert.equal(analyzeUrl('https://аcmefund.vc/', c).level, 'danger');
});

test('review regressions: real brand sites and self-hosted products are not blocked', () => {
  for (const u of ['https://www.amazon.com.be/', 'https://www.google.com.qa/', 'https://www.hsbc.com.mt/', 'https://support.youth.org/',
    'https://login.microsoftonline-p.com/', 'https://login.windows.net/', 'https://gitlab.gnome.org/users/sign_in', 'https://www.airbnb.at/login',
    'https://sites.google.com/view/x', 'https://jira.company.example/login.jsp']) {
    assert.equal(url(u).level, 'safe', `${u} → ${JSON.stringify(codes(url(u)))}`);
  }
  assert.notEqual(url('https://openal.org/').level, 'danger');
  const login = (title, text) => ({ title, textLen: 200, text, headings: title, formContext: 'Username Password Sign in', logoHints: '',
    inputs: [{ type: 'password', name: 'password' }], hasPassword: true, hasEmailField: true, resourceHosts: [], faviconHosts: [], formActionHosts: [] });
  assert.equal(analyzePage(url('https://gitlab.gnome.org/users/sign_in'), login('Sign in · GitLab', 'GitLab Community Edition'), ctx).level, 'safe');
  assert.equal(analyzePage(url('https://www.berliner-sparkasse.de/de/home/login-online-banking.html'), login('Online-Banking Login – Berliner Sparkasse', 'Sparkasse Anmelden'), ctx).level, 'safe');
  assert.equal(analyzePage(url('https://www.airbnb.at/login'), login('Log in – Airbnb', 'Airbnb'), ctx).level, 'safe');
  // …but the same looks on a deceptive address still block.
  assert.equal(analyzePage(url('https://gitlab-login.secure-verify.top/'), login('Sign in · GitLab', 'GitLab'), ctx).level, 'danger');
  assert.equal(analyzePage(url('https://sparkasse.kunden-sicherheit.top/'), login('Sparkasse Online-Banking Login', 'Sparkasse'), ctx).level, 'danger');
});

test('user-content hosts under brand domains are not treated as the brand', () => {
  for (const u of ['https://x.westeurope.cloudapp.azure.com/', 'https://storage.googleapis.com/bucket/login.html', 'https://abc-8080.app.github.dev/', 'https://sites.google.com/view/portal']) {
    assert.equal(url(u).official, null, u);
  }
  const r = analyzePage(url('https://storage.googleapis.com/bucket/login.html'), msClone, ctx);
  assert.equal(r.level, 'danger');
});

test('redirect unwrapping only trusts the real wrapper hosts', () => {
  assert.equal(unwrapUrl('https://google.evil.com/url?q=https://example.org'), 'https://google.evil.com/url?q=https://example.org');
  assert.equal(unwrapUrl('https://evillinkedin.com/redir/x?url=https://example.org'), 'https://evillinkedin.com/redir/x?url=https://example.org');
  assert.equal(unwrapUrl('https://www.google.de/url?q=https://example.org/a'), 'https://example.org/a');
});
