// Protected brands: who gets impersonated, and which domains are really theirs.
//
// b(name, domains, opts)
//   domains   official registrable domains (any subdomain of these is trusted as the brand)
//   kw        extra hostname keywords. Prefix "~" marks a weak keyword (a dictionary word such as
//             "apple" or "chase") that only counts together with other evidence.
//   names     phrases that identify the brand in page text (defaults to the brand name)
//   inputs    form field names/ids that are specific to the brand's real login page
//   phrases   distinctive UI strings of the real login page
//   res       hosts that only the real login page (or a clone hot-linking it) loads from
//   soft      the brand's login legitimately appears on other domains (self-hosted products such as
//             GitLab, federated banks such as Sparkasse): content alone never blocks, the address must
//             look wrong too
import { skeleton } from './unicode.js';
import { parseHost } from './domains.js';

const b = (name, domains, opts = {}) => ({ name, domains, ...opts });

export const BRANDS = [
  // ── Identity / productivity ────────────────────────────────────────────────
  b('Microsoft', [
    'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office365.com', 'outlook.com',
    'sharepoint.com', 'onedrive.com', 'msauth.net', 'msftauth.net', 'azure.com', 'microsoft365.com', 'msn.com',
    'hotmail.com', 'skype.com', 'bing.com', 'windows.com', 'xbox.com', 'visualstudio.com', 'live.net',
    'onmicrosoft.com', 'office.net', 'cloud.microsoft', 'dynamics.com', 'powerbi.com', 'aka.ms',
    'microsoftonline.us', 'windowsazure.com', 'azure.net', 'msecnd.net', 'sharepointonline.com', 'outlook.de',
    'microsoftonline-p.com', 'windows.net', 'office365.us', 'microsoft.us',
  ], {
    kw: ['office365', 'o365', '~outlook', 'onedrive', 'sharepoint', 'hotmail', 'microsoft365', 'msonline'],
    names: ['microsoft', 'office 365', 'microsoft 365', 'onedrive', 'sharepoint'],
    inputs: ['loginfmt', 'i0116', 'i0118', 'idsibutton9'],
    phrases: ['email, phone, or skype', 'e-mail, telefon oder skype', 'e-posta, telefon veya skype'],
    res: ['aadcdn.msauth.net', 'aadcdn.msftauth.net', 'logincdn.msauth.net', 'logincdn.msftauth.net', 'aadcdn.microsoftonline-p.com'],
  }),
  b('Google', [
    'google.com', 'gmail.com', 'youtube.com', 'gstatic.com', 'google.de', 'google.com.tr',
    'google.co.uk', 'google.fr', 'google.es', 'google.it', 'google.nl', 'google.ch', 'google.at', 'google.pl',
    'google.ca', 'google.com.au', 'google.co.in', 'google.co.jp', 'google.com.br', 'googlemail.com', 'goo.gl',
    'withgoogle.com', 'google.dev', 'googleblog.com', 'android.com', 'chrome.com', 'chromium.org', 'g.co', 'youtu.be',
    'google', 'gle',
  ], {
    kw: ['gmail', 'youtube', 'googledrive', 'googledocs'],
    names: ['google', 'gmail'],
    inputs: ['identifierid'],
    phrases: ['to continue to gmail', 'use your google account', 'google hesabınızı kullanın', 'google-konto verwenden'],
  }),
  b('Apple', ['apple.com', 'icloud.com', 'me.com', 'mac.com', 'cdn-apple.com', 'apple'], {
    kw: ['~apple', 'icloud', 'appleid', 'itunes'],
    names: ['apple id', 'icloud', 'apple account', 'apple-id', 'apple kimliği'],
    phrases: ['sign in with your apple id', 'manage your apple account', 'sign in with apple account'],
  }),
  b('Amazon', [
    'amazon.com', 'amazon.de', 'amazon.co.uk', 'amazon.com.tr', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.nl',
    'amazon.ca', 'amazon.in', 'amazon.co.jp', 'amazon.dev', 'awsapps.com', 'a2z.com', 'amazon.jobs', 'primevideo.com',
    'aws.dev', 'amazon.eu', 'amazon.pl', 'amazon.se', 'amazon.com.au', 'amazon.com.br', 'amazon.com.mx', 'aws',
    'amazon', 'media-amazon.com', 'ssl-images-amazon.com', 'amazonpay.com', 'audible.com',
  ], { kw: ['~amazon', 'amazonaws', 'primevideo'], names: ['amazon', 'amazon web services', 'aws console'] }),
  b('Dropbox', ['dropbox.com', 'dropboxusercontent.com', 'dropbox.tech', 'dropboxstatic.com', 'docsend.com', 'hellosign.com'], { kw: ['docsend', 'hellosign'], names: ['dropbox', 'docsend'] }),
  b('DocuSign', ['docusign.com', 'docusign.net', 'docusign.eu'], {}),
  b('Adobe', ['adobe.com', 'adobelogin.com', 'adobe.io', 'acrobat.com', 'adobesign.com', 'echosign.com', 'typekit.net'], { kw: ['adobesign', '~acrobat'], names: ['adobe', 'acrobat sign', 'adobe sign'] }),
  b('Slack', ['slack.com', 'slack-edge.com', 'slackb.com', 'slack-files.com'], { kw: ['~slack'], names: ['slack'] }),
  b('Zoom', ['zoom.us', 'zoom.com', 'zoomgov.com', 'zoom.com.cn'], { kw: ['~zoom'], names: ['zoom'] }),
  b('GitHub', ['github.com', 'github.dev', 'githubassets.com', 'github.blog', 'githubstatus.com', 'ghcr.io', 'githubcopilot.com'], { names: ['github'], soft: true }),
  b('GitLab', ['gitlab.com', 'gitlab.net'], { soft: true }),
  b('Atlassian', ['atlassian.com', 'atlassian.net', 'jira.com', 'bitbucket.org', 'trello.com', 'statuspage.io', 'atl-paas.net'], { kw: ['bitbucket', '~trello', '~jira'], names: ['atlassian', 'jira', 'confluence', 'bitbucket', 'trello'], soft: true }),
  b('Notion', ['notion.so', 'notion.com', 'notion.new', 'notionusercontent.com'], { kw: ['~notion'], names: ['notion'] }),
  b('Okta', ['okta.com', 'oktacdn.com', 'okta-emea.com', 'oktapreview.com', 'okta-gov.com'], { names: ['okta'] }),
  b('Salesforce', ['salesforce.com', 'force.com', 'salesforce-sites.com', 'lightning.force.com', 'sfdcstatic.com'], {}),
  b('HubSpot', ['hubspot.com', 'hubspot.net', 'hs-sites.com', 'hubapi.com', 'hsforms.com'], {}),
  b('Calendly', ['calendly.com'], {}),
  b('Typeform', ['typeform.com'], {}),
  b('OpenAI', ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com'], { kw: ['chatgpt'], names: ['openai', 'chatgpt'] }),
  b('Anthropic', ['anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com'], { kw: ['~claude'], names: ['anthropic', 'claude'] }),
  b('1Password', ['1password.com', '1password.eu', '1password.ca', '1passwordusercontent.com'], { kw: ['onepassword'] }),
  b('LastPass', ['lastpass.com', 'lastpass.eu'], {}),
  b('Bitwarden', ['bitwarden.com', 'bitwarden.eu', 'bitwarden.net'], {}),
  // ── Social ─────────────────────────────────────────────────────────────────
  b('LinkedIn', ['linkedin.com', 'licdn.com', 'lnkd.in', 'linkedin.cn'], { inputs: ['session_key', 'session_password'] }),
  b('Facebook', ['facebook.com', 'fb.com', 'messenger.com', 'meta.com', 'fbcdn.net', 'facebook.net', 'fb.me', 'workplace.com', 'meta.ai'], { names: ['facebook', 'meta business'] }),
  b('Instagram', ['instagram.com', 'cdninstagram.com', 'threads.net', 'threads.com'], {}),
  b('WhatsApp', ['whatsapp.com', 'whatsapp.net', 'wa.me'], {}),
  b('X / Twitter', ['twitter.com', 'x.com', 't.co', 'twimg.com'], { kw: ['twitter'], names: ['twitter'] }),
  b('Telegram', ['telegram.org', 't.me', 'telegram.me'], { names: ['telegram'] }),
  b('Netflix', ['netflix.com', 'nflxext.com', 'nflximg.net', 'nflxvideo.net'], {}),
  b('Spotify', ['spotify.com', 'scdn.co', 'spotifycdn.com'], {}),
  // ── Payments / spend / fintech ─────────────────────────────────────────────
  b('PayPal', ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-corp.com', 'paypal.de', 'paypal.co.uk', 'paypal.cn', 'venmo.com', 'xoom.com'], {
    inputs: ['login_email', 'login_password'], phrases: ['log in to your paypal account', 'pay with paypal balance'],
  }),
  b('Stripe', ['stripe.com', 'stripe.network', 'stripecdn.com', 'stripe.dev', 'link.com'], { kw: ['~stripe'], names: ['stripe'] }),
  b('Spendesk', ['spendesk.com', 'spendesk.app'], {}),
  b('Pleo', ['pleo.io', 'pleo.com'], {}),
  b('Moss', ['getmoss.com'], { kw: ['getmoss'], names: ['moss'] }),
  b('Qonto', ['qonto.com', 'qonto.eu', 'qonto.co'], {}),
  b('Revolut', ['revolut.com', 'revolut.me', 'revolut.co.uk'], {}),
  b('Wise', ['wise.com', 'transferwise.com', 'wise.jobs'], { kw: ['~wise', 'transferwise'], names: ['wise', 'transferwise'] }),
  b('N26', ['n26.com'], { names: ['n26'] }),
  b('Klarna', ['klarna.com', 'klarna.net', 'klarnacdn.net'], {}),
  b('Adyen', ['adyen.com', 'adyenpayments.com'], {}),
  b('Mollie', ['mollie.com'], { kw: ['~mollie'] }),
  b('American Express', ['americanexpress.com', 'aexp-static.com', 'amex.com', 'americanexpress.de'], { kw: ['amex'], names: ['american express', 'amex'] }),
  b('Visa', ['visa.com', 'visa.de', 'visa.com.tr', 'visa.co.uk'], { kw: ['~visa'], names: ['verified by visa', 'visa secure'] }),
  b('Mastercard', ['mastercard.com', 'mastercard.de', 'mastercard.com.tr', 'mastercard.us'], { names: ['mastercard'] }),
  b('Brex', ['brex.com'], {}),
  b('Ramp', ['ramp.com'], { kw: ['~ramp'], names: [] }),
  b('Mercury', ['mercury.com'], { kw: ['~mercury'], names: ['mercury bank'] }),
  b('Carta', ['carta.com', 'carta.team'], { kw: ['~carta'], names: ['carta'] }),
  b('Coinbase', ['coinbase.com', 'cbhq.net', 'coinbase.org', 'base.org'], {}),
  b('Binance', ['binance.com', 'binance.us', 'binance.org', 'bnbstatic.com', 'binance.tr'], {}),
  b('Kraken', ['kraken.com'], { kw: ['~kraken'], names: ['kraken'] }),
  b('MetaMask', ['metamask.io'], {}),
  b('Ledger', ['ledger.com'], { kw: ['~ledger'], names: ['ledger live', 'ledger wallet'] }),
  b('Trade Republic', ['traderepublic.com'], { kw: ['traderepublic', 'trade-republic'], names: ['trade republic'] }),
  // ── Banks: Germany / Europe ────────────────────────────────────────────────
  b('Deutsche Bank', ['deutsche-bank.de', 'db.com', 'deutschebank.de', 'deutsche-bank.com', 'deutschebank.com', 'maxblue.de'], { kw: ['deutschebank', 'deutsche-bank'], names: ['deutsche bank'] }),
  b('Commerzbank', ['commerzbank.de', 'commerzbank.com', 'commerzbanking.de'], {}),
  b('Sparkasse', ['sparkasse.de', 'sparkasse.at', 'sparkassen-finanzportal.de'], { kw: ['~sparkasse'], names: ['sparkasse'], soft: true }),
  b('Volksbank', ['vr.de', 'volksbank.de', 'bvr.de'], { kw: ['~volksbank', '~raiffeisenbank'], names: ['volksbank', 'raiffeisenbank', 'vr-netkey'], soft: true }),
  b('ING', ['ing.de', 'ing.com', 'ing.nl', 'ing.be', 'ing-diba.de', 'ing.com.tr', 'ing.es', 'ing.it', 'ing.pl'], { kw: ['ing-diba', 'ingdiba'], names: ['ing-diba', 'ing deutschland', 'ing banking'] }),
  b('DKB', ['dkb.de'], { names: ['dkb', 'deutsche kreditbank'] }),
  b('Postbank', ['postbank.de'], {}),
  b('comdirect', ['comdirect.de'], {}),
  b('HypoVereinsbank', ['hypovereinsbank.de', 'unicredit.de', 'unicreditgroup.eu', 'unicredit.it'], { kw: ['unicredit'], names: ['hypovereinsbank', 'unicredit'] }),
  b('Targobank', ['targobank.de'], {}),
  b('Santander', ['santander.com', 'santander.de', 'santander.co.uk', 'santander.es', 'bancosantander.es', 'santander.com.br'], {}),
  b('HSBC', ['hsbc.com', 'hsbc.co.uk', 'hsbc.de', 'hsbc.com.tr', 'hsbc.com.hk'], { names: ['hsbc'] }),
  b('Barclays', ['barclays.co.uk', 'barclays.com', 'barclays.de', 'barclaycard.de', 'barclaycard.co.uk'], { kw: ['barclaycard'] }),
  b('BNP Paribas', ['bnpparibas.com', 'bnpparibas.fr', 'bnpparibas.de', 'consorsbank.de', 'mabanque.bnpparibas'], { kw: ['bnpparibas', 'consorsbank'], names: ['bnp paribas', 'consorsbank'] }),
  b('UBS', ['ubs.com'], { names: ['ubs'] }),
  b('Bunq', ['bunq.com'], {}),
  b('Monzo', ['monzo.com'], {}),
  // ── Banks: Türkiye ─────────────────────────────────────────────────────────
  b('Garanti BBVA', ['garantibbva.com.tr', 'garanti.com.tr', 'garantibbva.com', 'bbva.com', 'bbva.es'], { kw: ['garanti', 'garantibbva', 'bbva'], names: ['garanti bbva', 'garanti', 'bbva'] }),
  b('İş Bankası', ['isbank.com.tr', 'isbank.de', 'isbank.co.uk', 'maximum.com.tr'], { kw: ['isbank', 'isbankasi'], names: ['is bankasi', 'isbank', 'iscep'] }),
  b('Akbank', ['akbank.com', 'akbank.com.tr', 'akbank.de'], {}),
  b('Yapı Kredi', ['yapikredi.com.tr', 'yapikredi.com'], { kw: ['yapikredi', 'yapi-kredi'], names: ['yapi kredi'] }),
  b('Ziraat Bankası', ['ziraatbank.com.tr', 'ziraat.com.tr', 'ziraatbank.de', 'ziraatkatilim.com.tr'], { kw: ['ziraat', 'ziraatbank', 'ziraatbankasi'], names: ['ziraat bankasi', 'ziraat'] }),
  b('VakıfBank', ['vakifbank.com.tr'], { kw: ['vakifbank'], names: ['vakifbank'] }),
  b('Halkbank', ['halkbank.com.tr'], {}),
  b('QNB', ['qnb.com.tr', 'qnbfinansbank.com', 'qnb.com', 'enpara.com'], { kw: ['qnbfinansbank', 'finansbank', 'enpara'], names: ['qnb', 'finansbank', 'enpara'] }),
  b('DenizBank', ['denizbank.com', 'denizbank.de', 'denizbank.at'], {}),
  b('TEB', ['teb.com.tr', 'cepteteb.com.tr'], { kw: ['cepteteb'], names: ['cepteteb', 'turk ekonomi bankasi'] }),
  b('Papara', ['papara.com'], {}),
  b('e-Devlet', ['turkiye.gov.tr', 'e-devlet.gov.tr', 'edevlet.gov.tr'], { kw: ['edevlet', 'e-devlet', 'turkiyegovtr'], names: ['e-devlet', 'e devlet kapisi', 'turkiye.gov.tr'] }),
  // ── Banks: US ──────────────────────────────────────────────────────────────
  b('Chase', ['chase.com', 'jpmorgan.com', 'jpmorganchase.com', 'jpmchase.com'], { kw: ['~chase', 'jpmorgan'], names: ['chase bank', 'jpmorgan', 'chase online'] }),
  b('Bank of America', ['bankofamerica.com', 'bofa.com', 'ml.com'], { kw: ['bankofamerica', 'bofa'], names: ['bank of america'] }),
  b('Wells Fargo', ['wellsfargo.com', 'wf.com'], { kw: ['wellsfargo'], names: ['wells fargo'] }),
  b('Citi', ['citi.com', 'citibank.com', 'citigroup.com', 'citibank.de'], { kw: ['citibank'], names: ['citibank'] }),
  b('Silicon Valley Bank', ['svb.com'], { names: ['silicon valley bank'] }),
  // ── HR / accounting / logistics / telco ────────────────────────────────────
  b('Personio', ['personio.de', 'personio.com'], {}),
  b('DATEV', ['datev.de', 'datev.com'], { names: ['datev'] }),
  b('Attio', ['attio.com'], {}),
  b('Lexware', ['lexware.de', 'lexoffice.de', 'lexware.io'], { kw: ['lexoffice'], names: ['lexware', 'lexoffice'] }),
  b('DHL', ['dhl.com', 'dhl.de', 'deutschepost.de', 'dhl.com.tr', 'dhl.co.uk', 'dhlparcel.nl', 'dpdhl.com'], { kw: ['deutschepost'], names: ['dhl', 'deutsche post'] }),
  b('UPS', ['ups.com'], { names: ['ups'] }),
  b('FedEx', ['fedex.com'], {}),
  b('Deutsche Telekom', ['telekom.de', 'telekom.com', 't-online.de', 't-mobile.com', 't-systems.com'], { kw: ['~telekom', 't-online'], names: ['telekom', 't-online'] }),
  b('Vodafone', ['vodafone.de', 'vodafone.com', 'vodafone.com.tr', 'vodafone.co.uk'], {}),
  b('Booking.com', ['booking.com', 'bstatic.com'], { kw: ['~booking'], names: ['booking.com'] }),
  b('Airbnb', ['airbnb.com', 'airbnb.de', 'airbnb.com.tr', 'airbnb.co.uk', 'muscache.com'], {}),
  b('Elster', ['elster.de'], { kw: ['~elster'], names: ['elster', 'mein elster'] }),
  // ── Own organisation ───────────────────────────────────────────────────────
];

// Official-domain labels that are ordinary words: never strong evidence on their own.
const GENERIC_WORDS = new Set([
  'live', 'office', 'windows', 'meta', 'link', 'base', 'force', 'threads', 'workplace', 'messenger', 'dynamics',
  'maximum', 'android', 'chrome', 'chromium', 'azure', 'bing', 'audible', 'statuspage', 'citi', 'visa', 'maxblue',
  'acrobat', 'apple', 'amazon', 'slack', 'zoom', 'notion', 'stripe', 'wise', 'ramp', 'mercury', 'carta', 'kraken',
  'ledger', 'booking', 'elster', 'telekom', 'chase', 'claude', 'santander', 'monzo', 'mollie',
]);

/**
 * Build the lookup structures used by the analyzers.
 * @param {{name:string, domains:string[]}[]} custom user-defined brands from settings
 */
export function buildBrandIndex(custom = []) {
  const brands = [];
  const byDomain = new Map();
  const keywords = []; // {kw, brand, weak}
  for (const src of [...BRANDS, ...custom]) {
    const domains = (src.domains || []).map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (!src.name || !domains.length) continue;
    const brand = {
      name: src.name,
      domains,
      primary: domains[0],
      names: (src.names ?? [src.name]).map((n) => skeleton(n)),
      inputs: (src.inputs || []).map((s) => s.toLowerCase()),
      phrases: (src.phrases || []).map((s) => skeleton(s)),
      res: src.res || [],
      soft: !!src.soft,
    };
    brand.nameRes = brand.names.map((n) => new RegExp(`(?<![a-z0-9])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![a-z0-9])`));
    brands.push(brand);
    const seen = new Set();
    const add = (raw, weak) => {
      const kw = raw.toLowerCase();
      if (kw.length < 3 || seen.has(kw)) return;
      seen.add(kw);
      // "soft" brands show up in countless legitimate hostnames (gitlab.company.com).
      keywords.push({ kw, brand, weak: weak || brand.soft || kw.length <= 3 || GENERIC_WORDS.has(kw) });
    };
    const weakSet = new Set((src.kw || []).filter((k) => k.startsWith('~')).map((k) => k.slice(1)));
    for (const k of src.kw || []) add(k.replace(/^~/, ''), k.startsWith('~'));
    domains.forEach((d, i) => {
      byDomain.set(d, brand);
      const sld = parseHost(d).sld;
      // TLD-only "domains" such as ".google" contribute no keyword. Short labels of secondary
      // domains (youtu.be → "youtu") are too close to ordinary words to be evidence at all.
      if (sld && d.includes('.') && !(i > 0 && sld.length <= 5)) add(sld, weakSet.has(sld));
    });
  }
  return { brands, byDomain, keywords };
}

/** The brand that genuinely owns this hostname, if any. */
export function officialBrand(host, index) {
  // Anyone can publish on shared / user-content hosts, even when the parent domain is a brand's.
  if (parseHost(host).shared) return null;
  const labels = host.split('.');
  for (let i = 0; i < labels.length; i++) {
    const brand = index.byDomain.get(labels.slice(i).join('.'));
    if (brand) return brand;
  }
  return null;
}
