// Hostname parsing with a compact public-suffix list (multi-label suffixes + shared hosting).

const MULTI_SUFFIXES = [
  // country second-level
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk',
  'com.tr', 'org.tr', 'net.tr', 'gov.tr', 'edu.tr', 'bel.tr', 'k12.tr', 'web.tr', 'gen.tr', 'av.tr', 'dr.tr',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'net.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'co.kr', 'or.kr', 'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in',
  'com.br', 'net.br', 'org.br', 'com.mx', 'org.mx', 'com.ar', 'com.co', 'com.pe', 'com.ve', 'com.ec', 'com.uy',
  'com.cn', 'net.cn', 'org.cn', 'com.hk', 'com.sg', 'com.tw', 'com.my', 'com.ph', 'com.vn', 'co.id', 'co.th',
  'co.za', 'org.za', 'co.il', 'org.il', 'com.ua', 'com.pl', 'net.pl', 'org.pl', 'com.ru', 'com.gr', 'com.cy',
  'co.at', 'or.at', 'com.pt', 'com.ro', 'co.hu', 'com.eg', 'com.sa', 'com.ng', 'co.ke', 'com.pk', 'com.bd',
  'com.es', 'org.es', 'com.de', 'eu.com', 'us.com', 'uk.com', 'de.com', 'gb.net', 'co.com', 'com.se',
];

// Suffixes where anyone can register a subdomain: the subdomain is the real "owner".
export const SHARED_HOSTING = [
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'r2.dev', 'web.app', 'firebaseapp.com', 'appspot.com',
  'vercel.app', 'netlify.app', 'herokuapp.com', 'onrender.com', 'fly.dev', 'glitch.me', 'repl.co', 'replit.app',
  'replit.dev', 'azurewebsites.net', 'blob.core.windows.net', 'web.core.windows.net', 'azureedge.net',
  'azurestaticapps.net', 'cloudfront.net', 's3.amazonaws.com', 'amazonaws.com', 'cloudfunctions.net',
  'run.app', 'googleusercontent.com', 'storage.googleapis.com', 'translate.goog', 'weebly.com', 'wixsite.com',
  'wixstudio.io', 'webflow.io', 'squarespace.com', 'godaddysites.com', 'wordpress.com', 'blogspot.com',
  'notion.site', 'framer.app', 'framer.website', 'carrd.co', 'surge.sh', 'ngrok.io', 'ngrok-free.app',
  'trycloudflare.com', 'duckdns.org', 'ddns.net', 'hopto.org', 'zapto.org', 'no-ip.org', 'serveo.net',
  'my.canva.site', 'typedream.app', 'webnode.page', 'mystrikingly.com', 'jimdosite.com', 'site123.me',
  'dweb.link', 'ipfs.io', 'backblazeb2.com', 'digitaloceanspaces.com', 'ondigitalocean.app', 'oraclecloudapps.com',
  'myshopify.com', 'zendesk.com', 'freshdesk.com', 'hubspotpagebuilder.com', 'powerappsportals.com',
  'my.site.com', 'softr.app', 'bubbleapps.io', 'glide.page', 'tiiny.site', 'netlify.com', 'codesandbox.io',
  'csb.app', 'stackblitz.io', 'lovable.app', 'bolt.host',
  // user-published content under a big brand's own domain
  'cloudapp.azure.com', 'cloudapp.net', 'app.github.dev', 'githubpreview.dev', 'hs-sites.com', 'hs-sites-eu1.com',
  'salesforce-sites.com', 'dropboxusercontent.com', 'claudeusercontent.com', 'oaiusercontent.com',
  'notionusercontent.com', 'githubusercontent.com', 'usercontent.goog', 'atlassian-dev.net',
];

// Single hosts where anyone can publish pages or files under paths.
export const USER_CONTENT_HOSTS = new Set([
  'sites.google.com', 'storage.googleapis.com', 'firebasestorage.googleapis.com', 'storage.cloud.google.com',
  'script.google.com', 'objectstorage.oraclecloud.com',
]);

// Second-level labels that act as public suffixes under country TLDs (amazon.com.be, hsbc.com.mt …).
const CC_SECOND_LEVEL = new Set(['com', 'co', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'gen', 'mil', 'nom']);

const SUFFIX_SET = new Set([...MULTI_SUFFIXES, ...SHARED_HOSTING]);
const SHARED_SET = new Set(SHARED_HOSTING);

export const DEV_TLDS = new Set(['localhost', 'test', 'local', 'internal', 'lan', 'home', 'example', 'invalid']);

export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'link', 'country', 'kim', 'work', 'support',
  'rest', 'cam', 'icu', 'cyou', 'sbs', 'cfd', 'buzz', 'quest', 'monster', 'lol', 'bond', 'beauty', 'hair', 'skin',
  'makeup', 'boats', 'autos', 'motorcycles', 'yachts', 'mom', 'pics', 'lat', 'loan', 'men', 'date', 'review',
  'stream', 'download', 'racing', 'win', 'bid', 'party', 'trade', 'webcam', 'science', 'accountant', 'faith',
  'cricket', 'gdn', 'vip', 'shop', 'online', 'site', 'website', 'space', 'fun', 'live', 'life', 'world', 'today',
  'club', 'info', 'biz', 'cc', 'pw', 'ws', 'su',
]);

export function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':') || host.startsWith('[');
}

export function isPrivateHost(host) {
  if (host === 'localhost') return true;
  const h = host.replace(/^\[|\]$/g, '');
  if (h === '::1' || /^f[cd]/i.test(h) || /^fe80:/i.test(h)) return true;
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(h);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
}

/**
 * Split a hostname into public suffix / registrable domain / subdomain.
 * @returns {{host:string, labels:string[], suffix:string, registrable:string, sld:string, subLabels:string[], shared:boolean, dev:boolean}}
 */
export function parseHost(host) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  const labels = host.split('.').filter(Boolean);
  let suffixLen = 1;
  for (let n = Math.min(4, labels.length - 1); n >= 2; n--) {
    if (SUFFIX_SET.has(labels.slice(-n).join('.'))) {
      suffixLen = n;
      break;
    }
  }
  if (suffixLen === 1 && labels.length >= 3 && labels[labels.length - 1].length === 2 && CC_SECOND_LEVEL.has(labels[labels.length - 2])) suffixLen = 2;
  if (labels.length <= suffixLen) suffixLen = Math.max(0, labels.length - 1);
  const suffix = labels.slice(labels.length - suffixLen).join('.');
  const sld = labels[labels.length - suffixLen - 1] || '';
  const registrable = suffix ? `${sld}.${suffix}` : sld;
  return {
    host,
    labels,
    suffix,
    registrable,
    sld,
    subLabels: labels.slice(0, Math.max(0, labels.length - suffixLen - 1)),
    shared: SHARED_SET.has(suffix) || USER_CONTENT_HOSTS.has(host),
    dev: DEV_TLDS.has(labels[labels.length - 1] || ''),
  };
}

export const registrableOf = (host) => parseHost(host).registrable;
