// All user-facing text. Findings are stored as codes and rendered here.
import { FILE_MESSAGES } from './file-messages.js';

const en = {
  // ── URL findings
  'url.embedded_domain': 'The address starts with the real {brand} domain "{real}" but actually belongs to a different site.',
  'url.homograph': 'The domain "{label}" uses look-alike characters from another alphabet to imitate {brand} ({real}).',
  'url.lookalike': 'The domain "{label}" swaps look-alike characters (0/o, 1/l, rn/m) to imitate {brand} ({real}).',
  'url.typosquat': 'The domain "{label}" is one typo away from {brand} ({real}).',
  'url.brand_other_tld': 'The name matches {brand}, but the real site is {real} — this ending is different.',
  'url.brand_token': 'The address uses the name "{brand}" but is not an official {brand} domain ({real}).',
  'url.brand_substring': 'The address contains the name "{brand}" but is not an official {brand} domain ({real}).',
  'url.auth_keyword': 'The address combines a brand name with words like "login", "secure" or "verify".',
  'url.mixed_script': 'The domain part "{label}" mixes alphabets ({scripts}), a common trick to fake an address.',
  'url.userinfo': 'The address hides its real destination behind "{user}@".',
  'url.ip_host': 'The site is addressed by a raw IP number instead of a name.',
  'url.suspicious_tld': 'The ending ".{tld}" is frequently used for throw-away scam sites.',
  'url.shared_hosting': 'The page lives on free shared hosting ({suffix}) where anyone can publish.',
  'url.many_subdomains': 'The address has an unusual number of sub-domains.',
  'url.long_host': 'The address is unusually long.',
  'url.many_hyphens': 'The domain has an unusual number of hyphens.',
  'url.odd_port': 'The site uses a non-standard port ({port}).',
  'url.path_brand': 'The real {brand} domain "{segment}" appears as a folder name to look legitimate.',
  // ── Page findings
  'page.impersonation': 'This page presents itself as a {brand} {kind} page, but {brand} only uses {real}.',
  'page.brand_lookalike': 'This page mentions {brand} next to a login form but is not on {real}.',
  'page.sensitive_on_suspect': 'The page asks for a password or card details on an address that imitates {brand}.',
  'page.sensitive_on_odd_url': 'The page asks for a password or card details on an unusual address.',
  'page.login_on_shared_hosting': 'A login form on free shared hosting ({suffix}).',
  'page.form_cross_domain': 'The form sends what you type to a different site ({target}).',
  'page.insecure_card': 'Card details would be sent without encryption (no HTTPS).',
  'page.insecure_password': 'The password would be sent without encryption (no HTTPS).',
  'page.new_domain': 'This domain was registered only {days} days ago.',
  'page.first_visit': 'First time you are asked for credentials on {host}. Check the address before typing.',
  'link.text_mismatch': 'The link text shows "{shown}" but it really opens "{actual}".',
  'mail.lookalike_sender': 'An e-mail address on this page uses a look-alike domain: {domain}',
  // ── File findings added by the background
  'source.referrer_flagged': 'The download was started from a page PhishGuard flagged.',
  'vt.malicious': '{count} of {total} antivirus engines on VirusTotal flag this exact file as malicious.',
  'vt.suspicious': '{count} antivirus engine(s) on VirusTotal flag this exact file.',
  'vt.clean': 'VirusTotal knows this file and no engine flags it ({total} engines).',
  'vt.unknown': 'VirusTotal has never seen this file.',
  'file.too_large': 'The file is larger than {limit} MB, so only its name and type were checked.',
  'file.unreadable': 'The content could not be fetched for inspection; only name and type were checked. Drop the saved file here for a full scan.',
  // ── UI
  'kind.login': 'sign-in', 'kind.payment': 'payment',
  'level.danger': 'Phishing blocked', 'level.caution': 'Be careful', 'level.safe': 'No issues found',
  'level.official': 'Verified: official {brand} site', 'level.trusted': 'You trust this site',
  'level.exempt': 'Not checked (internal page)', 'level.off': 'Protection is off',
  'blocked.title': 'This is very likely a phishing site',
  'blocked.subtitle': 'PhishGuard stopped the page before you could type anything.',
  'blocked.imitates': 'It imitates {brand}. The real address is {real}.',
  'blocked.address': 'Address you were sent to', 'blocked.why': 'Why it was blocked',
  'blocked.back': 'Get me out of here', 'blocked.real': 'Open the real {brand} site',
  'blocked.report': 'Report to my team', 'blocked.reported': 'Reported ✓',
  'blocked.proceed': 'I am sure this is safe — continue once', 'blocked.trust': 'Always trust this site',
  'blocked.frame': 'The fake form was embedded inside: {top}',
  'blocked.unicode_note': 'Highlighted characters are not normal Latin letters.',
  'banner.title': 'PhishGuard: be careful on this site', 'banner.dismiss': 'Dismiss',
  'banner.hint': 'If you know this site is fine, open the PhishGuard icon in the toolbar and choose “Trust this site”.',
  'frame.blocked': 'PhishGuard blocked this embedded form',
  'toast.first_visit': 'New site asking for credentials',
  'lock.title': 'First time you enter a password on this site', 'lock.card_title': 'First time you enter card details on this site',
  'lock.text': 'You have not used this address with this browser before. If you came here from a link in an e-mail or a message, stop and check that the address above is exactly the site you expect.',
  'lock.continue': 'I know this site, continue', 'lock.leave': 'Leave this page',
  'clip.title': 'PhishGuard stopped a hidden command',
  'clip.text': 'This page tried to put a command on your clipboard that you cannot see on the page. Do not paste anything into the Run dialog, PowerShell or a terminal, whatever the page tells you. Real "verify you are human" checks never ask for that.',
  'clip.reason': 'The page tried to copy a hidden command to the clipboard (fake verification trick).', 'clip.dismiss': 'OK, close',
  'toast.mail': 'Look-alike sender address', 'link.danger_title': 'This link leads to a suspected phishing site',
  'link.cancel': 'Stay here', 'link.open': 'Open anyway', 'link.tooltip_danger': 'PhishGuard: suspected phishing link',
  'link.tooltip_caution': 'PhishGuard: suspicious link',
  'popup.report': 'Report this site as phishing', 'popup.scanner': 'Open file scanner', 'popup.options': 'Settings',
  'popup.trust': 'Trust this site', 'popup.untrust': 'Stop trusting this site', 'popup.enabled': 'Protection',
  'popup.incidents': 'Recent blocks', 'popup.none': 'Nothing blocked yet.', 'popup.sent': 'Reported ✓',
  'popup.logged': 'Saved to the incident log ✓ (add a team webhook in Settings to notify others)',
  'panel.title': 'File scanner', 'panel.drop': 'Drop a file here or click to choose one',
  'panel.drop_hint': 'Files are analysed locally in your browser and never uploaded.',
  'panel.scanning': 'Scanning…', 'panel.clean': 'No threats found', 'panel.caution': 'Suspicious', 'panel.danger': 'Dangerous',
  'panel.clean_note': 'Static check only — this is not an antivirus guarantee.',
  'panel.paused': 'Stopped before it was saved to disk.', 'panel.resumed': 'Download released.',
  'panel.cancelled': 'Download cancelled.', 'panel.removed': 'File deleted.', 'panel.completed': 'The file was already saved to disk.',
  'panel.keep': 'Download anyway', 'panel.delete': 'Delete the file',
  'panel.from': 'from', 'panel.empty': 'No scans yet. Downloads are checked here automatically.',
  'panel.links': 'Links inside the file', 'panel.clear': 'Clear list', 'panel.partial': 'Parts of this file could not be inspected.',
  'notify.download_danger': 'Dangerous download stopped', 'notify.download_caution': 'Suspicious download stopped',
  'opt.title': 'PhishGuard settings', 'opt.protection': 'Protection', 'opt.enabled': 'Block phishing pages',
  'opt.links': 'Mark suspicious links and look-alike sender addresses in pages and webmail',
  'opt.password_lock': 'Hold password and card fields on sites I have never used until I confirm the address',
  'opt.first_visit': 'Tell me when a site I have never used asks for a password or card (used when the hold above is off)',
  'opt.downloads': 'Scan downloads before they are saved', 'opt.panel_mode': 'Show the scanner window',
  'opt.panel_always': 'for every download', 'opt.panel_risky': 'only when something is wrong',
  'opt.rdap': 'Check domain age online (sends the domain name of unknown login pages to rdap.org)',
  'opt.team': 'Team reporting', 'opt.webhook': 'Webhook URL (Slack / Teams incoming webhook)',
  'opt.auto_report': 'Report blocked pages automatically', 'opt.vt': 'VirusTotal API key (optional — only the file hash is sent)',
  'opt.brands': 'Extra protected brands', 'opt.brands_hint': 'One per line:  Name: domain.com, other-domain.com',
  'opt.allow': 'Trusted sites', 'opt.allow_hint': 'One domain per line. These are never flagged.',
  'opt.save': 'Save', 'opt.saved': 'Saved ✓',
  'opt.incidents': 'Incident log', 'opt.clear': 'Clear log', 'opt.test_webhook': 'Send test message',
  'report.text': '🚨 PhishGuard: suspected phishing — {url} ({reason})',
  'report.test': '✅ PhishGuard webhook test — reporting works.',
};

export const MESSAGES = { ...FILE_MESSAGES.en, ...en };

export function t(key, params = {}) {
  const tpl = MESSAGES[key] ?? key;
  return tpl.replace(/\{(\w+)\}/g, (_, k) => {
    const v = params[k];
    if (v === undefined || v === null) return '';
    return Array.isArray(v) ? v.join(', ') : String(v);
  });
}

/** Render one finding as a sentence. */
export function describe(f) {
  const params = { ...f.params };
  if (params.kind) params.kind = t('kind.' + params.kind);
  let text = t(f.code, params);
  if (params.inner) text = `${params.inner}: ${text}`;
  return text;
}
