// PhishGuard static file scanner. Pure heuristics over bytes: nothing is ever executed or evaluated.
import { listEntries, readEntry, inflate } from './zip.js';

const MB = 1024 * 1024;
const LIMITS = { deepScan: 50 * MB, pdfStreams: 2000, inflatedTotal: 30 * MB, entry: 10 * MB, depth: 2, innerFiles: 20, urls: 50 };

export const FINDING_CODES = [
  'name.rtlo', 'name.double_ext', 'name.padded_ext',
  'ext.script_danger', 'ext.script', 'ext.disk_image', 'ext.executable', 'ext.macro_enabled', 'ext.html',
  'magic.mismatch_exec', 'magic.mismatch_html', 'magic.mismatch_other',
  'pdf.javascript', 'pdf.auto_action', 'pdf.js_suspicious', 'pdf.launch', 'pdf.embedded_file', 'pdf.embedded_exec',
  'pdf.obfuscated_names', 'pdf.submit_form', 'pdf.remote_goto', 'pdf.xfa', 'pdf.richmedia', 'pdf.encrypted',
  'pdf.link_phishing', 'pdf.link_suspicious',
  'office.macros', 'office.macros_hidden', 'office.macro_autoexec', 'office.remote_template', 'office.link_phishing',
  'office.link_suspicious', 'office.dde', 'office.xlm_macros', 'office.embedded_ole', 'office.activex',
  'zip.encrypted', 'zip.contains_script', 'zip.contains_exec', 'zip.contains_disk_image', 'zip.double_ext', 'zip.nested',
  'ole.macros', 'ole.macro_autoexec', 'ole.equation', 'ole.encrypted', 'ole.embedded_package',
  'rtf.objdata', 'rtf.equation', 'rtf.objupdate', 'rtf.ole_link',
  'html.smuggling', 'html.login_form', 'html.obfuscated_script', 'html.redirect', 'svg.script',
  'html.link_phishing', 'html.link_suspicious',
  'lnk.shortcut', 'lnk.command', 'script.downloader', 'pe.unsigned', 'content.executable',
  'source.smuggled', 'source.phishing_host', 'source.suspicious_host',
  'archive.uninspected', 'file.too_large',
];

// ---------- extension tables ----------
const set = (s) => new Set(s.split(' '));
const EXT_TIERS = [
  ['ext.script_danger', 80, set('hta vbs vbe jse wsf wsh lnk scr pif com cpl settingcontent-ms iqy slk scf library-ms search-ms appref-ms chm xll')],
  ['ext.script', 60, set('js ps1 psm1 bat cmd sh command py jar reg one')],
  ['ext.disk_image', 60, set('iso img vhd vhdx')],
  ['ext.executable', 45, set('exe msi msp dll dmg pkg app apk deb rpm appimage')],
  ['ext.macro_enabled', 30, set('docm xlsm pptm dotm xlam xltm')],
  ['ext.html', 30, set('html htm shtml xhtml mht mhtml svg')],
];
const tierOf = (ext) => EXT_TIERS.find(([, , s]) => s.has(ext));
const SCRIPT_EXT = new Set([...EXT_TIERS[0][2], ...EXT_TIERS[1][2]]);
const EXEC_EXT = EXT_TIERS[3][2];
const DISK_EXT = EXT_TIERS[2][2];
const RISKY_EXT = new Set([...SCRIPT_EXT, ...EXEC_EXT, ...DISK_EXT]);
const HARMLESS_EXT = set('pdf doc docx xls xlsx ppt pptx odt ods odp rtf txt csv jpg jpeg png gif bmp webp tif tiff heic mp3 mp4 wav mov avi mkv zip rar 7z eml msg html htm xml json');
const ARCHIVE_EXT = set('zip rar 7z gz tgz tar cab arj ace lzh xz bz2 zipx');
const TEXT_EXT = set('txt csv log md json xml');
const IMAGE_EXT = set('png jpg jpeg gif webp bmp tif tiff heic');
const DOCLIKE_EXT = new Set([...IMAGE_EXT, ...TEXT_EXT, ...set('pdf doc docx xls xlsx ppt pptx rtf odt ods odp mp3 mp4 wav mov')]);
const NON_MACRO_OOXML = set('docx xlsx pptx dotx xltx potx ppsx');
// Which detected types are legitimate for an extension (used for magic.mismatch_other).
const EXPECTED = {
  pdf: ['pdf'], rtf: ['rtf'], doc: ['ole'], xls: ['ole', 'html', 'text'], ppt: ['ole'],
  docx: ['ooxml', 'zip', 'ole'], xlsx: ['ooxml', 'zip', 'ole'], pptx: ['ooxml', 'zip', 'ole'],
  docm: ['ooxml', 'zip', 'ole'], xlsm: ['ooxml', 'zip', 'ole'], pptm: ['ooxml', 'zip', 'ole'],
  zip: ['zip', 'ooxml', 'jar', 'apk'], jar: ['jar', 'zip'], apk: ['apk', 'zip', 'jar'],
  rar: ['rar'], '7z': ['7z'], gz: ['gzip'], tgz: ['gzip'], iso: ['iso'], msi: ['ole'],
  png: ['image'], jpg: ['image'], jpeg: ['image'], gif: ['image'], webp: ['image'],
};
const EXT_TYPE = {
  pdf: 'pdf', docx: 'ooxml', xlsx: 'ooxml', pptx: 'ooxml', docm: 'ooxml', xlsm: 'ooxml', pptm: 'ooxml', dotm: 'ooxml',
  xlam: 'ooxml', xltm: 'ooxml', doc: 'ole', xls: 'ole', ppt: 'ole', msi: 'ole', msg: 'ole', zip: 'zip', jar: 'jar', apk: 'apk',
  exe: 'pe', dll: 'pe', scr: 'pe', com: 'pe', cpl: 'pe', lnk: 'lnk', rar: 'rar', '7z': '7z', gz: 'gzip', tgz: 'gzip',
  iso: 'iso', img: 'iso', rtf: 'rtf', html: 'html', htm: 'html', shtml: 'html', xhtml: 'html', mht: 'html', mhtml: 'html',
  hta: 'html', svg: 'svg', png: 'image', jpg: 'image', jpeg: 'image', gif: 'image', webp: 'image', txt: 'text', csv: 'text',
};

const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/;
const BIDI_RE_G = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g;

function baseName(name) {
  const n = String(name || '').split(/[\\/]/).pop();
  // Windows ignores trailing dots/spaces, so "invoice.exe. " is an .exe.
  return n.replace(BIDI_RE_G, '').replace(/[.\s]+$/, '');
}
function extsOf(name) {
  const parts = baseName(name).toLowerCase().split('.');
  return parts.length > 1 ? parts.slice(1).map((s) => s.trim()) : [];
}
const extOf = (name) => extsOf(name).pop() || '';

// ---------- byte/text helpers ----------
const latin1 = new TextDecoder('windows-1252'); // single-byte: byte offsets == string offsets
const utf16 = new TextDecoder('utf-16le');
const utf8 = new TextDecoder('utf-8');
const L1 = (b) => latin1.decode(b);
const U16 = (b) => utf16.decode(b.length % 2 ? b.subarray(0, b.length - 1) : b);
const startsWith = (b, sig, off = 0) => b.length >= off + sig.length && sig.every((v, i) => b[off + i] === v);
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const reAny = (s, list) => list.some((r) => (typeof r === 'string' ? s.includes(r) : r.test(s)));

function isMostlyText(b) {
  const n = Math.min(b.length, 4096);
  if (!n) return false;
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) bad++;
  }
  return bad / n < 0.02;
}

// Longest run of base64 alphabet chars. Manual scan: a /[A-Za-z0-9+\/]{4000,}/ regex is quadratic on hostile input.
function maxBase64Run(s) {
  let best = 0, run = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 43 || c === 47) {
      if (++run > best) best = run;
    } else run = 0;
  }
  return best;
}

async function sha256Hex(bytes) {
  try {
    const d = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
    return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('');
  } catch { return null; }
}

// ---------- type detection ----------
export function detectType(bytes, name) {
  const ext = extOf(name);
  try {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(0);
    if (startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06])) {
      const names = listEntries(b).map((e) => e.name);
      if (names.includes('[Content_Types].xml')) return 'ooxml';
      if (names.includes('AndroidManifest.xml') || names.includes('classes.dex')) return 'apk';
      if (names.some((n) => n.toUpperCase() === 'META-INF/MANIFEST.MF') || names.some((n) => n.endsWith('.class'))) return 'jar';
      return 'zip';
    }
    if (startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return 'ole';
    if (startsWith(b, [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0])) return 'lnk';
    if (startsWith(b, [0x4d, 0x5a])) {
      const lfa = b.length >= 64 ? u32(b, 0x3c) : -1;
      const hasPE = lfa > 0 && lfa + 4 <= b.length && startsWith(b, [0x50, 0x45, 0, 0], lfa);
      if (hasPE || !isMostlyText(b)) return 'pe';
    }
    if (startsWith(b, [0x7f, 0x45, 0x4c, 0x46])) return 'elf';
    if (b.length >= 8) {
      const m = u32be(b, 0);
      if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabf, 0xbebafeca].includes(m)) return 'macho';
      // CAFEBABE is both a Mach-O fat header and a Java class file; fat headers have a small arch count.
      if (m === 0xcafebabe) return u32be(b, 4) < 40 ? 'macho' : 'unknown';
    }
    if (startsWith(b, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07])) return 'rar';
    if (startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7z';
    if (startsWith(b, [0x1f, 0x8b])) return 'gzip';
    if (b.length > 0x8006 && L1(b.subarray(0x8001, 0x8006)) === 'CD001') return 'iso';
    if (startsWith(b, [0x89, 0x50, 0x4e, 0x47]) || startsWith(b, [0xff, 0xd8, 0xff]) || startsWith(b, [0x47, 0x49, 0x46, 0x38]) ||
        (startsWith(b, [0x52, 0x49, 0x46, 0x46]) && L1(b.subarray(8, 12)) === 'WEBP')) return 'image';
    // Readers accept %PDF anywhere in the first 1 KB, so check it only after the fixed-offset magics.
    if (b.length >= 5 && L1(b.subarray(0, 1024)).includes('%PDF')) return 'pdf';
    // Text-like formats. UTF-16LE with BOM is common for scripts.
    let head = '';
    if (startsWith(b, [0xff, 0xfe])) head = U16(b.subarray(2, 8192));
    else if (isMostlyText(b)) head = utf8.decode(b.subarray(0, 8192));
    if (head) {
      const t = head.replace(/^\uFEFF/, '').trimStart();
      const lo = t.slice(0, 2048).toLowerCase();
      if (t.startsWith('{\\rt')) return 'rtf';
      if (t.startsWith('#!')) return 'script';
      if (/<svg[\s>]/.test(lo) && (lo.startsWith('<svg') || lo.startsWith('<?xml') || lo.startsWith('<!doctype svg') || ext === 'svg')) return 'svg';
      if (/^(<!--[\s\S]*?-->\s*)*<(!doctype html|html|head|body|script|meta|form|iframe|div|title|style|a\s)/.test(lo)) return 'html';
      if (['mht', 'mhtml', 'html', 'htm', 'shtml', 'xhtml', 'hta'].includes(ext)) return 'html';
      if (SCRIPT_EXT.has(ext) && !['lnk', 'scr', 'pif', 'com', 'cpl', 'xll', 'chm', 'jar', 'one'].includes(ext)) return 'script';
      return 'text';
    }
    if (!b.length) return EXT_TYPE[ext] || 'unknown';
    return 'unknown';
  } catch {
    return 'unknown';
  }
}

// ---------- findings plumbing ----------
function makeCtx(opts) {
  return {
    findings: [], urls: [], partial: false,
    add(code, weight, params = {}) { this.findings.push({ code, weight, params }); },
    addUrls(list) { for (const u of list) if (u && !this.urls.includes(u) && this.urls.length < LIMITS.urls) this.urls.push(u); },
    opts,
  };
}

function finalize(ctx, base) {
  const byCode = new Map();
  for (const f of ctx.findings) {
    const prev = byCode.get(f.code);
    if (!prev || f.weight > prev.weight) byCode.set(f.code, f);
  }
  const findings = [...byCode.values()].sort((a, b) => b.weight - a.weight);
  const score = Math.min(100, findings.reduce((s, f) => s + f.weight, 0));
  return {
    ...base, score, level: score >= 80 ? 'danger' : score >= 40 ? 'caution' : 'clean',
    findings, urls: ctx.urls.slice(0, LIMITS.urls), partial: ctx.partial,
  };
}

function safeAnalyzeUrl(opts, url) {
  if (typeof opts.analyzeUrl !== 'function') return null;
  try { return opts.analyzeUrl(url) || null; } catch { return null; }
}

// Evaluate collected links with the URL engine; emit the worst one at most once.
function linkFindings(ctx, prefix, urls) {
  let danger = null, caution = null;
  for (const url of urls.slice(0, LIMITS.urls)) {
    if (!/^https?:\/\//i.test(url)) continue;
    const r = safeAnalyzeUrl(ctx.opts, url);
    if (!r) continue;
    if (r.level === 'danger' && (!danger || r.score > danger.r.score)) danger = { url, r };
    else if (r.level === 'caution' && (!caution || r.score > caution.r.score)) caution = { url, r };
  }
  if (danger) ctx.add(`${prefix}.link_phishing`, 85, { url: danger.url, brand: danger.r.brand?.name || '' });
  else if (caution) ctx.add(`${prefix}.link_suspicious`, 45, { url: caution.url });
}

// ---------- name checks ----------
function nameChecks(ctx, name) {
  const raw = String(name || '').split(/[\\/]/).pop();
  if (BIDI_RE.test(raw)) ctx.add('name.rtlo', 60, { name: raw.replace(BIDI_RE_G, '') });
  const exts = extsOf(raw);
  const ext = exts[exts.length - 1] || '';
  if (exts.length >= 2 && HARMLESS_EXT.has(exts[exts.length - 2]) && RISKY_EXT.has(ext)) {
    ctx.add('name.double_ext', 50, { ext, fake: exts[exts.length - 2] });
  }
  if (/[\s\u2800\u3164]{3,}\.[^.]+$/.test(baseName(raw))) ctx.add('name.padded_ext', 40, { ext });
  const tier = tierOf(ext);
  if (tier) ctx.add(tier[0], tier[1], { ext });
  return { ext, tier };
}

function sourceChecks(ctx, meta, type) {
  const src = String(meta.sourceUrl || '');
  if (!src) return;
  if (/^(data|blob):/i.test(src)) {
    if (['pe', 'script', 'lnk', 'iso', 'zip', 'html'].includes(type)) ctx.add('source.smuggled', 25, {});
    return;
  }
  const r = safeAnalyzeUrl(ctx.opts, src);
  if (r?.level === 'danger') ctx.add('source.phishing_host', 40, { url: src, brand: r.brand?.name || '' });
  else if (r?.level === 'caution') ctx.add('source.suspicious_host', 20, { url: src });
}

function mismatchChecks(ctx, ext, type) {
  if (!ext) return false;
  const execType = ['pe', 'elf', 'macho', 'lnk'].includes(type) || (type === 'script' && !TEXT_EXT.has(ext));
  if (DOCLIKE_EXT.has(ext) && execType) { ctx.add('magic.mismatch_exec', 80, { ext, type }); return true; }
  if ((['pdf', 'doc', 'docx'].includes(ext) || IMAGE_EXT.has(ext)) && type === 'html') { ctx.add('magic.mismatch_html', 50, { ext, type }); return false; }
  const exp = EXPECTED[ext];
  if (exp && !exp.includes(type) && !['unknown', 'text'].includes(type) && !execType) ctx.add('magic.mismatch_other', 25, { ext, type });
  return false;
}

// ---------- PDF ----------
const PDF_SENSITIVE = ['JS', 'JavaScript', 'OpenAction', 'AA', 'Launch', 'EmbeddedFile', 'EmbeddedFiles', 'SubmitForm',
  'GoToR', 'GoToE', 'RichMedia', 'XFA', 'URI', 'ImportData', 'AcroForm', 'ObjStm', 'FlateDecode', 'Filter', 'Action', 'S', 'Names'];
const AUTOEXEC_RE = /\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec|AutoClose|Auto_Close|Document_Close)\b/i;
const DROPPER_RE = /\b(Shell|WScript|powershell|CreateObject|URLDownloadToFile|MSXML2|cmd\.exe|mshta|regsvr32|rundll32|certutil)\b/i;
const EXEC_NAME_RE = /\.(exe|scr|pif|com|cpl|dll|msi|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1|lnk|jar|iso|img|reg|chm|xll|sh|app)\b/i;

// Replace #xx escapes inside PDF names (/J#61vaScript -> /JavaScript); report whether a sensitive name was hidden.
function normalizePdfNames(s) {
  let obfuscated = false;
  const out = s.replace(/\/([^\s/<>[\]()%{}]*#[0-9a-fA-F]{2}[^\s/<>[\]()%{}]*)/g, (_, n) => {
    const dec = n.replace(/#([0-9a-fA-F]{2})/g, (__, h) => String.fromCharCode(parseInt(h, 16)));
    if (PDF_SENSITIVE.includes(dec)) obfuscated = true;
    return '/' + dec;
  });
  return { text: out, obfuscated };
}

function pdfLiteral(s) {
  return s.replace(/\\([nrtbf()\\]|[0-7]{1,3})/g, (_, e) => {
    const m = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' };
    return m[e] ?? (/^[0-7]/.test(e) ? String.fromCharCode(parseInt(e, 8)) : e);
  });
}

async function extractPdfStreams(text, bytes, budget) {
  const out = [];
  out.partial = false;
  let pos = 0, count = 0;
  for (;;) {
    const i = text.indexOf('stream', pos);
    if (i < 0) break;
    if (count >= LIMITS.pdfStreams) { out.partial = true; break; }
    pos = i + 6;
    if (text.slice(i - 3, i) === 'end') continue;
    let ds = i + 6;
    if (text[ds] === '\r') ds++;
    if (text[ds] === '\n') ds++;
    else if (text[i + 6] !== '\r') continue; // not a stream keyword
    count++;
    const winStart = Math.max(0, i - 4096); // bounded look-back: never rescan the whole file per stream
    const objAt = text.slice(winStart, i).lastIndexOf('obj');
    const dictStart = objAt === -1 ? winStart : winStart + objAt;
    const dict = normalizePdfNames(text.slice(dictStart, i)).text;
    let end = text.indexOf('endstream', ds);
    if (end < 0) end = text.length;
    const lm = /\/Length\s+(\d+)\b(?!\s+\d+\s+R)/.exec(dict);
    if (lm && ds + +lm[1] <= end) end = ds + +lm[1];
    pos = Math.max(pos, end);
    const data = bytes.subarray(ds, end);
    const filter = /\/Filter\s*(\[\s*)?\/(\w+)/.exec(dict);
    if (filter && (filter[2] === 'FlateDecode' || filter[2] === 'Fl')) {
      if (budget.inflated >= LIMITS.inflatedTotal) { out.partial = true; continue; }
      const inf = await inflate(data, 'deflate', Math.min(LIMITS.entry, LIMITS.inflatedTotal - budget.inflated));
      budget.inflated += inf.length;
      if (inf.truncated) out.partial = true;
      out.push(inf);
    } else if (!filter) out.push(data);
  }
  return out;
}

async function analyzePdf(ctx, bytes, budget) {
  const rawText = L1(bytes);
  const streams = await extractPdfStreams(rawText, bytes, budget);
  if (streams.partial) ctx.partial = true;
  const parts = [rawText, ...streams.map(L1)];
  let obfuscated = false;
  const norm = parts.map((p) => { const r = normalizePdfNames(p); obfuscated ||= r.obfuscated; return r.text; });
  const all = norm.join('\n');
  const has = (n) => new RegExp(`/${n}(?![A-Za-z0-9])`).test(all);

  const js = has('JS') || has('JavaScript');
  const launch = has('Launch');
  if (js) ctx.add('pdf.javascript', 45, {});
  if (launch) ctx.add('pdf.launch', 80, {});
  if ((js || launch) && (has('OpenAction') || has('AA'))) ctx.add('pdf.auto_action', 35, {});
  if (js && reAny(all, ['eval(', 'unescape(', 'String.fromCharCode', 'app.launchURL', 'exportDataObject', 'getURL(', 'util.printf', 'Collab.', 'submitForm(', /%u[0-9a-f]{4}%u[0-9a-f]{4}/i])) {
    ctx.add('pdf.js_suspicious', 20, {});
  }
  if (has('EmbeddedFiles?')) {
    ctx.add('pdf.embedded_file', 35, {});
    const names = [...all.matchAll(/\/(?:UF|F)\s*\(([^)]{1,260})\)/g)].map((m) => pdfLiteral(m[1]));
    const exeName = names.find((n) => EXEC_NAME_RE.test(n.replace(/\0/g, '')));
    const mzStream = streams.some((s) => s[0] === 0x4d && s[1] === 0x5a);
    if (exeName || mzStream) ctx.add('pdf.embedded_exec', 45, { name: exeName ? exeName.replace(/\0/g, '') : '' });
  }
  if (obfuscated) ctx.add('pdf.obfuscated_names', 25, {});
  if (has('SubmitForm')) ctx.add('pdf.submit_form', 30, {});
  if (has('GoToR') || has('GoToE')) ctx.add('pdf.remote_goto', 20, {});
  if (has('XFA')) ctx.add('pdf.xfa', 15, {});
  if (has('RichMedia')) ctx.add('pdf.richmedia', 25, {});
  if (has('Encrypt')) { ctx.add('pdf.encrypted', 10, {}); ctx.partial = true; }

  const urls = [];
  for (const m of all.matchAll(/\/URI\s*\(((?:\\[\s\S]|[^\\)]){1,2048})\)/g)) urls.push(pdfLiteral(m[1]).trim());
  for (const m of all.matchAll(/\/URI\s*<([0-9a-fA-F\s]{2,4096})>/g)) {
    const h = m[1].replace(/\s/g, '');
    let s = '';
    for (let i = 0; i + 1 < h.length; i += 2) s += String.fromCharCode(parseInt(h.slice(i, i + 2), 16));
    urls.push(s.trim());
  }
  const clean = urls.map((u) => (/^www\./i.test(u) ? 'http://' + u : u)).filter((u) => /^[a-z][a-z0-9+.-]*:/i.test(u));
  ctx.addUrls(clean);
  linkFindings(ctx, 'pdf', clean);
}

// ---------- ZIP / OOXML ----------
const RECURSE_TYPES = ['pdf', 'ooxml', 'zip', 'ole', 'rtf', 'html', 'svg', 'lnk'];
const RECURSE_EXT = set('zip pdf doc docx docm xls xlsx xlsm ppt pptx pptm dotm rtf html htm shtml svg lnk bin hta mht mhtml');
const REMOTE_REL_RE = /(attachedTemplate|oleObject|frame|subDocument|externalLinkPath)$/i;

async function readText(bytes, entry, max = 5 * MB) {
  try { return utf8.decode(await readEntry(bytes, entry, max)); } catch { return ''; }
}
const xmlDecode = (s) => s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");

async function analyzeOoxml(ctx, bytes, entries, ext) {
  const names = entries.map((e) => e.name);
  const vba = entries.filter((e) => /(^|\/)vbaProject\.bin$/i.test(e.name));
  if (vba.length) {
    ctx.add('office.macros', 60, {});
    if (NON_MACRO_OOXML.has(ext)) ctx.add('office.macros_hidden', 20, { ext });
    for (const e of vba) {
      try {
        const b = await readEntry(bytes, e, LIMITS.entry);
        const t = L1(b) + '\n' + U16(b);
        if (AUTOEXEC_RE.test(t) && DROPPER_RE.test(t)) { ctx.add('office.macro_autoexec', 30, {}); break; }
      } catch { ctx.partial = true; }
    }
  }
  const links = [];
  for (const e of entries.filter((x) => /\.rels$/i.test(x.name)).slice(0, 200)) {
    const xml = await readText(bytes, e, 2 * MB);
    for (const m of xml.matchAll(/<Relationship\b[^>]*>/gi)) {
      const attrs = {};
      for (const a of m[0].matchAll(/(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) attrs[a[1].toLowerCase()] = xmlDecode(a[2] ?? a[3] ?? '');
      if ((attrs.targetmode || '').toLowerCase() !== 'external') continue;
      const target = attrs.target || '';
      if (REMOTE_REL_RE.test(attrs.type || '') && /(https?|ftp):\/\/|^\\\\|^file:/i.test(target)) {
        ctx.add('office.remote_template', 75, { url: target });
      } else if (/^https?:\/\//i.test(target)) links.push(target);
    }
  }
  ctx.addUrls(links);
  linkFindings(ctx, 'office', links);

  const doc = entries.find((e) => e.name === 'word/document.xml');
  if (doc) {
    const xml = await readText(bytes, doc, LIMITS.entry);
    // Field instructions may be split across many runs; join them before matching.
    const instr = [...xml.matchAll(/<w:instrText[^>]*>([^<]*)<\/w:instrText>/g)].map((m) => m[1]).join('') +
      ' ' + [...xml.matchAll(/w:instr\s*=\s*"([^"]*)"/g)].map((m) => m[1]).join(' ');
    if (/\bDDE(AUTO)?\b/i.test(instr)) ctx.add('office.dde', 60, {});
  }
  for (const e of entries.filter((x) => /^xl\/externalLinks\//i.test(x.name)).slice(0, 50)) {
    if ((await readText(bytes, e, 2 * MB)).includes('<ddeLink')) { ctx.add('office.dde', 60, {}); break; }
  }
  if (names.some((n) => /^xl\/(intl)?macrosheets\//i.test(n))) ctx.add('office.xlm_macros', 60, {});
  if (names.some((n) => /(^|\/)embeddings\/[^/]*\.bin$/i.test(n))) ctx.add('office.embedded_ole', 30, {});
  if (names.some((n) => /(^|\/)activeX\//i.test(n))) ctx.add('office.activex', 25, {});
}

function zipChecks(ctx, entries) {
  if (entries.some((e) => e.encrypted)) { ctx.add('zip.encrypted', 40, {}); ctx.partial = true; }
  const files = entries.filter((e) => !e.name.endsWith('/'));
  const pick = (s) => files.filter((e) => s.has(extOf(e.name))).map((e) => e.name).slice(0, 5);
  const scripts = pick(SCRIPT_EXT), execs = pick(EXEC_EXT), disks = pick(DISK_EXT);
  if (scripts.length) ctx.add('zip.contains_script', 75, { names: scripts });
  if (execs.length) ctx.add('zip.contains_exec', 55, { names: execs });
  if (disks.length) ctx.add('zip.contains_disk_image', 40, { names: disks });
  const dbl = files.filter((e) => { const x = extsOf(e.name); return x.length >= 2 && HARMLESS_EXT.has(x[x.length - 2]) && RISKY_EXT.has(x[x.length - 1]); });
  if (dbl.length) ctx.add('zip.double_ext', 40, { names: dbl.map((e) => e.name).slice(0, 5) });
  const nested = pick(ARCHIVE_EXT);
  if (nested.length) ctx.add('zip.nested', 15, { names: nested });
}

async function recurse(ctx, bytes, entries, depth, budget) {
  if (depth >= LIMITS.depth) return;
  for (const e of entries) {
    if (budget.inner <= 0) { ctx.partial = true; break; }
    if (e.encrypted || e.name.endsWith('/') || e.uncompressedSize > LIMITS.entry) continue;
    // vbaProject.bin is already covered by office.macros*; recursing would double count it.
    if (!RECURSE_EXT.has(extOf(e.name)) || /(^|\/)vbaProject\.bin$/i.test(e.name)) continue;
    if (budget.inflated >= LIMITS.inflatedTotal) { ctx.partial = true; break; }
    let data;
    try { data = await readEntry(bytes, e, Math.min(LIMITS.entry, LIMITS.inflatedTotal - budget.inflated)); } catch { ctx.partial = true; continue; }
    budget.inflated += data.length;
    if (!RECURSE_TYPES.includes(detectType(data, e.name))) continue;
    budget.inner--;
    const child = await analyzeFile(data, { name: e.name }, { ...ctx.opts, depth: depth + 1, _budget: budget });
    for (const f of child.findings) ctx.add(f.code, f.weight, { ...f.params, inner: f.params.inner ? `${e.name} > ${f.params.inner}` : e.name });
    ctx.addUrls(child.urls);
    if (child.partial) ctx.partial = true;
  }
}

// ---------- OLE / RTF / HTML / LNK / scripts / PE ----------
function analyzeOle(ctx, bytes) {
  const b = bytes.subarray(0, 20 * MB);
  const l1 = L1(b), w0 = U16(b), w1 = U16(b.subarray(1));
  const all = l1 + '\n' + w0 + '\n' + w1;
  if (all.includes('_VBA_PROJECT') || (/\bMacros\b/.test(w0) && /\bVBA\b/.test(w0))) ctx.add('ole.macros', 55, {});
  if (AUTOEXEC_RE.test(all) && DROPPER_RE.test(all)) ctx.add('ole.macro_autoexec', 30, {});
  if (all.includes('Equation.3') || all.includes('Equation Native')) ctx.add('ole.equation', 60, {});
  if (all.includes('EncryptedPackage')) { ctx.add('ole.encrypted', 30, {}); ctx.partial = true; }
  if ((all.includes('Ole10Native') || /\bPackage\b/.test(w0)) && /[\w\-. ]{1,100}\.(exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|lnk|dll|cpl)\b/i.test(l1)) {
    ctx.add('ole.embedded_package', 40, {});
  }
}

function analyzeRtf(ctx, bytes) {
  const t = L1(bytes.subarray(0, 20 * MB)).toLowerCase();
  const compact = t.replace(/\s+/g, '');
  if (t.includes('\\objdata')) ctx.add('rtf.objdata', 40, {});
  if (compact.includes('4571756174696f6e') || /\\objclass\s*equation/.test(t)) ctx.add('rtf.equation', 40, {});
  if (t.includes('\\objupdate')) ctx.add('rtf.objupdate', 20, {});
  if (t.includes('\\object') && (t.includes('\\objautlink') || compact.includes('4f4c45324c696e6b')) &&
      (t.includes('http') || compact.includes('68747470'))) ctx.add('rtf.ole_link', 60, {});
}

function analyzeHtml(ctx, bytes, type) {
  const s = (startsWith(bytes, [0xff, 0xfe]) ? U16(bytes.subarray(2, 10 * MB)) : utf8.decode(bytes.subarray(0, 10 * MB)));
  const b64 = maxBase64Run(s);
  if ((s.includes('atob(') || /fromCharCode/i.test(s) || b64 >= 4000) &&
      /new\s+Blob\b|createObjectURL|msSaveOrOpenBlob|\bdownload\s*=/i.test(s)) ctx.add('html.smuggling', 75, {});
  if (/\btype\s*[=:]\s*\\?["']?password\b/i.test(s)) ctx.add('html.login_form', 70, {});
  if (/\b(eval|unescape)\s*\(|document\.write\s*\(/i.test(s) &&
      (b64 >= 1000 || /(%[0-9a-f]{2}){50,}/i.test(s) || /(\\x[0-9a-f]{2}){50,}/i.test(s) || /(\\u[0-9a-f]{4}){50,}/i.test(s))) {
    ctx.add('html.obfuscated_script', 30, {});
  }
  const urls = [];
  // Look only at a small window after each "http-equiv" (at most 50), so hostile input stays linear.
  const refresh = [];
  const lower = s.toLowerCase();
  for (let at = lower.indexOf('http-equiv'), n = 0; at !== -1 && n < 50; at = lower.indexOf('http-equiv', at + 10), n++) {
    const m = /^http-equiv\s*=\s*["']?refresh[^>]{0,1500}?url\s*=\s*['"]?([^'">\s]{1,1500})/i.exec(s.slice(at, at + 3200));
    if (m) refresh.push(m[1]);
  }
  const loc = [...s.matchAll(/location(?:\.href)?\s*=\s*["'`](https?:\/\/[^"'`\s]+)|location\.(?:replace|assign)\(\s*["'`](https?:\/\/[^"'`\s]+)/gi)].map((m) => m[1] || m[2]);
  if ([...refresh, ...loc].some((u) => /^https?:\/\//i.test(u))) ctx.add('html.redirect', 25, {});
  urls.push(...refresh.filter((u) => /^https?:\/\//i.test(u)), ...loc);
  for (const m of s.matchAll(/\b(?:action|href|src)\s*=\s*["']?(https?:\/\/[^"'\s>]+)/gi)) urls.push(m[1]);
  if (type === 'svg' && /<script\b|<foreignObject\b|\son[a-z]+\s*=/i.test(s)) ctx.add('svg.script', 60, {});
  const uniq = [...new Set(urls.map(xmlDecode))];
  ctx.addUrls(uniq);
  linkFindings(ctx, 'html', uniq);
}

function analyzeLnk(ctx, bytes) {
  ctx.add('lnk.shortcut', 0, {});
  const b = bytes.subarray(0, 2 * MB);
  const t = (L1(b) + '\n' + U16(b) + '\n' + U16(b.subarray(1))).toLowerCase();
  const hit = ['powershell', 'cmd.exe', 'mshta', 'wscript', 'cscript', 'rundll32', 'regsvr32', 'bitsadmin', 'certutil', 'curl', 'http'].find((k) => t.includes(k));
  if (hit) ctx.add('lnk.command', 20, { command: hit });
}

const DOWNLOADER_RES = [
  /powershell[\s\S]{0,200}?\s[-/](e|ec|en|enc|enco|encod\w*)\s+[A-Za-z0-9+/=]{8,}/i, /\b(iex|invoke-expression)\b/i,
  /DownloadString|DownloadFile|Invoke-WebRequest|WScript\.Shell|ActiveXObject|\bmshta\b|\bbitsadmin\b/i,
  /\b(curl|wget)\b[^\n|]{0,500}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i, /base64\s+(-d|--decode)\b/i, /certutil[^\n]{0,500}-decode/i,
];
function analyzeScript(ctx, bytes) {
  const s = startsWith(bytes, [0xff, 0xfe]) ? U16(bytes.subarray(2, 5 * MB)) : utf8.decode(bytes.subarray(0, 5 * MB));
  if (DOWNLOADER_RES.some((r) => r.test(s))) ctx.add('script.downloader', 25, {});
}

// PE: e_lfanew -> COFF -> optional header; data directory #4 (certificate table) size 0 means unsigned.
function peUnsigned(b) {
  try {
    const lfa = u32(b, 0x3c);
    if (lfa + 24 + 2 > b.length || !startsWith(b, [0x50, 0x45, 0, 0], lfa)) return false;
    const opt = lfa + 24, magic = u16(b, opt);
    const [nOff, dOff] = magic === 0x10b ? [92, 96] : magic === 0x20b ? [108, 112] : [0, 0];
    if (!nOff || opt + dOff + 5 * 8 > b.length) return false;
    if (u32(b, opt + nOff) <= 4) return true;
    return u32(b, opt + dOff + 4 * 8 + 4) === 0;
  } catch { return false; }
}

// ---------- public API ----------
export function analyzeFileMeta(meta = {}, opts = {}) {
  const ctx = makeCtx(opts);
  const ext = extOf(meta.name);
  const type = EXT_TYPE[ext] || (SCRIPT_EXT.has(ext) ? 'script' : 'unknown');
  try {
    nameChecks(ctx, meta.name);
    sourceChecks(ctx, meta, type);
  } catch { /* never throw */ }
  ctx.partial = true;
  return finalize(ctx, { type, sha256: null, size: null });
}

export async function analyzeFile(bytes, meta = {}, opts = {}) {
  const b = bytes instanceof Uint8Array ? bytes : bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : new Uint8Array(0);
  const ctx = makeCtx(opts);
  const depth = opts.depth || 0;
  const budget = opts._budget || { inflated: 0, inner: LIMITS.innerFiles };
  let type = 'unknown';
  const sha256 = await sha256Hex(b);
  try {
    type = detectType(b, meta.name);
    const { ext, tier } = nameChecks(ctx, meta.name);
    const mismatchExec = mismatchChecks(ctx, ext, type);
    sourceChecks(ctx, meta, type);
    if (b.length > LIMITS.deepScan) {
      ctx.add('file.too_large', 0, {});
      ctx.partial = true;
    } else {
      if (type === 'pdf') await analyzePdf(ctx, b, budget);
      else if (['ooxml', 'zip', 'jar', 'apk'].includes(type)) {
        let entries = listEntries(b);
        if (entries.length >= 2000) ctx.partial = true;
        if (type === 'ooxml') await analyzeOoxml(ctx, b, entries, ext);
        else zipChecks(ctx, entries);
        await recurse(ctx, b, entries, depth, budget);
      } else if (type === 'ole') { if (!['msi', 'msp'].includes(ext)) analyzeOle(ctx, b); }
      else if (type === 'rtf') analyzeRtf(ctx, b);
      else if (type === 'html' || type === 'svg') analyzeHtml(ctx, b, type);
      else if (type === 'lnk') analyzeLnk(ctx, b);
      else if (['rar', '7z', 'gzip', 'iso'].includes(type)) { ctx.add('archive.uninspected', type === 'gzip' ? 0 : 40, { type }); ctx.partial = true; } // an archive nobody can look into is not "clean"
      if (type === 'script' || (SCRIPT_EXT.has(ext) && ['text', 'html'].includes(type))) analyzeScript(ctx, b);
      if (type === 'pe' && peUnsigned(b)) ctx.add('pe.unsigned', 15, {});
      if (['pe', 'elf', 'macho'].includes(type) && !tier && !mismatchExec) ctx.add('content.executable', 45, { type });
    }
  } catch {
    ctx.partial = true; // hostile input: keep what we found
  }
  return finalize(ctx, { type, sha256, size: b.length });
}
