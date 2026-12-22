// Unicode helpers: punycode decoding, confusable "skeletons", script detection.

/** RFC 3492 punycode decode of a single label body (without the "xn--" prefix). */
export function punyDecode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  let n = 128, i = 0, bias = 72;
  const out = [];
  const d = input.lastIndexOf('-');
  if (d > 0) for (let j = 0; j < d; j++) out.push(input.charCodeAt(j));
  let idx = d > 0 ? d + 1 : 0;
  while (idx < input.length) {
    const oldi = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= input.length) throw new Error('bad punycode');
      const c = input.charCodeAt(idx++);
      let digit;
      if (c >= 48 && c <= 57) digit = c - 22;
      else if (c >= 65 && c <= 90) digit = c - 65;
      else if (c >= 97 && c <= 122) digit = c - 97;
      else throw new Error('bad punycode');
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const len = out.length + 1;
    let delta = oldi === 0 ? Math.floor((i - oldi) / damp) : (i - oldi) >> 1;
    delta += Math.floor(delta / len);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) {
      delta = Math.floor(delta / (base - tMin));
      k += base;
    }
    bias = k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    n += Math.floor(i / len);
    i %= len;
    out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}

/** Convert an ASCII (possibly punycode) hostname to its Unicode display form. */
export function toUnicodeHost(host) {
  return host
    .split('.')
    .map((label) => {
      if (!/^xn--/i.test(label)) return label;
      try {
        return punyDecode(label.slice(4));
      } catch {
        return label;
      }
    })
    .join('.');
}

// Characters that render like a Latin letter. Diacritics are handled separately via NFKD.
const CONFUSABLE_PAIRS = [
  // Cyrillic
  'аa', 'вb', 'сc', 'ԁd', 'еe', 'ёe', 'єe', 'ҽe', 'ғf', 'һh', 'нh', 'іi', 'їi', 'ӏl', 'јj', 'кk', 'қk', 'мm',
  'пn', 'оo', 'ө0', 'рp', 'ԛq', 'гr', 'ѕs', 'тt', 'уy', 'үy', 'ѵv', 'ԝw', 'шw', 'хx', 'ҳx', 'ьb', 'зz', 'иu', 'цu',
  // Greek
  'αa', 'βb', 'γy', 'δd', 'εe', 'ηn', 'ιi', 'κk', 'νv', 'οo', 'ρp', 'ςc', 'σo', 'τt', 'υu', 'χx', 'ωw', 'μu',
  // Armenian
  'օo', 'սu', 'հh', 'ոn', 'ցg', 'զq', 'ԁd', 'ւi', 'ҍb',
  // Latin look-alikes that NFKD does not reduce
  'ıi', 'łl', 'øo', 'đd', 'ħh', 'ŧt', 'ɑa', 'ɡg', 'ɩi', 'ɪi', 'ʟl', 'ᴏo', 'ᴄc', 'ᴇe', 'ᴍm', 'ᴘp', 'ᴛt', 'ᴜu',
  'ᴠv', 'ᴡw', 'ᴢz', 'ƅb', 'ƽs', 'ʏy', 'ƿp', 'þp', 'ð d'.replace(' ', ''), 'əe', 'ǝe', 'ӕa', 'æa', 'œo', 'ꜱs', 'ɴn',
  'ʀr', 'ʙb', 'ɢg', 'ʜh', 'ĸk', 'ſf',
];
const CONFUSABLES = new Map(CONFUSABLE_PAIRS.map((p) => [p[0], p.slice(1)]));
CONFUSABLES.set('ß', 'ss');
for (const q of '’‘ʼ`´') CONFUSABLES.set(q, "'");

/**
 * Reduce a string to what it *looks like* in plain Latin letters:
 * lower-case, strip diacritics, map Cyrillic/Greek/etc. look-alikes.
 */
export function skeleton(str) {
  let s = String(str).toLowerCase().normalize('NFKD').replace(/\p{M}+/gu, '');
  let out = '';
  for (const ch of s) out += CONFUSABLES.get(ch) ?? ch;
  return out.toLowerCase();
}

/** ASCII look-alike folding (0→o, 1→l, rn→m …). Apply to BOTH sides of a comparison. */
export function leetFold(s) {
  return s
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/[1|]/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/4/g, 'a')
    .replace(/7/g, 't')
    .replace(/8/g, 'b');
}

const SCRIPT_TESTS = [
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Han', /\p{Script=Han}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Kana', /[\p{Script=Hiragana}\p{Script=Katakana}]/u],
  ['Cherokee', /\p{Script=Cherokee}/u],
];

/** Names of the scripts used in a label. */
export function scriptsOf(label) {
  return SCRIPT_TESTS.filter(([, re]) => re.test(label)).map(([name]) => name);
}

export const hasNonAscii = (s) => /[^\x00-\x7f]/.test(s);

/** Damerau-Levenshtein distance, bailing out early once it exceeds `max`. */
export function editDistance(a, b, max = 2) {
  if (a === b) return 0;
  const la = a.length, lb = b.length;
  if (Math.abs(la - lb) > max) return max + 1;
  let prev2 = null;
  let prev = Array.from({ length: lb + 1 }, (_, j) => j);
  for (let i = 1; i <= la; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= lb; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[lb];
}
