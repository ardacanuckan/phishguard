import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeFile, analyzeFileMeta, detectType, FINDING_CODES } from '../src/lib/file-analyzer.js';
import { listEntries, readEntry } from '../src/lib/zip.js';
import { FILE_MESSAGES, fileFindingText } from '../src/lib/file-messages.js';
import * as F from './fixtures.mjs';

const codes = (r) => r.findings.map((f) => f.code);
const has = (r, ...cs) => cs.forEach((c) => assert.ok(codes(r).includes(c), `expected ${c} in ${codes(r).join(', ') || '(none)'}`));
import { analyzeUrl as realAnalyzeUrl } from '../src/lib/url-analyzer.js';
import { buildBrandIndex } from '../src/lib/brands.js';
const urlCtx = { index: buildBrandIndex() };
const scan = async (make, name, opts = { analyzeUrl: (u) => realAnalyzeUrl(u, urlCtx) }) => analyzeFile(await make(), { name }, opts);

test('every SAMPLES entry reaches its expected level', async () => {
  for (const s of F.SAMPLES) {
    const r = await scan(s.make, s.file);
    assert.equal(r.level, s.expect, `${s.file}: got ${r.level} (${codes(r).join(', ')})`);
    for (const f of r.findings) assert.ok(FINDING_CODES.includes(f.code), `unknown code ${f.code}`);
    assert.match(r.sha256, /^[0-9a-f]{64}$/);
  }
});

test('key finding codes per sample', async () => {
  has(await scan(F.pdfOpenActionJs, 'a.pdf'), 'pdf.javascript', 'pdf.auto_action');
  has(await scan(F.pdfObfuscatedJs, 'a.pdf'), 'pdf.obfuscated_names', 'pdf.javascript', 'pdf.auto_action');
  has(await scan(F.pdfLaunch, 'a.pdf'), 'pdf.launch');
  has(await scan(F.docmWithMacros, 'Q4-report.docm'), 'office.macros', 'office.macro_autoexec', 'ext.macro_enabled');
  has(await scan(F.docmWithMacros, 'Q4-report.docx'), 'office.macros_hidden');
  has(await scan(F.docxRemoteTemplate, 'a.docx'), 'office.remote_template');
  const enc = await scan(F.encryptedZip, 'a.zip');
  has(enc, 'zip.encrypted');
  assert.equal(enc.partial, true);
  has(await scan(F.zipWithExe, 'a.zip'), 'zip.contains_exec', 'zip.double_ext');
  has(await scan(F.fakeExe, 'scan.pdf'), 'magic.mismatch_exec', 'pe.unsigned');
  has(await scan(F.fakeExe, 'Invoice_2026.pdf.exe'), 'name.double_ext', 'ext.executable');
  has(await scan(F.fakeExe, 'update'), 'content.executable');
  has(await scan(F.htmlSmuggling, 'a.html'), 'html.smuggling');
  has(await scan(F.htmlLoginForm, 'a.htm'), 'html.login_form');
  has(await scan(F.rtfEquation, 'a.doc'), 'rtf.equation', 'rtf.objdata', 'magic.mismatch_other');
  has(await scan(F.lnkPowershell, 'a.lnk'), 'lnk.command', 'ext.script_danger');
});

test('clean files produce zero findings', async () => {
  for (const [make, name] of [[F.cleanPdf, 'r.pdf'], [F.cleanDocx, 'r.docx'], [F.pngImage, 'p.png'], [() => new TextEncoder().encode('hello world\n'), 'n.txt']]) {
    const r = await scan(make, name);
    assert.deepEqual(r.findings, [], `${name}: ${codes(r)}`);
    assert.equal(r.level, 'clean');
  }
});

test('detectType', async () => {
  assert.equal(detectType(F.cleanPdf(), 'x'), 'pdf');
  assert.equal(detectType(F.cleanDocx(), 'x'), 'ooxml');
  assert.equal(detectType(F.zipWithExe(), 'x'), 'zip');
  assert.equal(detectType(F.fakeExe(), 'x.pdf'), 'pe');
  assert.equal(detectType(F.lnkPowershell(), 'x'), 'lnk');
  assert.equal(detectType(F.rtfEquation(), 'x.doc'), 'rtf');
  assert.equal(detectType(F.htmlLoginForm(), 'x'), 'html');
  assert.equal(detectType(F.pngImage(), 'x'), 'image');
  assert.equal(detectType(new TextEncoder().encode('#!/bin/sh\necho hi'), 'x'), 'script');
  assert.equal(detectType(new TextEncoder().encode('Write-Host hi'), 'x.ps1'), 'script');
  assert.equal(detectType(new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]), 'x'), 'macho');
  assert.equal(detectType(new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]), 'x.class'), 'unknown');
});

test('pdf link + analyzeUrl stub -> pdf.link_phishing', async () => {
  const url = 'https://login.micros0ft-verify.example/auth';
  const analyzeUrl = (u) => (u === url ? { level: 'danger', score: 95, brand: { name: 'Microsoft' } } : null);
  const r = await analyzeFile(F.pdfWithLink(url), { name: 'Payment.pdf' }, { analyzeUrl });
  has(r, 'pdf.link_phishing');
  assert.equal(r.findings.find((f) => f.code === 'pdf.link_phishing').params.url, url);
  assert.ok(r.urls.includes(url));
  assert.equal(r.level, 'danger');
  const r2 = await analyzeFile(F.pdfWithLink(url), { name: 'Payment.pdf' }, { analyzeUrl: () => ({ level: 'caution', score: 50 }) });
  has(r2, 'pdf.link_suspicious');
  const r3 = await analyzeFile(F.pdfWithLink(url), { name: 'Payment.pdf' }, { analyzeUrl: () => { throw new Error('boom'); } });
  assert.equal(r3.level, 'clean');
});

test('html/office links feed the url engine', async () => {
  const analyzeUrl = (u) => (u.includes('collector') ? { level: 'danger', score: 90, brand: { name: 'Microsoft' } } : { level: 'safe', score: 0 });
  has(await analyzeFile(F.htmlLoginForm(), { name: 'x.htm' }, { analyzeUrl }), 'html.link_phishing');
  const r = await analyzeFile(F.cleanDocx(), { name: 'x.docx' }, { analyzeUrl: () => ({ level: 'caution', score: 50 }) });
  has(r, 'office.link_suspicious');
  assert.ok(r.urls.includes('https://www.example.com/q4'));
});

test('nested archive recursion tags inner findings', async () => {
  const zip = F.makeZip([{ name: 'docs/Invoice.pdf', data: F.pdfOpenActionJs() }]);
  const r = await analyzeFile(zip, { name: 'docs.zip' });
  const js = r.findings.find((f) => f.code === 'pdf.javascript');
  assert.equal(js?.params.inner, 'docs/Invoice.pdf');
  assert.equal(r.level, 'danger');
  // depth cap: zip > zip > zip > pdf stops recursing at depth 2
  const deep = F.makeZip([{ name: 'a.zip', data: F.makeZip([{ name: 'b.zip', data: F.makeZip([{ name: 'c.pdf', data: F.pdfOpenActionJs() }]) }]) }]);
  const rd = await analyzeFile(deep, { name: 'deep.zip' });
  assert.ok(!codes(rd).includes('pdf.javascript'));
});

test('zip reader', async () => {
  const z = F.makeZip([{ name: 'a.txt', data: 'hello' }]);
  const e = listEntries(z);
  assert.equal(e.length, 1);
  assert.equal(new TextDecoder().decode(await readEntry(z, e[0])), 'hello');
  await assert.rejects(readEntry(F.encryptedZip(), listEntries(F.encryptedZip())[0]));
});

test('filename tricks', async () => {
  has(analyzeFileMeta({ name: 'Invoice_\u202Efdp.exe' }), 'name.rtlo', 'ext.executable');
  has(analyzeFileMeta({ name: 'photo.jpg.js' }), 'name.double_ext', 'ext.script');
  has(analyzeFileMeta({ name: 'invoice.pdf      .exe' }), 'name.padded_ext');
  has(analyzeFileMeta({ name: 'C:\\Users\\x\\Downloads\\update.hta' }), 'ext.script_danger');
  const m = analyzeFileMeta({ name: 'invoice.pdf.exe' });
  assert.equal(m.sha256, null);
  assert.equal(m.partial, true);
  assert.equal(m.type, 'pe');
  assert.equal(m.level, 'danger');
  assert.deepEqual(analyzeFileMeta({ name: 'report.pdf' }).findings, []);
  assert.equal(analyzeFileMeta({ name: 'report.pdf' }).level, 'clean');
  assert.deepEqual(analyzeFileMeta({}).findings, []);
});

test('source checks', async () => {
  has(await analyzeFile(F.htmlLoginForm(), { name: 'x.html', sourceUrl: 'blob:https://evil.example/123' }), 'source.smuggled');
  const analyzeUrl = () => ({ level: 'danger', score: 90 });
  has(await analyzeFile(F.cleanPdf(), { name: 'x.pdf', sourceUrl: 'https://evil.example/x.pdf' }, { analyzeUrl }), 'source.phishing_host');
});

test('robustness: hostile or broken input never throws', async () => {
  const rnd = (n) => Uint8Array.from({ length: n }, () => (Math.random() * 256) | 0);
  const inputs = [new Uint8Array(0), rnd(1), rnd(4096), rnd(70000), F.zipWithExe().subarray(0, 60), F.cleanDocx().subarray(0, 200),
    (await F.pdfObfuscatedJs()).subarray(0, 300), new TextEncoder().encode('%PDF-1.7\n1 0 obj << /Filter /FlateDecode /Length 99999 >> stream\n\x01\x02garbage'),
    Uint8Array.from([0x50, 0x4b, 0x03, 0x04, ...rnd(100)]), Uint8Array.from([0x4d, 0x5a, ...rnd(100)]), null, undefined, 'not bytes'];
  // A zip whose EOCD claims 65535 entries at a bogus offset.
  const bogus = F.makeZip([{ name: 'a', data: 'x' }]);
  bogus[bogus.length - 12] = 0xff; bogus[bogus.length - 11] = 0xff;
  inputs.push(bogus);
  for (const b of inputs) {
    for (const name of ['x.pdf', 'x.zip', 'x.docx', 'x.exe', 'x', undefined]) {
      const r = await analyzeFile(b, { name });
      assert.ok(['clean', 'caution', 'danger'].includes(r.level));
      assert.ok(Array.isArray(r.findings) && Array.isArray(r.urls));
    }
  }
  assert.ok(analyzeFileMeta(undefined).findings);
});

test('every finding code has a message', () => {
  for (const code of FINDING_CODES) {
    assert.equal(typeof FILE_MESSAGES.en[code], 'string', `missing ${code}`);
    assert.ok(FILE_MESSAGES.en[code].length > 10);
  }
  assert.equal(fileFindingText({ code: 'zip.contains_exec', params: { names: ['a.exe', 'b.exe'] } }), 'This archive contains programs: a.exe, b.exe');
  assert.match(fileFindingText({ code: 'pdf.javascript', params: { inner: 'x.pdf' } }), /inside "x\.pdf"/);
});
