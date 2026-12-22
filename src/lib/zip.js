// Minimal, defensive ZIP reader (central directory based). Read-only, no execution.

const MAX_ENTRIES = 2000;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const utf8 = new TextDecoder('utf-8');

// Inflate with an output cap. format: 'deflate' (zlib) or 'deflate-raw' (zip).
// Never throws: returns whatever was produced before an error or the cap.
export async function inflate(bytes, format = 'deflate', maxBytes = 10 * 1024 * 1024) {
  const chunks = [];
  let total = 0, truncated = false;
  try {
    const ds = new DecompressionStream(format);
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    // Don't await the writes: the reader must drain concurrently or backpressure deadlocks.
    writer.write(bytes).catch(() => {});
    writer.close().catch(() => {});
    for (;;) {
      let r;
      try { r = await reader.read(); } catch { break; }
      if (r.done) break;
      const c = r.value;
      if (total + c.length > maxBytes) {
        chunks.push(c.subarray(0, maxBytes - total));
        total = maxBytes; truncated = true;
        reader.cancel().catch(() => {});
        break;
      }
      chunks.push(c); total += c.length;
    }
  } catch { /* unsupported format or stream error */ }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  out.truncated = truncated;
  return out;
}

// Locate End Of Central Directory (signature PK\5\6) scanning back over the max comment length.
function findEOCD(b) {
  const min = Math.max(0, b.length - 22 - 0xffff);
  for (let i = b.length - 22; i >= min; i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 0x05 && b[i + 3] === 0x06) return i;
  }
  return -1;
}

export function listEntries(bytes) {
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length < 22) return [];
    const e = findEOCD(bytes);
    if (e < 0) return [];
    const count = u16(bytes, e + 10);
    let p = u32(bytes, e + 16);
    const entries = [];
    for (let i = 0; i < count && entries.length < MAX_ENTRIES; i++) {
      if (p + 46 > bytes.length || u32(bytes, p) !== 0x02014b50) break;
      const flags = u16(bytes, p + 8);
      const nameLen = u16(bytes, p + 28), extraLen = u16(bytes, p + 30), commentLen = u16(bytes, p + 32);
      if (p + 46 + nameLen > bytes.length) break;
      entries.push({
        name: utf8.decode(bytes.subarray(p + 46, p + 46 + nameLen)),
        compressedSize: u32(bytes, p + 20),
        uncompressedSize: u32(bytes, p + 24),
        method: u16(bytes, p + 10),
        encrypted: (flags & 1) === 1,
        localHeaderOffset: u32(bytes, p + 42),
      });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
  } catch {
    return [];
  }
}

export async function readEntry(bytes, entry, maxBytes = 10 * 1024 * 1024) {
  if (entry.encrypted) throw new Error('encrypted entry');
  if (entry.uncompressedSize > maxBytes) throw new Error('entry too big');
  const p = entry.localHeaderOffset;
  if (p + 30 > bytes.length || u32(bytes, p) !== 0x04034b50) throw new Error('bad local header');
  const start = p + 30 + u16(bytes, p + 26) + u16(bytes, p + 28);
  const end = Math.min(bytes.length, start + entry.compressedSize);
  if (start > bytes.length) throw new Error('truncated entry');
  const data = bytes.subarray(start, end);
  if (entry.method === 0) return data.subarray(0, maxBytes);
  if (entry.method === 8) return inflate(data, 'deflate-raw', maxBytes);
  throw new Error('unsupported method ' + entry.method);
}
