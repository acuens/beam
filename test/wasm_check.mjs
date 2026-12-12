// Loads build/beam_crypto.wasm in a real engine (Bun: JavaScriptCore, Node.js: V8),
// checks its shape and runs it on fixed inputs. Prints one JSON object; test/e2e_test.py
// compares every output byte with the Python reference (test/beam_ref.py).
//
//   bun test/wasm_check.mjs build/beam_crypto.wasm
//   node test/wasm_check.mjs build/beam_crypto.wasm
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const EXPORTS = ['memory', 'beam_wasm_io', 'beam_wasm_io_cap', 'beam_wasm_key', 'beam_wasm_init', 'beam_wasm_auth',
  'beam_wasm_seal_chunk', 'beam_wasm_open_chunk', 'beam_wasm_seal_msg', 'beam_wasm_open_msg', 'beam_wasm_wipe',
  'beam_wasm_selftest'];
const MEMORY_BYTES = 80 * 65536;
const CHUNK = 1048576;

const bytes = readFileSync(process.argv[2]);
let checks = 0;
const fail = msg => { console.error('wasm_check: FAIL: ' + msg); process.exit(1); };
const check = (ok, msg) => { checks++; if (!ok) fail(msg); };
const hex = u8 => Buffer.from(u8).toString('hex');
const sha = u8 => createHash('sha256').update(u8).digest('hex');

// Sections, read from the binary: no custom section (id 0), no import section (id 2).
function sections(b) {
  check(b.readUInt32LE(0) === 0x6d736100 && b.readUInt32LE(4) === 1, 'magic and version 1');
  const ids = [];
  let p = 8;
  const leb = () => { let v = 0, s = 0, c; do { c = b[p++]; v |= (c & 0x7f) << s; s += 7; } while (c & 0x80); return v >>> 0; };
  while (p < b.length) {
    const id = b[p++];
    const len = leb();
    ids.push(id);
    p += len;
  }
  check(p === b.length, 'sections end at the end of the file');
  return ids;
}
const ids = sections(bytes);
check(!ids.includes(0), 'no custom sections');
check(!ids.includes(2), 'no import section');

const module = new WebAssembly.Module(bytes);
check(WebAssembly.Module.imports(module).length === 0, '0 imports');
const exportNames = WebAssembly.Module.exports(module).map(e => e.name).sort();
check(JSON.stringify(exportNames) === JSON.stringify([...EXPORTS].sort()), 'exports: ' + exportNames.join(' '));
const { instance } = await WebAssembly.instantiate(bytes, {});
const w = instance.exports;

check(w.memory.buffer.byteLength === MEMORY_BYTES, 'memory is 80 pages');
let grew = true;
try { w.memory.grow(1); } catch (_) { grew = false; }
check(!grew && w.memory.buffer.byteLength === MEMORY_BYTES, 'memory cannot grow');
check(w.beam_wasm_selftest() === 0, 'beam_wasm_selftest() == 0');

const io = w.beam_wasm_io(), cap = w.beam_wasm_io_cap();
check(cap >= CHUNK + 64 && io + cap <= MEMORY_BYTES, 'I/O buffer inside the memory');
const mem = () => new Uint8Array(w.memory.buffer);

// Calls before init are refused.
check(w.beam_wasm_auth(1) === -1 && w.beam_wasm_seal_msg(1, 1, 0) === -1, 'refuses to work before init');

const K = Uint8Array.from({ length: 32 }, (_, i) => i);
mem().set(K, w.beam_wasm_key());
check(w.beam_wasm_init() === 0, 'init');
check(mem().subarray(w.beam_wasm_key(), w.beam_wasm_key() + 32).every(b => b === 0), 'K is wiped after init');

const enc = new TextEncoder();
const out = { engine: '', checks: 0, auth: [], chunks: [], msgs: [] };
out.engine = typeof Bun !== 'undefined' ? `bun ${Bun.version} (JavaScriptCore)` : `node ${process.versions.node} (V8 ${process.versions.v8})`;

for (const [method, target, nonce] of [['GET', '/api/state?v=0&m=0', '1000-0011223344556677'],
  ['POST', '/api/up/3/0', '987654321-ffeeddccbbaa9988'], ['POST', '/api/host/stop', '5-0000000000000000']]) {
  const s = enc.encode(`${method}\n${target}\n${nonce}`);
  mem().set(s, io);
  check(w.beam_wasm_auth(s.length) === 32, 'auth length');
  out.auth.push({ method, target, nonce, tag: hex(mem().slice(io, io + 32)) });
}

// Deterministic plaintext: byte i = (i * 31 + 7) & 255
const pattern = n => Uint8Array.from({ length: n }, (_, i) => (i * 31 + 7) & 255);
const salt = 0xa1b2c3d4;
for (const [dir, stream, index, fin, len] of [[1, 7, 0, 1, 0], [1, 7, 0, 0, 1], [2, 9, 3, 1, 63], [1, 0xfffffffe, 0xffffffff, 1, 64],
  [2, 1, 0, 0, 65], [1, 2, 5, 1, 1000], [2, 3, 0, 0, CHUNK]]) {
  const pt = pattern(len);
  mem().set(pt, io);
  check(w.beam_wasm_seal_chunk(dir, stream, index, fin, salt, len) === len + 16, 'seal_chunk length');
  const sealed = mem().slice(io, io + len + 16);
  out.chunks.push({ dir, stream, index, fin, len, sha256: sha(sealed), head: hex(sealed.slice(0, 48)) });
  // round trip, then every tampering is refused
  const tryOpen = (d, s, i, f, buf) => { mem().set(buf, io); return w.beam_wasm_open_chunk(d, s, i, f, salt, buf.length); };
  check(tryOpen(dir, stream, index, fin, sealed) === len && sha(mem().slice(io, io + len)) === sha(pt), 'open_chunk round trip');
  const flip = (buf, pos) => { const c = buf.slice(); c[pos] ^= 1; return c; };
  if (len) check(tryOpen(dir, stream, index, fin, flip(sealed, 0)) === -1, 'ciphertext bit flip refused');
  check(tryOpen(dir, stream, index, fin, flip(sealed, len + 15)) === -1, 'tag bit flip refused');
  check(tryOpen(3 - dir, stream, index, fin, sealed) === -1, 'other direction refused');
  check(tryOpen(dir, stream ^ 1, index, fin, sealed) === -1, 'other stream refused');
  check(tryOpen(dir, stream, index ^ 1, fin, sealed) === -1, 'other index (reordering) refused');
  check(tryOpen(dir, stream, index, fin ^ 1, sealed) === -1, 'final flag changed (truncation) refused');
  check(tryOpen(dir, stream, index, fin, sealed.slice(0, len + 15)) === -1, 'short frame refused');
}
check(w.beam_wasm_seal_chunk(1, 0, 0, 1, 0, CHUNK + 1) === -1, 'chunk longer than 1 MiB refused');

const nonce = Uint8Array.from({ length: 12 }, (_, i) => 0xf0 + i);
for (const [dir, kind, text] of [[1, 1, ''], [1, 1, '你好, beam 👋 https://example.org/?a=1&b=2'], [2, 3, '{"ver":1}'], [1, 2, 'x'.repeat(300)], [2, 4, 'ticket']]) {
  const pt = enc.encode(text);
  mem().set(nonce, io);
  mem().set(pt, io + 12);
  const n = w.beam_wasm_seal_msg(dir, kind, pt.length);
  check(n === pt.length + 28, 'seal_msg length');
  const env = mem().slice(io, io + n);
  out.msgs.push({ dir, kind, text, env: hex(env) });
  mem().set(env, io);
  check(w.beam_wasm_open_msg(dir, kind, n) === pt.length && hex(mem().slice(io + 12, io + 12 + pt.length)) === hex(pt), 'open_msg round trip');
  mem().set(env, io);
  check(w.beam_wasm_open_msg(3 - dir, kind, n) === -1, 'message reflected to the other direction refused');
  mem().set(env, io);
  check(w.beam_wasm_open_msg(dir, kind ^ 7, n) === -1, 'message of another kind refused');
}
check(w.beam_wasm_open_msg(1, 1, 27) === -1, 'envelope shorter than 28 bytes refused');

w.beam_wasm_wipe();
check(w.beam_wasm_auth(1) === -1, 'refuses to work after wipe');
check(mem().subarray(io, io + 4096).every(b => b === 0), 'wipe clears the I/O buffer');
out.checks = checks;
out.bytes = bytes.length;
out.exports = exportNames;
console.log(JSON.stringify(out));
