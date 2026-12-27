#!/usr/bin/env python3
"""End-to-end and cross-implementation tests of acuens/beam. Standard library only.

    python3 test/e2e_test.py --cli build/beam --kat build/test_core \\
        --wasm build/beam_crypto.wasm [--js node] [--require-js] [--big-mib 64]

1. The Python reference (test/beam_ref.py) against RFC 8439 vectors.
2. test_core --kat: native outputs equal the Python reference, byte for byte.
3. test_core --qr: QR codes for URLs of every length from 1 to 271 bytes, decoded by
   the independent decoder in test/qr_decode.py.
4. beam_crypto.wasm in a real engine (bun or node, test/wasm_check.mjs): 0 imports,
   allow-listed exports, fixed memory, outputs equal the Python reference.
5. A real beam process on the loopback interface, driven as a phone and as the
   console: refusals (no auth, wrong key, replay, stale clock, host calls from
   elsewhere, forged tags, path traversal), uploads and downloads checked by SHA-256,
   texts both ways, the QR codes it prints (on a pipe and, in colour, on a terminal)
   and serves, when it opens the console in the browser by itself, then stop and cleanup;
   texts and received files deleted (msg_ids, console only, busy, changed, links and
   folders untouched), files and the whole inbox deleted on disk while it runs (the list
   follows within 2 s, the inbox made again, a regular file in its place untouched, an
   upload cut short); no text ever in the terminal, whatever happens to it (canaries, on
   a pipe and on a terminal, with and without --plain); --sanitized for builds with ASan,
   UBSan and LSan.
"""
import argparse
import atexit
import gzip
import hashlib
import http.client
import json
import os
import queue
import random
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import beam_ref as R  # noqa: E402
import qr_decode  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks = 0
SANITIZED = False  # --sanitized: beam built with ASan, UBSan and LSan (build.sh SANITIZE=1)


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        print(f"e2e: FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, **kw)
    if p.returncode:
        print(p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"), file=sys.stderr)
        check(False, f"{os.path.basename(cmd[0])} exited with {p.returncode}")
    return p


# ---------------------------------------------------------------- 1. the reference itself

def check_reference():
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
          b"sunscreen would be it.")
    sealed = R.aead_seal(bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647"),
                         bytes.fromhex("50515253c0c1c2c3c4c5c6c7"), pt)
    check(sealed[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691" and sealed[:4].hex() == "d31a8d34", "reference AEAD vector")
    check(R.poly1305(bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                     b"Cryptographic Forum Research Group").hex() == "a8061dc1305136c6c22b8baf0c0127a9", "reference Poly1305")
    print("e2e: Python reference matches RFC 8439 2.5.2 and 2.8.2")


# ---------------------------------------------------------------- 2. native KAT

def pattern(n, seed):
    return bytes(((i * 31 + seed * 17 + 7) & 255) for i in range(n))


def check_kat(kat_bin):
    got = json.loads(run([kat_bin, "--kat"]).stdout)
    master = bytes.fromhex(got["master"])
    keys = R.derive_keys(master)
    for name in ("auth", "p2c", "c2p", "msg"):
        check(got["keys"][name] == keys[name].hex(), f"native key {name}")
    for a in got["auth"]:
        check(a["tag"] == R.auth_tag(keys["auth"], a["method"], a["target"], a["nonce"]).hex(), "native auth tag")
    salt = bytes.fromhex("deadbeef")
    for c in got["chunks"]:
        key = keys["p2c"] if c["dir"] == R.DIR_P2C else keys["c2p"]
        sealed = R.chunk_seal(key, c["dir"], salt, c["stream"], c["index"], c["final"], pattern(c["len"], c["seed"]))
        check(c["ct"] + c["tag"] == sealed.hex(), f"native chunk of {c['len']} bytes")
    for m in got["msgs"]:
        env = bytes.fromhex(m["env"])
        check(env == R.msg_seal(keys["msg"], m["dir"], m["kind"], env[:12], pattern(m["len"], m["seed"])), "native envelope")
    for p in got["poly"]:
        check(p["tag"] == R.poly1305(bytes.fromhex(p["key"]), bytes.fromhex(p["msg"])).hex(), "native Poly1305 edge case")
    for h in got["hkdf"]:
        check(h["okm"] == R.hkdf_expand(master, h["info"].encode(), len(h["okm"]) // 2).hex(), "native HKDF-Expand")
    for b in got["b64"]:
        check(b["out"] == R.b64url(bytes.fromhex(b["in"])), "native base64url")
    n = len(got["chunks"]) + len(got["msgs"]) + len(got["poly"]) + len(got["hkdf"]) + len(got["b64"]) + 7
    print(f"e2e: native core equals the Python reference ({n} outputs: keys, auth tags, chunks, envelopes, "
          f"Poly1305 carry cases, HKDF, base64url)")


# ---------------------------------------------------------------- 3. QR codes

def parse_matrices(text):
    lines = text.splitlines()
    out, i = [], 0
    while i < len(lines):
        v, size, level, mask = lines[i].split()
        size = int(size)
        out.append(([[int(c) for c in row] for row in lines[i + 1:i + 1 + size]], int(v), level, int(mask)))
        i += 1 + size
    return out


def check_qr(kat_bin):
    rnd = random.Random(1)
    alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:#&=?%~"
    urls = ["".join(rnd.choice(alpha) for _ in range(n)) for n in range(1, 272)]
    for ip in ("10.0.0.2", "192.168.1.23", "192.168.100.200", "172.16.254.254"):
        for port in (8080, 52817, 65535):
            urls.append(f"http://{ip}:{port}/#k={R.b64url(os.urandom(32))}")
    out = run([kat_bin, "--qr"], input=("\n".join(urls) + "\n").encode()).stdout.decode()
    mats = parse_matrices(out)
    check(len(mats) == len(urls), "one QR code per URL")
    versions, masks = set(), set()
    for url, (m, v, level, mask) in zip(urls, mats):
        check(qr_decode.decode(m).decode() == url, f"QR of {len(url)} bytes decodes")
        check(qr_decode.info(m) == {"version": v, "level": level, "mask": mask}, "QR format information")
        versions.add(v)
        masks.add(mask)
    check(versions == set(range(1, 11)) and len(masks) >= 6, "QR versions 1-10 and most masks exercised")
    print(f"e2e: {len(urls)} QR codes (1-271 bytes, versions 1-10, {len(masks)} masks) decoded by the "
          f"independent decoder")


# ---------------------------------------------------------------- 4. WASM

def check_wasm(wasm, js, require_js):
    data = open(wasm, "rb").read()
    check(data[:8] == b"\0asm\1\0\0\0", "WASM header")
    if not js:
        check(not require_js, "no JavaScript runtime (bun or node) for the WASM run")
        print("e2e: no bun or node: WASM engine run skipped")
        return
    got = json.loads(run([js, os.path.join(ROOT, "test", "wasm_check.mjs"), wasm]).stdout)
    keys = R.derive_keys(bytes(range(32)))
    for a in got["auth"]:
        check(a["tag"] == R.auth_tag(keys["auth"], a["method"], a["target"], a["nonce"]).hex(), "WASM auth tag")
    salt = (0xA1B2C3D4).to_bytes(4, "little")
    for c in got["chunks"]:
        key = keys["p2c"] if c["dir"] == 1 else keys["c2p"]
        sealed = R.chunk_seal(key, c["dir"], salt, c["stream"], c["index"], c["fin"],
                              bytes(((i * 31 + 7) & 255) for i in range(c["len"])))
        check(hashlib.sha256(sealed).hexdigest() == c["sha256"] and sealed[:48].hex() == c["head"], f"WASM chunk {c['len']}")
    for m in got["msgs"]:
        env = R.msg_seal(keys["msg"], m["dir"], m["kind"], bytes(range(0xF0, 0xFC)), m["text"].encode())
        check(env.hex() == m["env"], "WASM envelope")
    print(f"e2e: beam_crypto.wasm in {got['engine']}: {got['bytes']} bytes, 0 imports, {len(got['exports'])} exports, "
          f"fixed memory, {got['checks']} engine-side checks, outputs equal the Python reference")


# ---------------------------------------------------------------- 5. a live beam process

HALF = {" ": (0, 0), "▀": (1, 0), "▄": (0, 1), "█": (1, 1)}


def terminal_qr(lines):
    """The half-block QR code printed by beam (stdout is not a terminal: dark = drawn)."""
    # QR lines, the all-light quiet-zone lines included: "  " + width characters of HALF
    rows = [ln[2:] for ln in lines if len(ln) >= 2 + 21 and ln.startswith("  ") and set(ln[2:]) <= set(HALF)]
    width = max(len(r) for r in rows)
    check(all(len(r) == width for r in rows) and len(rows) == (width + 1) // 2, "terminal QR block shape")
    m = []
    for r in rows:
        r = r.ljust(width)
        m.append([HALF[c][0] for c in r])
        m.append([HALF[c][1] for c in r])
    quiet = 2
    size = width - 2 * quiet
    return [row[quiet:quiet + size] for row in m[quiet:quiet + size]]


def terminal_qr_vt(lines):
    """The QR code beam draws on a terminal with ANSI colours: black half blocks on white
    lines; then, the rows being an odd number, one line of white upper halves on the
    terminal's own background. The module picture must be square with a quiet zone of
    2 modules on every side (one more at the bottom was the Round 7 bug)."""
    white, top, end = "  \x1b[30;107m", "  \x1b[97;49m", "\x1b[0m"
    body = [i for i, ln in enumerate(lines) if ln.startswith(white) and ln.endswith(end)]
    last = [i for i, ln in enumerate(lines) if ln.startswith(top) and ln.endswith(end)]
    rows = [lines[i][len(white):-len(end)] for i in body]
    tail = lines[last[0]][len(top):-len(end)] if len(last) == 1 else ""
    width = len(tail)
    check(width >= 21 + 4 and set(tail) == {"▀"} and body and last[0] == body[-1] + 1 and
          body == list(range(body[0], body[-1] + 1)) and all(len(r) == width and set(r) <= set(HALF) for r in rows),
          "terminal QR in colour: half-block lines on white, then one line of white upper halves")
    m = [[HALF[c][half] for c in r] for r in rows for half in (0, 1)] + [[0] * width]
    check(len(m) == width, f"terminal QR in colour: {len(m)} module rows for {width} columns")

    def light(rows):
        n = 0
        while n < len(rows) and not any(rows[n]):
            n += 1
        return n

    cols = [list(c) for c in zip(*m)]
    sides = (light(m), light(m[::-1]), light(cols), light(cols[::-1]))
    check(sides == (2, 2, 2, 2), f"terminal QR in colour: quiet zone top, bottom, left, right = {sides}, want 2 each")
    return [row[2:width - 2] for row in m[2:width - 2]]


def svg_matrix(svg):
    view = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg)
    w = int(view.group(1))
    grid = [[0] * w for _ in range(w)]
    for x, y, rw, rh in re.findall(r'<rect x="(\d+)" y="(\d+)" width="(\d+)" height="(\d+)"/>', svg):
        for dy in range(int(rh)):
            for dx in range(int(rw)):
                grid[int(y) + dy][int(x) + dx] = 1
    q = 4
    border = [grid[y][x] for y in range(w) for x in range(w) if x < q or y < q or x >= w - q or y >= w - q]
    check(not any(border), "SVG quiet zone of 4 light modules")
    return [row[q:w - q] for row in grid[q:w - q]]


def msys_pty_pipe():
    """Windows: a named pipe named as an MSYS2 terminal (mintty without a pseudo console)
    names the one it gives a program for stdout. (read fd, write fd)"""
    import ctypes
    import msvcrt
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateNamedPipeW.restype = k.CreateFileW.restype = wt.HANDLE
    k.CreateNamedPipeW.argtypes = [wt.LPCWSTR] + [wt.DWORD] * 6 + [wt.LPVOID]
    k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
    name = r"\\.\pipe\msys-%s-pty0-to-master" % secrets.token_hex(8)
    srv = k.CreateNamedPipeW(name, 1, 0, 1, 65536, 65536, 0, None)  # PIPE_ACCESS_INBOUND, bytes
    cli = k.CreateFileW(name, 0x40000000, 0, None, 3, 0, None)  # GENERIC_WRITE, OPEN_EXISTING
    bad = ctypes.c_void_p(-1).value
    check(srv not in (None, bad) and cli not in (None, bad), f"named pipe {name} (error {ctypes.get_last_error()})")
    return msvcrt.open_osfhandle(srv, os.O_RDONLY), msvcrt.open_osfhandle(cli, os.O_WRONLY)


class Beam:
    def __init__(self, exe, args, cwd, env=None, term=None):
        """term: None for a pipe on stdout; "pty" a POSIX pseudo-terminal; "msys" on Windows
        a named pipe named like an MSYS2 terminal's."""
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        reader, out = None, subprocess.PIPE
        if term == "pty":
            reader, out = os.openpty()
        elif term == "msys":
            reader, out = msys_pty_pipe()
        self.p = subprocess.Popen([exe] + args, cwd=cwd, stdout=out, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL, creationflags=flags, env=env)
        if reader is not None:
            os.close(out)  # the child has its own copy: end of file when it exits
        self.out = open(reader, "rb") if reader is not None else self.p.stdout
        atexit.register(lambda: self.p.poll() is None and self.p.kill())  # never leave a server behind
        self.raw = bytearray()  # everything beam wrote to stdout and stderr, byte for byte
        self.lines = []
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        deadline = time.time() + 20
        while not any(ln.startswith("  console ") for ln in self.lines):
            check(time.time() < deadline and self.p.poll() is None, "beam starts and prints its console URL\n" + "\n".join(self.lines))
            try:
                self.lines.append(self.q.get(timeout=0.2))
            except queue.Empty:
                pass
        phone = next(ln for ln in self.lines if ln.startswith("  phone ")).split()[1]
        console = next(ln for ln in self.lines if ln.startswith("  console ")).split()[1]
        self.phone_url, self.console_url = phone, console
        frag = dict(kv.split("=", 1) for kv in console.split("#", 1)[1].split("&"))
        self.K = R.b64url_decode(frag["k"])
        self.H = frag["host"]
        self.port = int(console.split(":")[2].split("/")[0])

    def _read(self):
        try:
            for raw in self.out:
                self.raw += raw
                self.q.put(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        except OSError:  # EIO: the pseudo-terminal is gone
            pass

    def drain(self):
        while True:
            try:
                self.lines.append(self.q.get_nowait())
            except queue.Empty:
                return "\n".join(self.lines)

    def wait(self, timeout=10):
        try:
            code = self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            check(False, "beam stops within %d s" % timeout)
        time.sleep(0.2)
        return code, self.drain()

    def peak_memory(self):
        """Peak resident memory in bytes (Linux VmHWM, Windows PeakWorkingSetSize), or None."""
        if os.path.exists(f"/proc/{self.p.pid}/status"):
            for ln in open(f"/proc/{self.p.pid}/status"):
                if ln.startswith("VmHWM:"):
                    return int(ln.split()[1]) * 1024
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes as wt

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD)] + [
                    (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                                                   "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                                                   "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.restype = wt.HANDLE
            h = k32.OpenProcess(0x1000 | 0x0010, False, self.p.pid)
            pmc = PMC()
            pmc.cb = ctypes.sizeof(PMC)
            ok = k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
            k32.CloseHandle(h)
            return pmc.PeakWorkingSetSize if ok else None
        return None


class Client:
    """A phone (or, with host=True, the console) speaking the beam protocol."""

    def __init__(self, port, K, H=None, source=None, key_override=None, host_header=None):
        self.port, self.H, self.source, self.host_header = port, H, source, host_header
        self.keys = R.derive_keys(key_override or K)
        self.conn = None
        self.sync()

    def connect(self):
        if self.conn is None:
            self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60, source_address=self.source)
        return self.conn

    def raw(self, method, target, body=b"", headers=None):
        for attempt in range(2):
            c = self.connect()
            try:
                c.putrequest(method, target, skip_host=self.host_header is not None, skip_accept_encoding=True)
                if self.host_header is not None:
                    c.putheader("Host", self.host_header)
                for k, v in (headers or {}).items():
                    c.putheader(k, v)
                c.putheader("Content-Length", str(len(body)))
                c.endheaders(body)
                r = c.getresponse()
                data = r.read()
                if r.getheader("Connection", "").lower() == "close":
                    self.close()
                return r.status, {k.lower(): v for k, v in r.getheaders()}, data
            except (ConnectionError, http.client.HTTPException, socket.timeout):
                self.close()
                if attempt:
                    raise
        raise AssertionError("unreachable")

    def close(self):
        if self.conn:
            self.conn.close()
        self.conn = None

    def sync(self):
        t0 = time.time() * 1000
        status, _, data = self.raw("GET", "/api/hello")
        check(status == 200, "/api/hello answers without authentication")
        j = json.loads(data)
        self.offset = j["now"] - (t0 + time.time() * 1000) / 2
        self.mode = j["mode"]

    def headers(self, method, target, nonce=None):
        nonce = nonce or f"{int(time.time() * 1000 + self.offset)}-{secrets.token_hex(8)}"
        h = {"X-Beam-Nonce": nonce, "X-Beam-Auth": R.b64url(R.auth_tag(self.keys["auth"], method, target, nonce))}
        if self.H:
            h["X-Beam-Host"] = self.H
        return h

    def req(self, method, target, body=b"", extra=None):
        h = self.headers(method, target)
        h.update(extra or {})
        return self.raw(method, target, body, h)

    # payload envelopes
    def seal(self, kind, data):
        return data if self.mode == "plain" else R.msg_seal(self.keys["msg"], R.DIR_P2C, kind, os.urandom(12), data)

    def open(self, kind, env):
        return env if self.mode == "plain" else R.msg_open(self.keys["msg"], R.DIR_C2P, kind, env)

    def state(self, ver=0, since=0):
        status, _, data = self.req("GET", f"/api/state?v={ver}&m={since}")
        check(status == 200, f"state answers 200 (got {status})")
        plain = self.open(R.KIND_STATE, data)
        check(plain is not None, "state envelope opens")
        return json.loads(plain)

    def upload(self, name, data, tamper=None, salt=None):
        salt = salt or os.urandom(4)
        meta = struct.pack("<Q", len(data)) + salt + name.encode()
        status, _, body = self.req("POST", "/api/up", self.seal(R.KIND_UPLOAD, meta))
        if status != 200:
            return status, None
        j = json.loads(body)
        sid, n = j["stream"], j["chunks"]
        check(n == R.chunk_count(len(data)), "chunk count announced by the server")
        for i in range(n):
            pt = data[i * R.CHUNK:(i + 1) * R.CHUNK]
            if self.mode == "plain":
                frame = pt
            else:
                frame = R.frame(self.keys["p2c"], R.DIR_P2C, salt, sid, i, i == n - 1, pt)
            if tamper and tamper[0] == i:
                frame = tamper[1](frame)
            status, _, body = self.req("POST", f"/api/up/{sid}/{i}", frame)
            if status != 200:
                return status, json.loads(body or b"{}")
        return status, json.loads(body)

    def download(self, fid):
        status, h, body = self.req("GET", f"/api/dl/{fid}")
        check(status == 200, f"AEAD download answers 200 (got {status})")
        size, sid, salt = int(h["x-beam-size"]), int(h["x-beam-stream"]), bytes.fromhex(h["x-beam-salt"])
        check(len(body) == R.stream_bytes(size), "framed stream length")
        plain = R.decrypt_stream(self.keys["c2p"], R.DIR_C2P, salt, sid, body, size)
        check(plain is not None, "every downloaded chunk authenticates")
        return plain, (sid, salt, body, size)


def inbox_files(d):
    return sorted(os.listdir(d))


def wait_for(cond, what, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return
        time.sleep(0.05)
    check(False, what)


def can_bind(addr):
    try:
        s = socket.socket()
        s.bind((addr, 0))
        s.close()
        return True
    except OSError:
        return False


def tiny_png(w=8, h=8):
    """A valid RGB PNG, built here so the test needs no image file."""
    rows = b"".join(b"\x00" + b"".join(bytes(((x * 37) & 255, (y * 59) & 255, 160)) for x in range(w)) for y in range(h))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def check_previews(b, phone, host, inbox):
    """GET /api/host/in/<id>: raster images inline, everything else (SVG above all) as an
    attachment, never for a phone; POST /api/host/inbox/open is console-only too."""
    png = tiny_png()
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    for name, data in (("pixel.png", png), ("drawing.svg", svg), ("PHOTO.JPEG", b"not really a jpeg")):
        st, j = phone.upload(name, data)
        check(st == 200 and j.get("done") == 1, f"upload {name}")
    ids = {f["name"]: f["id"] for f in host.state()["in"] if f["st"] == "ok"}
    st, h, body = host.req("GET", f"/api/host/in/{ids['pixel.png']}")
    check(st == 200 and h["content-type"] == "image/png" and body == png and "content-disposition" not in h,
          f"PNG preview: 200 image/png inline, same bytes ({st} {h.get('content-type')})")
    check(h.get("x-content-type-options") == "nosniff" and h.get("cache-control") == "no-store", "preview headers")
    st, h, body = host.req("GET", f"/api/host/in/{ids['drawing.svg']}")
    check(st == 200 and h["content-type"] == "application/octet-stream" and body == svg and
          h.get("content-disposition", "").startswith("attachment;"), "SVG: application/octet-stream, attachment")
    st, h, _ = host.req("GET", f"/api/host/in/{ids['PHOTO.JPEG']}")
    check(st == 200 and h["content-type"] == "image/jpeg", "upper-case .JPEG is an image/jpeg")
    # video, audio, PDF and plain text inline; HTML, SVG and unknown types only as attachments
    others = {"clip.mp4": ("video/mp4", b"\x00\x00\x00\x18ftypmp42"), "song.mp3": ("audio/mpeg", b"ID3\x04"),
              "paper.pdf": ("application/pdf", b"%PDF-1.4\n%%EOF\n"),
              "notes.txt": ("text/plain; charset=utf-8", "笔记 <b>not html</b>\n".encode()),
              "page.html": (None, b"<script>alert(1)</script>"), "data.bin": (None, os.urandom(64))}
    for name, (_, data) in others.items():
        st, j = phone.upload(name, data)
        check(st == 200 and j.get("done") == 1, f"upload {name}")
    ids.update({f["name"]: f["id"] for f in host.state()["in"] if f["st"] == "ok"})
    for name, (want, data) in others.items():
        st, h, body = host.req("GET", f"/api/host/in/{ids[name]}")
        if want:
            check(st == 200 and h["content-type"] == want and body == data and "content-disposition" not in h,
                  f"{name}: inline {want} ({h.get('content-type')})")
        else:
            check(st == 200 and h["content-type"] == "application/octet-stream" and body == data and
                  h.get("content-disposition", "").startswith("attachment;"), f"{name}: only as an attachment")
    # POST /api/host/in/<id>/reveal: console only; the success case is not run here, as it
    # would open a file manager window on the desktop (it is checked on a headless Linux)
    st, _, body = phone.req("POST", f"/api/host/in/{ids['notes.txt']}/reveal")
    check(st == 403 and json.loads(body)["err"] == "host", "a phone revealing a received file: 403 host")
    check(phone.raw("POST", f"/api/host/in/{ids['notes.txt']}/reveal")[0] == 401, "reveal without authentication: 401")
    st, _, body = host.req("POST", "/api/host/in/999999/reveal")
    check(st == 404 and json.loads(body)["err"] == "file", "reveal of an unknown received file: 404")
    check(host.req("GET", f"/api/host/in/{ids['notes.txt']}/reveal")[0] == 404, "reveal is POST only")
    for name in others:
        os.unlink(os.path.join(inbox, name))
    st, _, body = host.req("POST", f"/api/host/in/{ids['notes.txt']}/reveal")
    # within the second before reap: 410 gone, and the entry leaves the list at once; after: 404
    check((st, json.loads(body)["err"]) in ((410, "gone"), (404, "file")), f"reveal of a file deleted on disk: 410 gone ({st})")
    check(ids["notes.txt"] not in {f["id"] for f in host.state()["in"]}, "a reveal that finds the file gone drops its entry")
    st, _, body = phone.req("GET", f"/api/host/in/{ids['pixel.png']}")
    check(st == 403 and json.loads(body)["err"] == "host", "a phone reading a received file: 403 host")
    check(phone.raw("GET", f"/api/host/in/{ids['pixel.png']}")[0] == 401, "without authentication: 401")
    st, _, body = phone.req("POST", "/api/host/inbox/open")
    check(st == 403 and json.loads(body)["err"] == "host", "a phone opening the inbox folder: 403 host")
    check(phone.raw("POST", "/api/host/inbox/open")[0] == 401, "opening the folder without authentication: 401")
    check(host.req("GET", "/api/host/in/999999")[0] == 404, "unknown received file: 404")
    os.unlink(os.path.join(inbox, "pixel.png"))
    st, _, body = host.req("GET", f"/api/host/in/{ids['pixel.png']}")
    check((st, json.loads(body)["err"]) in ((410, "gone"), (404, "file")), f"received file deleted on disk: 410 gone ({st})")
    for name in ("drawing.svg", "PHOTO.JPEG"):
        os.unlink(os.path.join(inbox, name))
    print("e2e: console previews: PNG, JPEG, MP4, MP3, PDF and text inline with their types (same bytes); HTML, SVG "
          "and .bin only as attachments; 403 for phones, 410 gone once deleted on disk; inbox/open and reveal refused to "
          "phones, reveal 404 / 410")


def check_out_sync(exe, tmp):
    """Removing a file for the phone, on the console or on disk, ends its tickets and
    reaches a waiting long poll at once."""
    cli_file = os.path.join(tmp, "cli-queued.bin")
    open(cli_file, "wb").write(os.urandom(5000))
    inbox = os.path.join(tmp, "inbox-sync")
    os.mkdir(inbox)
    b = Beam(exe, ["--bind", "127.0.0.1", "-o", inbox, cli_file], tmp)
    phone = Client(b.port, b.K)
    host = Client(b.port, b.K, H=b.H)
    st, _, body = host.req("POST", "/api/host/add", b"dropped", {"X-Beam-Name": "dropped.bin"})
    dropped = json.loads(body)["id"]
    s = phone.state()
    out = {f["name"]: f["id"] for f in s["out"]}
    check(set(out) == {"cli-queued.bin", "dropped.bin"}, f"two files for the phone: {list(out)}")

    def ticket(fid):
        st, _, env = phone.req("POST", f"/api/dl/{fid}/ticket")
        check(st == 200, "ticket")
        return phone.open(R.KIND_TICKET, env).decode()

    def waiting_poll(ver, since):
        box = {}
        poller = Client(b.port, b.K)

        def run():
            t0 = time.time()
            box["state"] = poller.state(ver, since)
            box["secs"] = time.time() - t0
        th = threading.Thread(target=run)
        th.start()
        time.sleep(0.4)  # the poll is waiting on the server
        return th, box

    last = max([m["id"] for m in s["msgs"]] or [0])
    tok_drop, tok_cli = ticket(dropped), ticket(out["cli-queued.bin"])
    th, box = waiting_poll(phone.state()["ver"], last)
    check(host.req("POST", f"/api/host/del/{dropped}")[0] == 200, "console removes the dropped file")
    th.join(10)
    check("state" in box and box["secs"] < 3 and dropped not in {f["id"] for f in box["state"]["out"]},
          "a waiting long poll returns at once without the removed file")
    check(phone.raw("GET", f"/d/{tok_drop}/dropped.bin")[0] == 403, "its direct ticket is revoked (403)")
    removed_secs = box["secs"]

    ver = phone.state()["ver"]
    th, box = waiting_poll(ver, last)
    os.unlink(cli_file)
    th.join(10)
    check("state" in box and box["state"]["out"] == [] and box["state"]["ver"] > ver and box["secs"] < 4,
          f"command-line file deleted on disk: the phone's list empties within seconds ({box.get('secs')})")
    check(phone.raw("GET", f"/d/{tok_cli}/cli-queued.bin")[0] == 403, "its direct ticket is revoked too (403)")
    host.req("POST", "/api/host/stop")
    code, log = b.wait()
    check(code == 0 and "unqueued cli-queued.bin: no longer on disk" in log, "log line for the vanished file")
    print(f"e2e: removed on the console: the waiting long poll answered in {removed_secs:.2f} s, ticket revoked; "
          f"deleted on disk: the phone's list emptied in {box['secs']:.2f} s (reap runs every second), ver increased, "
          f"ticket revoked")


def send_text(client, text):
    st, _, body = client.req("POST", "/api/msg", client.seal(R.KIND_TEXT, text.encode()))
    check(st == 200, f"text {text!r} accepted")
    return json.loads(body)["id"]


def poll_until(client, cond, timeout):
    """Long polls as the page does (each answer when ver changes) until cond(state): the
    seconds it took, or None past the timeout."""
    t0 = time.time()
    s = client.state()
    while not cond(s):
        if time.time() - t0 > timeout:
            return None
        s = client.state(s["ver"], 0xFFFFFFFF)
    return time.time() - t0


def waiting_poll(port, K, H, ver, since=0xFFFFFFFF):
    """A long poll started now and left waiting on the server: (thread, box with state and time)."""
    box = {}
    poller = Client(port, K, H=H)
    th = threading.Thread(target=lambda: box.update(state=poller.state(ver, since), t=time.time()))
    th.start()
    time.sleep(0.4)
    return th, box


def make_link(link, target_file, target_dir):
    """A symbolic link at `link` to target_file, or on Windows without the right to make one,
    a directory junction to target_dir. Its kind, or None."""
    try:
        os.symlink(target_file, link)
        return "symbolic link"
    except (OSError, NotImplementedError):
        if os.name != "nt":
            return None
    r = subprocess.run(["cmd", "/c", "mklink", "/J", link, target_dir], capture_output=True)
    return "junction" if r.returncode == 0 and os.path.isdir(link) else None


def check_msg_delete(exe, tmp):
    """POST /api/msg/<id>/del from either side: the message leaves every list (msg_ids), a
    waiting long poll answers at once, ids keep growing after a deletion."""
    inbox = os.path.join(tmp, "inbox-msgdel")
    os.mkdir(inbox)
    b = Beam(exe, ["--bind", "127.0.0.1", "--no-open", "-o", inbox], tmp)
    phone = Client(b.port, b.K)
    host = Client(b.port, b.K, H=b.H)
    a, pc, c = send_text(phone, "phone 1"), send_text(host, "console 1"), send_text(phone, "phone 2")
    s = phone.state()
    check(s["msg_ids"] == [a, pc, c] and [m["id"] for m in s["msgs"]] == [a, pc, c], f"state.msg_ids lists every message: {s.get('msg_ids')}")
    check(host.state()["msg_ids"] == [a, pc, c], "the console gets the same msg_ids")
    # refused, deleting nothing
    check(phone.raw("POST", f"/api/msg/{a}/del")[0] == 401, "deleting a message without authentication: 401")
    check(Client(b.port, b.K, key_override=os.urandom(32)).req("POST", f"/api/msg/{a}/del")[0] == 401, "with another key: 401")
    for bad in ("0", "abc", "-1", "1x", "99999999999", ""):
        st, _, body = phone.req("POST", f"/api/msg/{bad}/del")
        check(st == 400 and json.loads(body)["err"] == "bad", f"/api/msg/{bad}/del: 400 bad (got {st})")
    check(phone.req("GET", f"/api/msg/{a}/del")[0] == 404 and phone.req("POST", f"/api/msg/{a}")[0] == 404, "POST .../del only")
    check(phone.state()["msg_ids"] == [a, pc, c], "refused deletions delete nothing")
    # the phone deletes the console's message while a long poll waits
    th, box = waiting_poll(b.port, b.K, None, phone.state()["ver"])
    t0 = time.time()
    st, _, body = phone.req("POST", f"/api/msg/{pc}/del")
    check(st == 200 and json.loads(body) == {"ok": 1}, "the phone deletes the console's message: 200 {\"ok\":1}")
    th.join(10)
    secs = box["t"] - t0 if "t" in box else 99
    check("state" in box and box["state"]["msg_ids"] == [a, c] and secs < 3, f"the waiting long poll answers at once without it ({secs:.2f} s)")
    # the console deletes the phone's message; once more from either side: 404 gone
    st, _, body = host.req("POST", f"/api/msg/{a}/del")
    check(st == 200 and json.loads(body) == {"ok": 1}, "the console deletes the phone's message: 200")
    for who, cl in (("phone", phone), ("console", host)):
        st, _, body = cl.req("POST", f"/api/msg/{a}/del")
        check(st == 404 and json.loads(body)["err"] == "gone", f"deleted again, from the {who}: 404 gone")
    check(phone.req("POST", "/api/msg/424242/del")[0] == 404, "a message that never existed: 404")
    s = host.state()
    check(s["msg_ids"] == [c] and [m["id"] for m in s["msgs"]] == [c], "only the remaining message is listed")
    check(host.req("POST", f"/api/host/clip/set/{a}")[0] == 410, "a deleted message cannot go to the clipboard: 410")
    # the newest deleted: the next id is still larger, so a client's m= stays right
    check(phone.req("POST", f"/api/msg/{c}/del")[0] == 200 and phone.state()["msg_ids"] == [], "the last message deleted: msg_ids []")
    d = send_text(host, "after the deletions")
    s = phone.state(0, c)
    check(d > c and s["msg_ids"] == [d] and [m["id"] for m in s["msgs"]] == [d],
          f"the next message gets id {d} > {c}; a client at m={c} receives it")
    host.req("POST", "/api/host/stop")
    code, log = b.wait()
    check(code == 0 and f"text #{pc} deleted from phone" in log and f"text #{a} deleted from console" in log,
          "exit 0, a log line for each deletion")
    print(f"e2e: message deletion: either side deletes any message (200), again 404 gone, ids 0 / abc / -1 / 1x / "
          f"too large 400 bad, 401 without or with a wrong key; msg_ids follows, the waiting long poll answered in "
          f"{secs:.2f} s; ids keep growing after the last one is deleted ({c} -> {d})")


def fake_clipboard(bindir, holds):
    """POSIX: a folder for the front of PATH with a clipboard (xclip; pbpaste and pbcopy on
    macOS) that gives `holds` and takes anything. The environment for it, and the file it fills."""
    os.mkdir(bindir)
    held, taken = os.path.join(bindir, "held"), os.path.join(bindir, "taken")
    with open(held, "wb") as f:
        f.write(holds)
    if sys.platform == "darwin":
        tools = {"pbpaste": 'cat "$BEAM_E2E_CLIP/held"', "pbcopy": 'cat > "$BEAM_E2E_CLIP/taken"'}
    else:
        tools = {"xclip": 'case "$*" in *-o*) cat "$BEAM_E2E_CLIP/held" ;; *) cat > "$BEAM_E2E_CLIP/taken" ;; esac'}
    for name, body in tools.items():
        with open(os.path.join(bindir, name), "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(os.path.join(bindir, name), 0o755)
    env = {k: v for k, v in os.environ.items() if k != "WAYLAND_DISPLAY"}
    env.update(PATH=bindir + os.pathsep + os.environ.get("PATH", ""), DISPLAY=":0", BEAM_E2E_CLIP=bindir)
    return env, taken


# Texts that must never reach the terminal, and pieces of them for one shown cut short.
CANARY = "BEAM_SECRET_CANARY_99417"
CANARY_ZH = "金丝雀密码🐤九九四一七"
CANARY_PIECES = [CANARY, CANARY_ZH, "SECRET_CANARY", "CANARY_99417", "金丝雀", "密码", "🐤", "九九四一七"]


def check_no_canary(out, what):
    for piece in CANARY_PIECES:
        for enc in ("utf-8", "utf-16-le", "gb18030"):
            check(out.count(piece.encode(enc)) == 0, f"{what}: {piece!a} ({enc}) never in stdout or stderr")


def check_text_privacy(exe, tmp):
    """The terminal (stdout and stderr, every byte) never holds any of a text, sent from either
    side, refused, deleted, preloaded or from the clipboard: a line with its number, its side
    and its size in bytes instead. The API still gives the text, until it is deleted."""
    term = "msys" if os.name == "nt" else "pty" if hasattr(os, "openpty") else None
    total = 0
    for name, extra, on in (("aead", [], None), ("plain", ["--plain"], term)):
        inbox = os.path.join(tmp, "inbox-canary-" + name)
        os.mkdir(inbox)
        env, taken = None, None
        args = ["--bind", "127.0.0.1", "--no-open", "-o", inbox, "-t", f"{CANARY} preloaded {CANARY_ZH}"] + extra
        if os.name != "nt":  # Windows has one real clipboard, the user's: left alone
            env, taken = fake_clipboard(os.path.join(tmp, "clip-" + name), f"{CANARY_ZH} {CANARY} copied".encode())
            args.append("--clip")
        b = Beam(exe, args, tmp, env=env, term=on)
        phone, host = Client(b.port, b.K), Client(b.port, b.K, H=b.H)
        sent = {m["id"]: m["text"] for m in host.state()["msgs"]}
        check(len(sent) == (1 if os.name == "nt" else 2) and all(CANARY in t and CANARY_ZH in t for t in sent.values()),
              f"--text and --clip give the phone their texts: {sent}")
        want = []  # the lines about texts, in order
        long = (CANARY + " " + CANARY_ZH + "\r\n\t") * 40  # past 300 bytes, several lines
        for text in (CANARY, CANARY_ZH, f"密码 {CANARY}\n{CANARY_ZH} \"end\"", long, "7"):
            for who, cl in (("phone", phone), ("console", host)):
                n = send_text(cl, text)
                sent[n] = text
                want.append(f"text #{n} from {who} ({len(text.encode())} bytes)")
        if env:
            st, _, body = host.req("POST", "/api/host/clip/send")
            check(st == 200, "the clipboard sent from the console")
            n = json.loads(body)["id"]
            sent[n] = f"{CANARY_ZH} {CANARY} copied"
            want.append(f"text #{n} from console ({len(sent[n].encode())} bytes)")
            check(host.req("POST", f"/api/host/clip/set/{n}")[0] == 200 and open(taken, "rb").read() == sent[n].encode(),
                  "a text goes to the clipboard, whole")
        # refused: nothing added, no line about a text
        secret = f"{CANARY} {CANARY_ZH}".encode()
        for what, st in (
                ("not UTF-8", phone.req("POST", "/api/msg", phone.seal(R.KIND_TEXT, secret + b"\xff"))[0]),
                ("empty", phone.req("POST", "/api/msg", phone.seal(R.KIND_TEXT, b""))[0]),
                ("over 1 MiB", phone.req("POST", "/api/msg", secret * (1048576 // len(secret) + 2))[0]),  # refused by its length
                ("unauthenticated", phone.raw("POST", "/api/msg", secret)[0]),
                ("with another key", Client(b.port, b.K, key_override=os.urandom(32)).req("POST", "/api/msg", secret)[0]),
                ("to no such call", phone.req("POST", "/api/msg/" + CANARY, secret)[0]),
                ("deleting by its text", phone.req("POST", f"/api/msg/{CANARY}/del", secret)[0])):
            check(400 <= st < 500, f"a text {what}: refused ({st})")
        if name == "aead":
            check(phone.req("POST", "/api/msg", secret)[0] == 400, "a text that is not sealed: 400")
        for who, cl in (("phone", phone), ("console", host)):
            check({m["id"]: m["text"] for m in cl.state()["msgs"]} == sent, f"{name}: the {who} still reads every text in full")
        for i, n in enumerate(sorted(sent)):
            who, cl = (("phone", phone), ("console", host))[i % 2]
            check(cl.req("POST", f"/api/msg/{n}/del")[0] == 200, f"text #{n} deleted from the {who}")
            want.append(f"text #{n} deleted from {who}")
        for cl in (phone, host):
            s = cl.state()
            check(s["msgs"] == [] and s["msg_ids"] == [] and CANARY not in json.dumps(s, ensure_ascii=False), "deleted: gone from the state")
        host.req("POST", "/api/host/stop")
        code, log = b.wait()
        out = bytes(b.raw)
        check(code == 0 and b"stopped: keys and messages wiped" in out, f"{name}: the output is complete, exit {code}")
        check_no_canary(out, name)
        # exactly these lines about texts, each a time, a number, a side and a size: nothing else
        got = [m.group(1) for m in re.finditer(r"^\d\d:\d\d:\d\d  (text.*)$", log, re.M)]
        check(got == want, f"{name}: the lines about texts\n  got  {got}\n  want {want}")
        total += len(want)
    # texts on a command line that beam refuses: the message names the option, never the text
    refused = [["--text=" + CANARY], ["--text" + CANARY_ZH], ["-t" + CANARY], ["-t=" + CANARY_ZH], ["--clip=" + CANARY],
               ["--message=" + CANARY], ["-t", CANARY, "-p", "0"], ["-t", CANARY_ZH, "-t", ""]]
    if os.name != "nt":
        refused.append(["-t", CANARY.encode() + b"\xff"])
    for args in refused:
        r = subprocess.run([exe, "--no-open", "--bind", "127.0.0.1"] + args, cwd=tmp, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        check(r.returncode in (1, 2) and r.stdout.startswith(b"beam: "), f"beam {args[0][:3]}...: refused with a message")
        check_no_canary(r.stdout, f"beam {args[0][:3]}... refused")
    print(f"e2e: no text in the terminal: ASCII, Chinese and emoji canaries from the phone and the console, --text"
          f"{', --clip and the clipboard' if os.name != 'nt' else ''}, refused, deleted, on a pipe and on a terminal with --plain: "
          f"0 times in all of stdout and stderr; {total} lines with number, side and bytes; {len(refused)} refused command lines "
          f"name no text; the API reads every text in full until it is deleted")


def check_in_delete(exe, tmp):
    """POST /api/host/in/<id>/del: console only; deletes a received file that is still the
    one received, never a file changed since, a link's target or a folder."""
    inbox = os.path.join(tmp, "inbox-indel")
    outside = os.path.join(tmp, "outside-indel")
    os.mkdir(inbox)
    os.mkdir(outside)
    b = Beam(exe, ["--bind", "127.0.0.1", "--no-open", "-o", inbox], tmp)
    phone = Client(b.port, b.K)
    host = Client(b.port, b.K, H=b.H)

    def up(name, data):
        st, j = phone.upload(name, data)
        check(st == 200 and j.get("done") == 1, f"upload {name}")
        return next(f["id"] for f in reversed(host.state()["in"]) if f["name"] == name and f["st"] == "ok")

    def listed():
        return {f["id"] for f in host.state()["in"]}

    fid = up("delete-me.jpg", os.urandom(3000))
    path = os.path.join(inbox, "delete-me.jpg")
    # refused: no authentication, a phone (the session key but no console token), a forged token
    check(phone.raw("POST", f"/api/host/in/{fid}/del")[0] == 401, "deleting a received file without authentication: 401")
    st, _, body = phone.req("POST", f"/api/host/in/{fid}/del")
    check(st == 403 and json.loads(body)["err"] == "host", "a phone (session key, no X-Beam-Host) deleting a received file: 403 host")
    check(Client(b.port, b.K, H=R.b64url(os.urandom(16))).req("POST", f"/api/host/in/{fid}/del")[0] == 403, "a forged console token: 403")
    if can_bind("127.0.0.2"):
        check(Client(b.port, b.K, H=b.H, source=("127.0.0.2", 0)).req("POST", f"/api/host/in/{fid}/del")[0] == 403,
              "the console token from another address: 403")
    check(os.path.exists(path) and fid in listed(), "refused deletions touch neither the disk nor the list")
    st, _, body = host.req("POST", "/api/host/in/999999/del")
    check(st == 404 and json.loads(body)["err"] == "gone", "an unknown received file: 404 gone")
    check(host.req("GET", f"/api/host/in/{fid}/del")[0] == 404, "delete is POST only")
    # the console deletes it: off the disk and the list; a waiting console long poll answers at once
    th, box = waiting_poll(b.port, b.K, b.H, host.state()["ver"])
    t0 = time.time()
    st, _, body = host.req("POST", f"/api/host/in/{fid}/del")
    check(st == 200 and json.loads(body) == {"ok": 1}, "the console deletes a received file: 200 {\"ok\":1}")
    th.join(10)
    secs = box["t"] - t0 if "t" in box else 99
    check(not os.path.exists(path), "the file is gone from the inbox")
    check("state" in box and fid not in {f["id"] for f in box["state"]["in"]} and secs < 3,
          f"a waiting console long poll answers at once without it ({secs:.2f} s)")
    st, _, body = host.req("POST", f"/api/host/in/{fid}/del")
    check(st == 404 and json.loads(body)["err"] == "gone", "deleted again: 404 gone")
    # an upload in progress: 409 busy, its .part untouched
    salt = os.urandom(4)
    st, _, body = phone.req("POST", "/api/up", phone.seal(R.KIND_UPLOAD, struct.pack("<Q", 2 * R.CHUNK) + salt + b"busy.bin"))
    sid = json.loads(body)["stream"]
    rid = next(f["id"] for f in host.state()["in"] if f["name"] == "busy.bin" and f["st"] == "recv")
    parts = [f for f in inbox_files(inbox) if f.endswith(".part")]
    st, _, body = host.req("POST", f"/api/host/in/{rid}/del")
    check(st == 409 and json.loads(body)["err"] == "busy", "an upload in progress: 409 busy")
    check(parts and [f for f in inbox_files(inbox) if f.endswith(".part")] == parts and rid in listed(), "its .part file and entry stay")
    check(phone.req("POST", f"/api/up/{sid}/cancel")[0] == 200, "the upload cancelled")
    # failed entries (the .part already deleted): removed from the list in one call
    st, _ = phone.upload("tampered.bin", os.urandom(500), tamper=(0, lambda f: f[:-1] + bytes([f[-1] ^ 1])))
    fails = [f["id"] for f in host.state()["in"] if f["st"] == "fail"]
    check(st == 400 and len(fails) == 2, f"two failed entries (cancelled, tampered): {fails}")
    for x in fails:
        st, _, body = host.req("POST", f"/api/host/in/{x}/del")
        check(st == 200 and json.loads(body) == {"ok": 1}, "a failed entry: removed, 200")
    check(not any(f["st"] == "fail" for f in host.state()["in"]), "no failed entry left")
    # changed by hand since it was received (another size): 409 changed, kept on disk and listed
    cid = up("edited.txt", b"as received\n")
    cpath = os.path.join(inbox, "edited.txt")
    with open(cpath, "ab") as f:
        f.write(b"and edited by hand\n")
    st, _, body = host.req("POST", f"/api/host/in/{cid}/del")
    check(st == 409 and json.loads(body)["err"] == "changed", "a file changed on disk since: 409 changed")
    check(open(cpath, "rb").read() == b"as received\nand edited by hand\n" and cid in listed(), "the edited file is kept, byte for byte, and listed")
    st, _, body = host.req("GET", f"/api/host/in/{cid}")
    check(st == 410 and json.loads(body)["err"] == "changed" and cid in listed(), "its preview: 410 changed, still listed")
    # replaced by a link to a file elsewhere: removed from the list, the link and its target untouched
    target = os.path.join(outside, "precious.txt")
    open(target, "wb").write(b"not beam's to delete\n")
    lid = up("link-me.txt", b"0123456789")
    lpath = os.path.join(inbox, "link-me.txt")
    os.unlink(lpath)
    kind = make_link(lpath, target, outside)
    link_note = "no symbolic link or junction can be made here"
    if kind:
        st, _, body = host.req("POST", f"/api/host/in/{lid}/del")
        j = json.loads(body)
        # the delete call or, if it came first, the one-second scan: either never touches the disk
        check((st, j) in ((200, {"ok": 1, "missing": 1}), (404, {"err": "gone"})),
              f"a received file replaced by a {kind}: off the list only ({st} {j})")
        check(os.path.lexists(lpath) and open(target, "rb").read() == b"not beam's to delete\n" and lid not in listed(),
              f"the {kind} and its target are untouched")
        if kind == "junction":
            os.rmdir(lpath)  # removes the junction itself
        else:
            os.unlink(lpath)
        link_note = f"a {kind} in its place: off the list, link and target untouched"
    # replaced by a folder: off the list, the folder untouched
    did = up("folder-me.txt", b"x")
    dpath = os.path.join(inbox, "folder-me.txt")
    os.unlink(dpath)
    os.mkdir(dpath)
    open(os.path.join(dpath, "inner.txt"), "wb").write(b"inner")
    st, _, body = host.req("POST", f"/api/host/in/{did}/del")
    check((st, json.loads(body)) in ((200, {"ok": 1, "missing": 1}), (404, {"err": "gone"})), f"a folder in its place: off the list only ({st})")
    check(open(os.path.join(dpath, "inner.txt"), "rb").read() == b"inner" and did not in listed(), "the folder is untouched")
    host.req("POST", "/api/host/stop")
    code, log = b.wait()
    check(code == 0 and "del   delete-me.jpg: deleted from the inbox" in log and "del   edited.txt: changed on disk" in log,
          "exit 0, log lines for the deletions")
    print(f"e2e: received-file deletion: console only (401, 403 for a phone, a forged token and another address), "
          f"deleted from disk and list (long poll {secs:.2f} s), again 404 gone; in progress 409 busy; failed entries "
          f"removed; changed by hand 409 changed and kept; {link_note}; a folder in its place untouched")


def check_inbox_gone(exe, tmp):
    """Received files deleted by hand, and the whole inbox deleted, while beam runs: the list
    follows within a second, the next upload (or Open folder) makes the inbox again, a regular
    file in its place is never touched, an upload cut by it fails cleanly."""
    parent = os.path.join(tmp, "inbox-gone")
    inbox = os.path.join(parent, "beam")
    os.makedirs(inbox)
    env, opened = None, None
    if os.name != "nt":  # Open folder for real, with a fake file manager found on PATH
        bindir = os.path.join(tmp, "fake-opener-inbox")
        os.mkdir(bindir)
        opened = os.path.join(tmp, "opened-inbox.txt")
        opener = os.path.join(bindir, "open" if sys.platform == "darwin" else "xdg-open")
        with open(opener, "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$1" >> "$BEAM_E2E_OPENED"\n')
        os.chmod(opener, 0o755)
        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), BEAM_E2E_OPENED=opened)
    b = Beam(exe, ["--bind", "127.0.0.1", "--no-open", "-o", inbox], tmp, env=env)
    phone = Client(b.port, b.K)
    host = Client(b.port, b.K, H=b.H)

    def up(name, data):
        st, j = phone.upload(name, data)
        check(st == 200 and j.get("done") == 1, f"upload {name}: {st} {j}")
        return next(f["id"] for f in reversed(host.state()["in"]) if f["name"] == name and f["st"] == "ok")

    def oks(s):
        return {f["id"] for f in s["in"] if f["st"] == "ok"}

    # 1. one of two files deleted by hand: off the list within 2 s, the other stays
    keep, gone = up("keep.bin", os.urandom(2000)), up("remove-by-hand.bin", os.urandom(2000))
    os.unlink(os.path.join(inbox, "remove-by-hand.bin"))
    one = poll_until(host, lambda s: oks(s) == {keep}, 2.0)
    check(one is not None, "a file deleted by hand leaves the console's list within 2 s, the other stays")
    # 2. asked for before the next scan: 410 gone, and the entry dropped by that very call
    instant = None
    for attempt in range(6):
        x = up(f"instant-{attempt}.bin", b"instant")
        os.unlink(os.path.join(inbox, f"instant-{attempt}.bin"))
        st, _, body = host.req("GET", f"/api/host/in/{x}")
        if st == 410:
            check(json.loads(body)["err"] == "gone" and x not in oks(host.state()), "GET right after: 410 gone, the entry already off the list")
            instant = attempt + 1
            break
        check(st == 404, f"the scan came first: 404 ({st})")
    check(instant is not None, "a preview of a file just deleted answers 410 gone and drops it at once")
    # 3. the whole inbox deleted, with its parent folder: the list empties within 2 s, beam carries on
    up("photo-a.jpg", os.urandom(4000))
    up("photo-b.jpg", os.urandom(4000))
    check(len(oks(host.state())) == 3, "three received files listed")
    shutil.rmtree(parent)
    emptied = poll_until(host, lambda s: not oks(s), 2.0)
    check(emptied is not None, "the whole inbox deleted: the console's list empties within 2 s")
    check(phone.state()["ver"] > 0, "beam keeps serving with its inbox gone")
    # 4. the next upload makes the inbox (and its parent) again and lands intact
    data = os.urandom(R.CHUNK + 777)
    up("after-rmtree.bin", data)
    check(os.path.isdir(inbox) and hashlib.sha256(open(os.path.join(inbox, "after-rmtree.bin"), "rb").read()).digest() ==
          hashlib.sha256(data).digest(), "the next upload makes the inbox again: SHA-256 equal (2 chunks)")
    # 5. deleted again, then Open folder: made again first, then shown
    shutil.rmtree(parent)
    if opened:
        st, _, body = host.req("POST", "/api/host/inbox/open")
        wait_for(lambda: os.path.exists(opened) and open(opened).read().endswith("\n"), "the file manager is asked", 5)
        check(st == 200 and os.path.isdir(inbox) and open(opened).read().split() == [os.path.realpath(inbox)],
              f"Open folder with the inbox deleted: made again, then shown (200, {open(opened).read().split()})")
        open_note = "Open folder made it again and showed it (fake file manager)"
    else:  # Windows: a real Explorer window would open on the desktop; the upload path made it again above
        up("again.bin", b"again")
        check(os.path.isdir(inbox), "deleted again: the next upload makes it again")
        open_note = "Open folder not run here (it would open an Explorer window), its refusal below is"
    # 6. a regular file where the inbox was: uploads and Open folder fail cleanly, the file stays as it is
    shutil.rmtree(inbox)
    note = b"the user's own note, named like the inbox\n"
    open(inbox, "wb").write(note)
    st, _, body = phone.req("POST", "/api/up", phone.seal(R.KIND_UPLOAD, struct.pack("<Q", 10) + os.urandom(4) + b"x.bin"))
    check(st == 507 and json.loads(body)["err"] == "inbox", f"an upload with a file in the inbox's place: 507 inbox ({st})")
    st, _, body = host.req("POST", "/api/host/inbox/open")
    check(st == 500 and json.loads(body)["err"] == "inbox", f"Open folder with a file in its place: 500 inbox ({st})")
    check(open(inbox, "rb").read() == note and os.listdir(parent) == ["beam"], "the regular file is untouched, nothing made beside it")
    check(phone.state()["ver"] > 0, "beam carries on")
    os.unlink(inbox)
    # 7. the inbox deleted in the middle of an upload: a JSON error, the stream failed, the next upload fine
    salt, data = os.urandom(4), os.urandom(R.CHUNK + 100)
    st, _, body = phone.req("POST", "/api/up", phone.seal(R.KIND_UPLOAD, struct.pack("<Q", len(data)) + salt + b"cut.bin"))
    check(st == 200, "an upload begins (the inbox made again)")
    sid = json.loads(body)["stream"]
    st, _, _ = phone.req("POST", f"/api/up/{sid}/0", R.frame(phone.keys["p2c"], R.DIR_P2C, salt, sid, 0, False, data[:R.CHUNK]))
    check(st == 200, "its first chunk")
    shutil.rmtree(parent)
    st, _, body = phone.req("POST", f"/api/up/{sid}/1", R.frame(phone.keys["p2c"], R.DIR_P2C, salt, sid, 1, True, data[R.CHUNK:]))
    j = json.loads(body or b"{}")
    check(st == 507 and j.get("err") in ("rename", "write"), f"the inbox deleted mid-upload: 507 {j}")
    check([f["st"] for f in host.state()["in"] if f["name"] == "cut.bin"] == ["fail"], "the stream is marked failed")
    check(phone.req("POST", f"/api/up/{sid}/1", b"x")[0] == 410, "the stream is over (410)")
    up("after-cut.bin", b"fine")
    check(open(os.path.join(inbox, "after-cut.bin"), "rb").read() == b"fine" and
          not any(f.endswith(".part") for f in inbox_files(inbox)), "the next upload works, no .part left")
    host.req("POST", "/api/host/stop")
    code, log = b.wait()
    check(code == 0 and "the inbox folder was gone: created again" in log and "the inbox folder itself is gone" in log and
          "recv  refused: the inbox" in log, "exit 0; log lines for the inbox gone, made again, and refused")
    seen = [int(n) for n in re.findall(r"(\d+) received file\(s\) no longer in the inbox", log)]
    check(seen and max(seen) >= 2 and len(seen) <= 6, f"one log line per change seen, not one per file: {seen}")
    print(f"e2e: inbox changes on disk: a file deleted by hand left the list in {one:.2f} s; a preview right after "
          f"answered 410 gone and dropped it (attempt {instant}); the whole inbox and its parent deleted: list empty "
          f"in {emptied:.2f} s, the next upload made both again; {open_note}; a regular file in its place: upload 507 "
          f"and Open folder 500, the file untouched; deleted mid-upload: 507, stream failed, next upload fine")


# ---- gunzip (src/net/gunzip.c) and the gzip-compressed embedded web page

class BitWriter:
    """Deflate bits: fields least significant bit first, Huffman codes most significant first."""

    def __init__(self):
        self.out, self.v, self.n = bytearray(), 0, 0

    def bit(self, b):
        self.v |= b << self.n
        self.n += 1
        if self.n == 8:
            self.out.append(self.v)
            self.v = self.n = 0

    def put(self, val, n):
        for i in range(n):
            self.bit((val >> i) & 1)

    def code(self, c, n):
        for i in range(n - 1, -1, -1):
            self.bit((c >> i) & 1)

    def lit(self, sym):  # the fixed literal/length code of RFC 1951 3.2.6
        if sym < 144:
            self.code(0x30 + sym, 8)
        elif sym < 256:
            self.code(0x190 + sym - 144, 9)
        elif sym < 280:
            self.code(sym - 256, 7)
        else:
            self.code(0xC0 + sym - 280, 8)

    def done(self):
        if self.n:
            self.out.append(self.v)
        return bytes(self.out)


def gz_member(deflate, data, flg=0, extra=b"x-beam", name=b"file.txt", comment=b"a comment"):
    head = bytearray(b"\x1f\x8b\x08" + bytes([flg]) + b"\0\0\0\0\x02\xff")
    if flg & 4:
        head += struct.pack("<H", len(extra)) + extra
    if flg & 8:
        head += name + b"\0"
    if flg & 16:
        head += comment + b"\0"
    if flg & 2:
        head += struct.pack("<H", zlib.crc32(bytes(head)) & 0xFFFF)
    return bytes(head) + deflate + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF)


def deflate_raw(data, level=9, strategy=zlib.Z_DEFAULT_STRATEGY, wbits=-15):
    c = zlib.compressobj(level, zlib.DEFLATED, wbits, 9, strategy)
    return c.compress(data) + c.flush()


def write_gunzip_vectors(path):
    """Vectors for test/gunzip_check.c: (input, output length, expect, output)."""
    rnd = random.Random(1952)
    vec = []

    def add(gz, data, expect=1, out_len=None):
        vec.append((gz, len(data) if out_len is None else out_len, expect, data))

    web = [open(os.path.join(ROOT, "web", n), "rb").read() for n in ("index.html", "app.js", "style.css")]
    text = "".join(rnd.choice(["beam ", "局域网 ", "ChaCha20 ", "\n", "0123456789"]) for _ in range(20000)).encode()
    datas = [b"", b"a", bytes(range(256)), b"beam " * 3000, rnd.randbytes(100000),
             text + rnd.randbytes(3000) + text[:5000], b"\0" * 140000] + web
    strategies = [zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED]
    for data in datas:
        for level in (0, 1, 6, 9):  # level 0: stored blocks (several when over 64 KiB)
            add(deflate_raw(data, level, wbits=31), data)
        for st in strategies[1:]:
            add(deflate_raw(data, 9, st, wbits=31), data)
        add(gzip.compress(data, 9, mtime=0), data)
    # every combination of the optional header fields
    data = web[0]
    raw = deflate_raw(data)
    for flg in range(0, 32, 2):
        add(gz_member(raw, data, flg), data)
    good = gz_member(raw, data, 2 | 4 | 8 | 16)
    bad_hcrc = bytearray(good)
    bad_hcrc[-len(raw) - 9] ^= 1  # inside the header CRC
    add(bytes(bad_hcrc), data, 0)
    # refusals around a valid member
    good = gz_member(raw, data)
    add(good, data, 0, len(data) + 1)
    add(good, data, 0, len(data) - 1)
    add(good, data, 0, 0)
    for i, b in ((0, 0x1e), (1, 0x8c), (2, 7), (3, 0x20), (3, 0x80)):
        bad = bytearray(good)
        bad[i] = b
        add(bytes(bad), data, 0)
    for off in (8, 7, 4, 3):  # CRC-32 and ISIZE bytes
        bad = bytearray(good)
        bad[-off] ^= 0x10
        add(bytes(bad), data, 0)
    add(good + b"\0", data, 0)  # anything after the trailer
    add(good[:-1], data, 0)
    add(b"", data, 0)
    for n in range(0, len(gz_member(deflate_raw(data[:1500]), data[:1500]))):  # every truncation
        add(gz_member(deflate_raw(data[:1500]), data[:1500])[:n], data[:1500], 0)
    # header bytes nobody checks (MTIME, XFL, OS) and random bit flips: no other output, ever
    dyn = gz_member(deflate_raw(text[:20000]), text[:20000])
    for i in (4, 5, 6, 7, 8, 9):
        bad = bytearray(dyn)
        bad[i] ^= 0x5A
        add(bytes(bad), text[:20000], 1)
    for _ in range(600):
        bad = bytearray(dyn)
        bit = rnd.randrange(len(bad) * 8)
        bad[bit // 8] ^= 1 << (bit % 8)
        add(bytes(bad), text[:20000], 2)
    for _ in range(200):  # stored and fixed blocks too
        for src in (gz_member(deflate_raw(data[:3000], 0), data[:3000]),
                    gz_member(deflate_raw(data[:3000], 9, zlib.Z_FIXED), data[:3000])):
            bad = bytearray(src)
            bit = rnd.randrange(len(bad) * 8)
            bad[bit // 8] ^= 1 << (bit % 8)
            add(bytes(bad), data[:3000], 2)

    # hand-made deflate streams (fixed Huffman), wrapped in a correct header and trailer
    def fixed(*ops, final=1, btype=1):
        w = BitWriter()
        w.put(final, 1)
        w.put(btype, 2)
        for op, *args in ops:
            getattr(w, op)(*args)
        return w.done()

    add(gz_member(fixed(("lit", 97), ("lit", 257), ("code", 0, 5), ("lit", 256)), b"aaaa"), b"aaaa")  # valid copy
    add(gz_member(fixed(("lit", 257), ("code", 0, 5), ("lit", 256)), b"aaa"), b"aaa", 0)  # before the start
    add(gz_member(fixed(("lit", 97), ("lit", 286), ("lit", 256)), b"a"), b"a", 0)  # length symbol 286
    add(gz_member(fixed(("lit", 97), ("lit", 257), ("code", 30, 5), ("lit", 256)), b"aaaa"), b"aaaa", 0)  # distance 30
    add(gz_member(fixed(("lit", 97), ("lit", 98)), b"ab"), b"ab", 0)  # no end-of-block code
    add(gz_member(fixed(("lit", 97), ("lit", 256), final=0), b"a"), b"a", 0)  # no final block
    add(gz_member(fixed(btype=3), b""), b"", 0)  # reserved block type
    add(gz_member(fixed(("put", 30, 5), ("put", 0, 5), ("put", 0, 4), btype=2), b""), b"", 0)  # 287 length codes
    add(gz_member(fixed(("put", 0, 5), ("put", 30, 5), ("put", 0, 4), btype=2), b""), b"", 0)  # 31 distance codes
    add(gz_member(fixed(("lit", 97), ("lit", 256)), b"a"), b"a")  # one literal: valid
    w = BitWriter()
    w.put(1, 1)
    w.put(0, 2)
    stored = w.done()  # a final stored block: then LEN, NLEN, the bytes
    add(gz_member(stored + struct.pack("<HH", 3, 0xFFFF ^ 4) + b"abc", b"abc"), b"abc", 0)  # NLEN not ~LEN
    add(gz_member(stored + struct.pack("<HH", 3, 0xFFFF ^ 3) + b"abc", b"abc"), b"abc")
    add(gz_member(stored + struct.pack("<HH", 4, 0xFFFF ^ 4) + b"abc", b"abc"), b"abc", 0)  # LEN past the input
    with open(path, "wb") as f:
        for gz, out_len, expect, data in vec:
            f.write(struct.pack("<I", len(gz)) + gz + struct.pack("<IB", out_len, expect))
            if expect:
                f.write(data[:out_len].ljust(out_len, b"\0"))
    return len(vec)


def check_gunzip(exe):
    tmp = tempfile.mkdtemp(prefix="beam-gunzip-")
    path = os.path.join(tmp, "vectors.bin")
    n = write_gunzip_vectors(path)
    p = run([exe, path])
    out = p.stdout.decode().strip()
    check(out.startswith(f"gunzip: {n} cases") and "FAIL" not in out, "gunzip vectors: " + out)
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"e2e: {out} (zlib levels 0, 1, 6, 9 and every strategy, all header fields, truncations, bit flips, "
          "hand-made invalid streams; exact-size buffers)")


def http_get(port, path, accept=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.putrequest("GET", path, skip_accept_encoding=True)  # no Accept-Encoding unless given
    if accept is not None:
        c.putheader("Accept-Encoding", accept)
    c.endheaders()
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def check_assets(port, wasm):
    """The embedded page: gzip bytes to clients that accept gzip, inflated by the server's
    own gunzip for the others; the same bytes as the files either way."""
    files = {"/": os.path.join(ROOT, "web", "index.html"), "/style.css": os.path.join(ROOT, "web", "style.css"),
             "/theme.js": os.path.join(ROOT, "web", "theme.js"), "/app.js": os.path.join(ROOT, "web", "app.js"),
             "/icon.svg": os.path.join(ROOT, "web", "icon.svg"), "/beam_crypto.wasm": wasm}
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    sent = raw = 0
    for path, src in files.items():
        want = open(src, "rb").read()
        st, h, body = http_get(port, path, "gzip")
        check(st == 200 and h.get("content-encoding") == "gzip" and h.get("vary") == "Accept-Encoding" and
              int(h["content-length"]) == len(body) < len(want), f"{path} with Accept-Encoding: gzip: gzip, Vary")
        check(sha(gzip.decompress(body)) == sha(want), f"{path}: gzip.decompress() equals {os.path.basename(src)}")
        sent += len(body)
        raw += len(want)
        for accept in (None, "gzip;q=0"):
            st, h2, body = http_get(port, path, accept)
            check(st == 200 and "content-encoding" not in h2 and h2.get("vary") == "Accept-Encoding" and
                  h2["content-type"] == h["content-type"] and sha(body) == sha(want),
                  f"{path} with Accept-Encoding {accept!r}: the file itself, inflated by the server")
        if path == "/":
            check("default-src 'none'" in h.get("content-security-policy", "") and
                  h.get("content-security-policy") == h2.get("content-security-policy"), "/: the CSP either way")
    for accept, gz in (("gzip, deflate, br, zstd", 1), ("GZIP;Q=0.5", 1), ("br;q=1.0, gzip;q=0.8", 1),
                       ("gzip ; q=1", 1), ("deflate, gzip;q=0.0", 0), ("gzip;q=0.000", 0), ("identity", 0),
                       ("br", 0), ("x-gzip", 0), ("gzipped", 0), ("", 0)):
        st, h, _ = http_get(port, "/icon.svg", accept)
        check(st == 200 and (h.get("content-encoding") == "gzip") == bool(gz), f"Accept-Encoding: {accept!r} -> gzip {gz}")
    st, h, body = http_get(port, "/theme.js", "gzip")
    check(h["content-type"] == "text/javascript; charset=utf-8" and len(body) < 200, f"/theme.js: text/javascript, {len(body)} bytes gzip'd (< 200)")
    print(f"e2e: embedded page: {len(files)} files gzip -9 ({raw} -> {sent} bytes on the wire with Accept-Encoding: gzip), "
          "without it or with q=0 inflated by the C gunzip; SHA-256 equal to the files either way; Vary on both")


def check_terminals(exe, tmp):
    """--help and --no-open; the colour QR code on a terminal (a POSIX pseudo-terminal, or on
    Windows a pipe named like an MSYS2 terminal's); and, where a fake opener can stand in for
    the browser (Linux xdg-open, macOS open, found on PATH), when beam opens it unasked."""
    r = subprocess.run([exe, "--help"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    text = r.stdout.decode()
    check(r.returncode == 0 and "--no-open" in text and "--open" in text, "--help lists --open and --no-open")
    inbox = os.path.join(tmp, "inbox-term")
    os.mkdir(inbox)
    quiet_about_browser = ("--open ignored", "could not open a browser")

    def stop(b):
        Client(b.port, b.K, H=b.H).req("POST", "/api/host/stop")
        code, log = b.wait()
        check(code == 0 and not any(s in log for s in quiet_about_browser), f"stopped, exit 0, nothing about a browser\n{log}")
        return log

    stop(Beam(exe, ["--bind", "127.0.0.1", "--no-open", "-o", inbox], tmp))
    clean = {k: v for k, v in os.environ.items()
             if k not in ("CI", "SSH_CONNECTION", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY", "NO_COLOR")}
    term = "msys" if os.name == "nt" else "pty" if hasattr(os, "openpty") else None
    if not term:
        print("e2e: --help, --no-open (no pseudo-terminal here for the colour QR code)")
        return
    b = Beam(exe, ["--bind", "127.0.0.1", "--no-open", "-o", inbox], tmp, env=dict(clean, TERM="xterm-256color"), term=term)
    check(qr_decode.decode(terminal_qr_vt(b.lines)).decode() == b.phone_url, "terminal QR in colour decodes to the phone URL")
    stop(b)
    if os.name == "nt":
        print("e2e: --help, --no-open; on an MSYS2 terminal pipe: colours, square QR code with 2 light modules on every side")
        return

    bindir = os.path.join(tmp, "fake-opener")
    os.mkdir(bindir)
    opened = os.path.join(tmp, "opened.txt")
    opener = os.path.join(bindir, "open" if sys.platform == "darwin" else "xdg-open")
    with open(opener, "w") as f:
        f.write('#!/bin/sh\nprintf "%s\\n" "$1" >> "$BEAM_E2E_OPENED"\n')
    os.chmod(opener, 0o755)
    base = dict(clean, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), TERM="xterm", BEAM_E2E_OPENED=opened)
    desk = dict(base, DISPLAY=":0")  # macOS looks at no display variable
    cases = [("a terminal", "pty", desk, [], True),
             ("a terminal, --no-open", "pty", desk, ["--no-open"], False),
             ("a terminal, --open --no-open", "pty", desk, ["--open", "--no-open"], False),
             ("a terminal, --no-open --open", "pty", desk, ["--no-open", "--open"], True),
             ("a terminal, CI", "pty", dict(desk, CI="true"), [], False),
             ("a terminal, SSH_CONNECTION", "pty", dict(desk, SSH_CONNECTION="192.0.2.1 50000 192.0.2.2 22"), [], False),
             ("a terminal, SSH_TTY", "pty", dict(desk, SSH_TTY="/dev/pts/9"), [], False),
             ("a pipe", None, desk, [], False),
             ("a pipe, --open", None, desk, ["--open"], True)]
    if sys.platform != "darwin":
        cases += [("a terminal, no DISPLAY nor WAYLAND_DISPLAY", "pty", base, [], False),
                  ("a terminal, WAYLAND_DISPLAY", "pty", dict(base, WAYLAND_DISPLAY="wayland-0"), [], True)]
    for name, term, env, extra, want in cases:
        if os.path.exists(opened):
            os.remove(opened)
        b = Beam(exe, ["--bind", "127.0.0.1", "-o", inbox] + extra, tmp, env=env, term=term)
        deadline = time.time() + (10 if want else 1)  # beam decides right after printing the console URL
        got = ""
        while time.time() < deadline and not got.endswith("\n"):
            time.sleep(0.05)
            got = open(opened).read() if os.path.exists(opened) else ""
        stop(b)
        check(got.split() == ([b.console_url] if want else []),
              f"{name}: the browser opens by itself: {'yes' if want else 'no'} (opener called with {got.split()})")
    print(f"e2e: --help, --no-open; on a pseudo-terminal: colours, square QR code with 2 light modules on every side; "
          f"browser opened unasked in {len(cases)} situations as specified (fake opener)")


def check_server(exe, big_mib, wasm_path=None):
    tmp = tempfile.mkdtemp(prefix="beam-e2e-")
    inbox = os.path.join(tmp, "inbox")
    os.mkdir(inbox)
    rnd = random.Random(7)
    queued = os.path.join(tmp, "queued-4.5MiB.bin")
    queued_data = rnd.randbytes(4 * R.CHUNK + R.CHUNK // 2)
    open(queued, "wb").write(queued_data)
    zh_queued = os.path.join(tmp, "说明 v2.txt")
    open(zh_queued, "wb").write("电脑发给手机的文件 ✓\n".encode())
    big = None
    if big_mib:
        big = os.path.join(tmp, "big.bin")
        with open(big, "wb") as f:
            for _ in range(big_mib):
                f.write(os.urandom(R.CHUNK))
    args = ["--bind", "127.0.0.1", "-o", inbox, "-t", "preloaded 你好 👋", queued, zh_queued] + ([big] if big else [])
    b = Beam(exe, args, tmp)
    check(b.phone_url.startswith(f"http://127.0.0.1:{b.port}/#k=") and len(b.K) == 32, "phone URL with a 256-bit key")
    check(any("AEAD encryption: ChaCha20-Poly1305" in ln for ln in b.lines), "terminal states AEAD mode")
    check(qr_decode.decode(terminal_qr(b.lines)).decode() == b.phone_url, "terminal QR code decodes to the phone URL")
    phone = Client(b.port, b.K)
    host = Client(b.port, b.K, H=b.H)

    # ---- static page and public endpoints
    st, h, page = phone.raw("GET", "/")
    check(st == 200 and b"Content-Security-Policy" in page and "default-src 'none'" in h.get("content-security-policy", ""),
          "page served with its CSP header")
    check(h.get("x-frame-options") == "DENY" and h.get("x-content-type-options") == "nosniff", "page security headers")
    st, h, wasm = phone.raw("GET", "/beam_crypto.wasm")
    check(st == 200 and h["content-type"] == "application/wasm" and wasm[:4] == b"\0asm", "WASM served")
    check(phone.raw("GET", "/nothing")[0] == 404 and phone.raw("POST", "/")[0] == 405, "404 and 405")

    # ---- refusals
    refused = 0
    for target in ("/api/state", "/api/msg", "/api/up", "/api/dl/1", "/api/host/info", "/api/host/stop"):
        st = phone.raw("POST" if target in ("/api/msg", "/api/up", "/api/host/stop") else "GET", target)[0]
        check(st == 401, f"{target} without authentication: 401 (got {st})")
        refused += 1
    wrong = Client(b.port, b.K, key_override=os.urandom(32))
    check(wrong.req("GET", "/api/state?v=0&m=0")[0] == 401, "wrong key: 401")
    h1 = phone.headers("GET", "/api/state?v=0&m=0")
    check(phone.raw("GET", "/api/state?v=0&m=0", headers=h1)[0] == 200, "signed request accepted once")
    check(phone.raw("GET", "/api/state?v=0&m=0", headers=h1)[0] == 401, "the same request replayed: 401")
    check(phone.raw("GET", "/api/state?v=1&m=0", headers=phone.headers("GET", "/api/state?v=0&m=0"))[0] == 401,
          "signature of another target: 401")
    stale = f"{int(time.time() * 1000 + phone.offset - 600000)}-{secrets.token_hex(8)}"
    st, _, body = phone.raw("GET", "/api/state?v=0&m=0", headers=phone.headers("GET", "/api/state?v=0&m=0", stale))
    check(st == 401 and json.loads(body)["err"] == "clock", "nonce 10 minutes old: 401 clock")
    check(phone.req("GET", "/api/host/info")[0] == 403, "console call without the host token: 403")
    forged = Client(b.port, b.K, H=R.b64url(os.urandom(16)))
    check(forged.req("GET", "/api/host/info")[0] == 403, "console call with a forged host token: 403")
    rebind = Client(b.port, b.K, H=b.H, host_header=f"attacker.example:{b.port}")
    check(rebind.req("GET", "/api/host/info")[0] == 403, "valid host token with a foreign Host header: 403")
    remote = "skipped (127.0.0.2 not available)"
    if can_bind("127.0.0.2"):
        lan = Client(b.port, b.K, H=b.H, source=("127.0.0.2", 0))
        check(lan.req("GET", "/api/host/info")[0] == 403, "valid host token from another address: 403")
        check(lan.req("POST", "/api/host/stop")[0] == 403, "stop from another address: 403")
        st = Client(b.port, b.K, source=("127.0.0.2", 0)).req("GET", "/api/state?v=0&m=0")[0]
        check(st == 200, "a phone (not 127.0.0.1) may use the phone API")
        remote = "refused from 127.0.0.2"
    check(host.req("GET", "/api/host/info")[0] == 200, "console call from 127.0.0.1 with the host token: 200")

    # forged or broken uploads leave nothing behind
    def flip(i):
        return lambda f: f[:i] + bytes([f[i] ^ 1]) + f[i + 1:]

    def settled(name, what):
        # checked the moment the error arrives, without waiting: the server fails the
        # stream (deletes the .part, marks the file) before it answers
        parts = [f for f in inbox_files(inbox) if f.endswith(".part")]
        check(not parts, f"{what}: no .part left when the error arrives ({parts})")
        entry = [f for f in host.state()["in"] if f["name"] == name][-1]
        check(entry["st"] == "fail", f"{what}: the console already lists {name} as failed ({entry['st']})")

    st, j = phone.upload("tampered.bin", os.urandom(3000), tamper=(0, lambda f: f[:-1] + bytes([f[-1] ^ 1])))
    check(st == 400 and j.get("err") == "tag", "flipped Poly1305 tag bit: 400 tag")
    settled("tampered.bin", "flipped tag bit")
    st, j = phone.upload("tampered2.bin", os.urandom(R.CHUNK + 10), tamper=(1, flip(8)))  # chunk 1: 4 + 10 + 16 bytes
    check(st == 400 and j.get("err") == "tag", "flipped ciphertext bit in chunk 1: 400 tag")
    settled("tampered2.bin", "flipped ciphertext bit after a good chunk")
    st, j = phone.upload("short.bin", os.urandom(5000), tamper=(0, lambda f: f[:-1]))
    check(st == 400 and j.get("err") == "length", "frame one byte short: 400 length")
    settled("short.bin", "short frame")
    evil = Client(b.port, b.K)
    evil.keys = dict(evil.keys, p2c=os.urandom(32))
    st, _ = evil.upload("wrongkey.bin", b"x" * 100)
    check(st == 400, "chunk encrypted with another key: 400")
    settled("wrongkey.bin", "chunk under another key")
    evil.keys = dict(evil.keys, msg=os.urandom(32))
    st, _ = evil.upload("wrongmeta.bin", b"x" * 100)
    check(st == 400, "upload metadata sealed with another key: 400")
    # chunks out of order, and a connection cut in the middle of a chunk
    salt = os.urandom(4)
    data = os.urandom(2 * R.CHUNK + 5)
    st, _, body = phone.req("POST", "/api/up", phone.seal(R.KIND_UPLOAD, struct.pack("<Q", len(data)) + salt + b"order.bin"))
    sid = json.loads(body)["stream"]
    fr1 = R.frame(phone.keys["p2c"], R.DIR_P2C, salt, sid, 1, False, data[R.CHUNK:2 * R.CHUNK])
    check(phone.req("POST", f"/api/up/{sid}/1", fr1)[0] == 409, "chunk 1 before chunk 0: 409")
    fr0 = R.frame(phone.keys["p2c"], R.DIR_P2C, salt, sid, 0, False, data[:R.CHUNK])
    s = socket.create_connection(("127.0.0.1", b.port))
    hd = phone.headers("POST", f"/api/up/{sid}/0")
    s.sendall((f"POST /api/up/{sid}/0 HTTP/1.1\r\nHost: x\r\nContent-Length: {len(fr0)}\r\n" +
               "".join(f"{k}: {v}\r\n" for k, v in hd.items()) + "\r\n").encode() + fr0[:len(fr0) // 2])
    time.sleep(0.3)
    s.close()
    wait_for(lambda: not any(f.endswith(".part") for f in inbox_files(inbox)), ".part deleted after a cut connection")
    check(inbox_files(inbox) == [], f"no file from refused uploads, no .part left: {inbox_files(inbox)}")
    refused += 15

    # ---- uploads (phone to computer)
    t0 = time.time()
    multi = rnd.randbytes(3 * R.CHUNK + R.CHUNK // 2 + 123)  # 4 chunks
    cases = [("empty.txt", b""), ("照片 2026-12 ✓.jpg", rnd.randbytes(70000)), ("multi-3.5MiB.bin", multi),
             ("../../evil.txt", b"traversal"), ("CON.txt", b"reserved"), ("dup.txt", b"first"), ("dup.txt", b"second")]
    for name, payload in cases:
        st, j = phone.upload(name, payload)
        check(st == 200 and j.get("done") == 1, f"upload {name!r}: {st} {j}")
    up_secs = time.time() - t0
    want = {"empty.txt": b"", "照片 2026-12 ✓.jpg": cases[1][1], "multi-3.5MiB.bin": multi, "evil.txt": b"traversal",
            "_CON.txt": b"reserved", "dup.txt": b"first", "dup (1).txt": b"second"}
    check(inbox_files(inbox) == sorted(want), f"inbox holds exactly {sorted(want)}: {inbox_files(inbox)}")
    for name, payload in want.items():
        got = open(os.path.join(inbox, name), "rb").read()
        check(hashlib.sha256(got).digest() == hashlib.sha256(payload).digest(), f"SHA-256 of {name!r}")
    check(not os.path.exists(os.path.join(tmp, "evil.txt")), "nothing written outside the inbox")
    s = host.state()
    oks = {f["name"]: f for f in s["in"] if f["st"] == "ok"}
    check(oks["multi-3.5MiB.bin"]["sha"] == hashlib.sha256(multi).hexdigest(), "console lists the SHA-256 of a received file")
    check("in" not in phone.state(), "the received-files list is for the console only")

    # ---- downloads (computer to phone)
    s = phone.state()
    out = {f["name"]: f for f in s["out"]}
    check(set(out) >= {"queued-4.5MiB.bin", "说明 v2.txt"}, f"queued files listed: {list(out)}")
    t0 = time.time()
    got, (sid1, _, _, _) = phone.download(out["queued-4.5MiB.bin"]["id"])
    dn_secs = time.time() - t0
    check(hashlib.sha256(got).digest() == hashlib.sha256(queued_data).digest(), "4.5 MiB download: SHA-256 equal (5 chunks)")
    got2, (sid2, salt2, body2, size2) = phone.download(out["说明 v2.txt"]["id"])
    check(got2 == "电脑发给手机的文件 ✓\n".encode() and sid2 != sid1, "second download: new stream id, content equal")
    bad = bytearray(body2)
    bad[10] ^= 1
    check(R.decrypt_stream(phone.keys["c2p"], R.DIR_C2P, salt2, sid2, bytes(bad), size2) is None, "a flipped downloaded byte fails")
    check(R.decrypt_stream(phone.keys["c2p"], R.DIR_C2P, salt2, sid2, body2[:-1], size2) is None, "a truncated download fails")
    # one-time direct link
    st, _, env = phone.req("POST", f"/api/dl/{out['queued-4.5MiB.bin']['id']}/ticket")
    tok = phone.open(R.KIND_TICKET, env).decode()
    check(st == 200 and len(tok) == 32, "direct download ticket")
    st, h, raw = phone.raw("GET", f"/d/{tok}/queued.bin")
    check(st == 200 and raw == queued_data and "attachment" in h["content-disposition"], "direct download content")
    check(phone.raw("GET", f"/d/{tok}/queued.bin")[0] == 403, "the ticket works once")
    check(phone.raw("GET", f"/d/{'0' * 32}/x")[0] == 403, "an unknown ticket: 403")
    # the console adds a file for the phone, then removes it
    payload = rnd.randbytes(R.CHUNK + 999)
    st, _, body = host.req("POST", "/api/host/add", payload, {"X-Beam-Name": "%E6%8B%96%E5%85%A5%20dropped.bin"})
    check(st == 200, "console upload to the outgoing list")
    added = json.loads(body)["id"]
    s = phone.state()
    names = {f["id"]: f["name"] for f in s["out"]}
    check(names.get(added) == "拖入 dropped.bin", "dropped file listed for the phone with its UTF-8 name")
    check(phone.download(added)[0] == payload, "dropped file downloads intact")
    check(host.req("POST", f"/api/host/del/{added}")[0] == 200 and added not in {f["id"] for f in phone.state()["out"]},
          "console removes a file from the list")
    check(phone.req("GET", f"/api/dl/{added}")[0] == 410, "removed file: 410")

    # ---- texts both ways
    s = phone.state()
    check(any(m["text"] == "preloaded 你好 👋" and m["from"] == "pc" for m in s["msgs"]), "--text message for the phone")
    text = "手机 → 电脑：验证码 428517 ✓ 👍 https://example.org/a?b=1&c=\"2\"\n第二行\ttab"
    st, _, _ = phone.req("POST", "/api/msg", phone.seal(R.KIND_TEXT, text.encode()))
    check(st == 200, "text from the phone")
    s = host.state()
    check(s["msgs"][-1]["text"] == text and s["msgs"][-1]["from"] == "phone", "text arrives intact (Chinese, emoji, quotes, tab)")
    reply = "电脑 → 手机 ✓ 🎉"
    check(host.req("POST", "/api/msg", host.seal(R.KIND_TEXT, reply.encode()))[0] == 200, "text from the console")
    last = phone.state()["msgs"][-1]
    check(last["text"] == reply and last["from"] == "pc", "console text arrives on the phone")
    check(phone.req("POST", "/api/msg", phone.seal(R.KIND_TEXT, b"\xff\xfe"))[0] == 400, "text that is not UTF-8: 400")
    st, _, _ = phone.req("POST", "/api/msg", R.msg_seal(phone.keys["msg"], R.DIR_C2P, R.KIND_TEXT, os.urandom(12), b"reflected"))
    check(st == 400, "a server-direction envelope sent back: 400")
    # long polling returns at once on a change
    ver = phone.state()["ver"]
    t1 = threading.Thread(target=lambda: (time.sleep(0.5), host.req("POST", "/api/msg", host.seal(R.KIND_TEXT, b"wake"))))
    poller = Client(b.port, b.K)
    t1.start()
    t0 = time.time()
    s = poller.state(ver, last["id"])
    t1.join()
    check(s["msgs"] and s["msgs"][-1]["text"] == "wake" and time.time() - t0 < 5, "long poll wakes on a new message")

    check_previews(b, phone, host, inbox)
    check_assets(b.port, wasm_path or os.path.join(ROOT, "build", "beam_crypto.wasm"))

    # ---- QR code served to the console (SVG)
    st, h, svg = host.req("GET", "/api/host/qr.svg?ip=127.0.0.1")
    check(st == 200 and h["content-type"] == "image/svg+xml", "QR SVG")
    check(qr_decode.decode(svg_matrix(svg.decode())).decode() == b.phone_url, "SVG QR code decodes to the phone URL")
    check(host.req("GET", "/api/host/qr.svg?ip=8.8.8.8")[0] == 400, "QR for an address that is not ours: 400")
    info = json.loads(host.req("GET", "/api/host/info")[2])
    check(os.path.samefile(info["inbox"], inbox) and info["port"] == b.port and info["mode"] == "aead", "console info")

    big_note = ""
    if big:
        size = os.path.getsize(big)
        bid = next(f["id"] for f in phone.state()["out"] if f["name"] == "big.bin")
        t0 = time.time()
        st, h, body = phone.req("GET", f"/api/dl/{bid}")
        secs = time.time() - t0
        sid, salt = int(h["x-beam-stream"]), bytes.fromhex(h["x-beam-salt"])
        check(st == 200 and len(body) == R.stream_bytes(size), "big download length")
        n = R.chunk_count(size)
        first = R.chunk_open(phone.keys["c2p"], R.DIR_C2P, salt, sid, 0, n == 1, body[4:4 + R.CHUNK + 16])
        lastf = body[-(R.CHUNK + 20):]
        lastp = R.chunk_open(phone.keys["c2p"], R.DIR_C2P, salt, sid, n - 1, True, lastf[4:])
        raw = open(big, "rb").read()
        check(first == raw[:R.CHUNK] and lastp == raw[-R.CHUNK:], "big download: first and last chunks authenticate")
        big_note = f", {big_mib} MiB AEAD download in {secs:.1f} s ({size / secs / 1048576:.0f} MiB/s on loopback)"

    peak = None if SANITIZED else b.peak_memory()  # ASan's shadow memory is not beam's
    mem_note = f", peak memory {peak / 1048576:.1f} MiB" if peak else ""
    if peak:
        check(peak < 64 * 1048576, f"peak memory {peak} bytes stays bounded")

    # ---- stop from the console: everything wiped, the console's temporary files deleted
    st, _, body = phone.req("POST", "/api/up", phone.seal(R.KIND_UPLOAD, struct.pack("<Q", 5000) + os.urandom(4) + b"left.bin"))
    check(st == 200 and any(f.endswith(".part") for f in inbox_files(inbox)), "an unfinished upload has a .part file")
    check(host.req("POST", "/api/host/stop")[0] == 200, "stop from the console")
    code, log = b.wait()
    check(code == 0, f"beam exits 0 after stop (got {code})")
    check("stopped: keys and messages wiped, 1 unfinished .part file(s) and 0 console upload(s) deleted" in log,
          "stop log: keys wiped, .part deleted")
    check(not any(f.endswith(".part") for f in inbox_files(inbox)), "no .part file after stop")
    check("refused" in log and "recv  multi-3.5MiB.bin" in log and "sent  queued-4.5MiB.bin" in log, "terminal log lines")
    print(f"e2e: live server: {refused} refusal checks ({remote}); uploads 0 B / 70 KB / 3.5 MiB (4 chunks) / traversal / "
          f"reserved / duplicate names in {up_secs:.1f} s; 4.5 MiB download (5 chunks) in {dn_secs:.1f} s; one-time direct "
          f"link; console drop; texts both ways; terminal and SVG QR codes decode{big_note}{mem_note}")

    check_out_sync(exe, tmp)
    check_msg_delete(exe, tmp)
    check_text_privacy(exe, tmp)
    check_in_delete(exe, tmp)
    check_inbox_gone(exe, tmp)
    check_terminals(exe, tmp)

    # ---- Ctrl+C (SIGINT / CTRL_BREAK): .part deleted, clean exit
    b2 = Beam(exe, ["--bind", "127.0.0.1", "-o", inbox], tmp)
    p2 = Client(b2.port, b2.K)
    st, _, _ = p2.req("POST", "/api/up", p2.seal(R.KIND_UPLOAD, struct.pack("<Q", 9) + os.urandom(4) + b"x.bin"))
    check(st == 200 and any(f.endswith(".part") for f in inbox_files(inbox)), "second server: .part present")
    p2.close()
    try:
        b2.p.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
        sent = True
    except OSError:  # Windows without a console to share (some CI runners)
        sent = False
    if sent:
        code, log = b2.wait()
        check(code == 0 and "1 unfinished .part file(s)" in log and not any(f.endswith(".part") for f in inbox_files(inbox)),
              f"Ctrl+C: exit 0, .part deleted (exit {code})")
        print("e2e: Ctrl+C / CTRL_BREAK: clean exit, keys wiped, unfinished .part deleted")
    else:
        Client(b2.port, b2.K, H=b2.H).req("POST", "/api/host/stop")
        code, log = b2.wait()
        check(code == 0 and not any(f.endswith(".part") for f in inbox_files(inbox)), "stop: .part deleted")
        print("e2e: no console to send CTRL_BREAK to: stopped from the console instead, .part deleted")

    # ---- plain mode: the badge, and transfers without AEAD
    b3 = Beam(exe, ["--bind", "127.0.0.1", "--plain", "--ascii", "-o", inbox], tmp)
    check(any("PLAIN LAN mode" in ln for ln in b3.lines), "terminal states plain mode")
    rows = [ln[2:] for ln in b3.lines if len(ln) >= 2 + 2 * 21 and ln.startswith("  ") and set(ln[2:]) <= {" ", "#"}]
    asc = [[1 if r[2 * i:2 * i + 2] == "##" else 0 for i in range(len(r) // 2)] for r in rows]
    size = len(asc[0]) - 4
    check(len(asc) == size + 4 and qr_decode.decode([r[2:2 + size] for r in asc[2:2 + size]]).decode() == b3.phone_url,
          "--ascii QR code decodes to the phone URL")
    p3 = Client(b3.port, b3.K)
    check(p3.mode == "plain", "hello reports plain mode")
    check(p3.raw("GET", "/api/state?v=0&m=0")[0] == 401, "plain mode still requires authentication")
    st, j = p3.upload("plain.bin", b"plain payload")
    check(st == 200 and open(os.path.join(inbox, "plain.bin"), "rb").read() == b"plain payload", "plain upload")
    h3 = Client(b3.port, b3.K, H=b3.H)
    h3.req("POST", "/api/host/stop")
    b3.wait()
    shutil.rmtree(tmp, ignore_errors=True)
    print("e2e: --plain: authenticated, unencrypted transfers; --ascii QR code decodes")


def find_js(choice):
    for c in ([choice] if choice else ["bun", "node"]):
        p = shutil.which(c)
        if p:
            return p
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli")
    ap.add_argument("--kat")
    ap.add_argument("--wasm")
    ap.add_argument("--gunzip", help="test/gunzip_check.c, built")
    ap.add_argument("--js")
    ap.add_argument("--require-js", action="store_true")
    ap.add_argument("--big-mib", type=int, default=0, help="also download a file of this many MiB (memory check)")
    ap.add_argument("--sanitized", action="store_true", help="the programs were built with sanitizers (no memory bound)")
    a = ap.parse_args()
    global SANITIZED
    SANITIZED = a.sanitized
    for k in ("cli", "kat", "wasm", "gunzip"):
        if getattr(a, k):
            setattr(a, k, os.path.abspath(getattr(a, k)))
    check_reference()
    if a.kat:
        check_kat(a.kat)
        check_qr(a.kat)
    if a.wasm:
        check_wasm(a.wasm, find_js(a.js), a.require_js)
    if a.gunzip:
        check_gunzip(a.gunzip)
    if a.cli:
        check_server(a.cli, a.big_mib, a.wasm)
    print(f"e2e: PASS ({checks} checks)")


if __name__ == "__main__":
    main()
