# beam

English · [中文](README_CN.md)

Files and texts between your computer and your phone, over the local network only.
No cloud drive, no mail to yourself, no account, no app on the phone: run `beam` on
the computer, scan the QR code with the phone's camera, and both sides can send
files, photos, videos, texts and links to each other. Android, iPhone and iPad work
the same, in the browser they already have.

- **One file, no dependencies.** `beam` is a single C99 program (about 160 KB on
  Windows and Linux, limit 200 KB) that links only the system libraries. Its
  cryptography, QR code encoder, HTTP/1.1 server, network interface detection, gzip
  decoder and web page are all in this repository; there is no third-party code in
  it. The page is stored gzip compressed and sent that way to browsers (all of them
  accept gzip); other clients get it inflated.
- **End-to-end encrypted, without certificates.** Files, file names and texts are
  sealed with ChaCha20-Poly1305 (RFC 8439) by `beam_crypto.wasm`, a 10 KB
  WebAssembly module built from the same C sources, with **0 imports**. The key is
  in the QR code only and never crosses the network (details below).
- **Large files, little memory.** Files go in 1 MiB authenticated chunks: a 4 GB
  video needs about 2 MiB on the computer, and the phone sends straight from the file.
- **Nothing kept.** Messages live in memory only; on exit (Ctrl+C, or "Stop" in the
  console) the keys and messages are wiped and unfinished files deleted.

## Use

```text
usage: beam [OPTIONS] [FILE ...]

Examples:
  beam                          start two-way hub (prints QR; opens the console in the browser)
  beam photo.jpg archive.zip    queue files for the phone to download + stay open for uploads
  beam -o ~/Downloads/inbox     save incoming files into a specific directory
  beam -t "https://..."         pre-load a text/link message for the phone
  beam --open                   explicitly open the desktop console in the default browser
  beam --no-open                start without opening the browser
  beam -p 8080 --bind 192.168.1.23
  beam --plain                  disable AEAD payload encryption (LAN plaintext stream)
  beam --ascii                  ASCII-only QR in terminal
  beam --selftest               run built-in crypto, QR, and sanitizer known-answer tests
  beam --version / -h, --help
```

Other options: `-c`/`--clip` sends the computer's clipboard text to the phone at
start; `--no-encrypt` is the same as `--plain`.

1. Run `beam` in a terminal. It prints a QR code, the phone URL, the console URL and
   where received files go (the current directory, or `-o DIR`).
2. Put the phone on the same network as the computer (or the computer on the phone's
   hotspot) and scan the QR code. The page opens in the phone's browser.
3. On the phone: send files with "Photos & videos" (the system photo picker, several at
   once), "Any file" (the file manager: PDF, ZIP, documents...) or "Take photo" (the
   camera); type or paste texts; download what the computer offers. In the terminal,
   beam logs each transfer with its speed. Texts are never shown there, only their number,
   side and size: `text #1 from phone (12 bytes)`.

**The console** opens in the default browser at `http://127.0.0.1:<port>/` when beam
starts at a desktop terminal (Windows Terminal, Command Prompt, PowerShell, MSYS2 and
Git Bash, the macOS Terminal, a Linux terminal with `DISPLAY` or `WAYLAND_DISPLAY`) or
from a double-click on Windows. It stays closed when the output goes to a file or a
pipe, over SSH (`SSH_CONNECTION`, `SSH_TTY`), in CI (`CI`) and with `--no-open`;
`--open` opens it in every case (of the two, the last one given counts). It shows a
large QR code, every
address of the computer (click one to switch the QR code; real Wi-Fi and Ethernet
come first, VirtualBox, WSL, Docker, VPN and other virtual adapters last), the
inbox path with an "Open folder" button, files received from the phone with their
SHA-256 (images with a thumbnail; images, video, audio, PDF and plain text viewable in
the page; every file with "Show in folder", which selects it in Explorer or Finder),
the text stream with
"send this computer's clipboard" and "copy to this computer's clipboard", a drop
zone for files to offer to the phone, and a button that stops beam safely. Started
by a double-click, beam saves into `Downloads\beam` (or `beam-inbox` next to the
program) and says so.

**Lists and deletion.** Every list that grows (texts, files for the phone, files
received, transfers) shows 10 entries a page, newest first (files for the phone in the
order they were queued), with a page bar only past 10; a new text or file does not move
you off the page you are reading, and a page emptied by deletions steps back. "Clear done"
removes finished transfers. Either side can delete any text ("Delete", for both sides at
once: the text is wiped from beam's memory). The console can delete a received file: the
first press asks ("Delete?"), the second deletes it from the inbox, unless it was changed
on disk since (another size: kept) or is now a link or a folder (never followed: only the
list entry goes). Files deleted by hand, or the whole inbox folder, leave the list within
a second (an open preview closes); the next upload or "Open folder" makes the inbox again,
but never over a regular file of the same name. The page starts in the theme you chose
(as on acuens.dev: dark from the first frame, no white flash).

The first time, Windows Defender Firewall asks whether `beam.exe` may accept
connections: allow it on private networks, or the phone cannot connect. On macOS the
binary is not notarized: verify it (below), then `xattr -d com.apple.quarantine beam`.

## How it works

```
computer: beam                                  phone: browser, nothing installed
  K (32 bytes), H (16 bytes) from the OS CSPRNG
  QR code: http://192.168.1.23:52817/#k=<K> ───── camera ────► page + beam_crypto.wasm
                                                                 K stays in the #fragment
  HKDF-SHA256(K) → k_auth, k_p2c, k_c2p, k_msg                  same derivation in WASM
  every request: HMAC-SHA256(k_auth, method, target, nonce)  ◄── signed, used once
  files: 1 MiB chunks, ChaCha20-Poly1305 (k_p2c / k_c2p)     ◄─► sealed and opened in WASM
  texts, file names, state: ChaCha20-Poly1305 (k_msg)        ◄─►
```

**Why a WebAssembly module.** A page loaded from `http://192.168.x.x` is not a
secure context, so browsers withhold `crypto.subtle`; a self-signed HTTPS
certificate would greet every scan with a full-page warning. WebAssembly, however,
runs on plain `http://`. So the same pure C99 core (`src/core/beam_crypto.c`: SHA-256,
HMAC-SHA256, HKDF-SHA256, ChaCha20, Poly1305, ChaCha20-Poly1305, no libc, no
allocation) is compiled twice: into the native program and into `beam_crypto.wasm`
(freestanding wasm32, WebAssembly 1.0 instructions only, 12 exports, a fixed memory
that cannot grow, no custom sections), which the program embeds and serves.

**The key travels by camera.** The key `K` is in the URL fragment (`#k=...`), which
browsers never send in requests (RFC 3986). Someone sniffing the Wi-Fi sees the QR
code's URL without it. The console URL also carries `H`, a token that only works
from `127.0.0.1`, for the calls that only the computer itself may make (stop, read
or write the clipboard, list addresses).

**Chunked AEAD.** Chunk `i` of a file uses the nonce `salt || u32(stream) || u32(i)`
and authenticates `direction || stream || i || is_last`, so a chunk that is changed,
moved, dropped, replayed or reflected, or a stream cut short, fails. A received file
is written to `.beam.<id>.part` and renamed only after its last chunk is
authenticated, never over an existing file (`photo (1).jpg`); a failed or
interrupted transfer deletes the `.part` file. File names are reduced to a safe
single name (no `../`, no `CON` or `NUL`, valid UTF-8, at most 200 bytes).

**Downloads to the phone** are decrypted chunk by chunk in the WASM module and saved
from memory. A phone browser cannot hold several hundred MB that way, so files over
128 MB (or any file, when ticked) use a **direct stream** instead: a one-time link
whose contents are **not encrypted**. The page says so next to the switch.

The full wire format, for other clients: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## What it protects, and what it does not

It protects against:

- people on the same network finding and using the service: every request is signed
  with a key derived from `K` and accepted once (a 90-second window and a replay
  cache), so scanning the port, replaying traffic or guessing gets `401`/`403`;
- passive sniffing on the same Wi-Fi: file contents, file names, texts and clipboard
  contents are encrypted end to end;
- the cloud: there is no server, no account, no outside request (the page loads
  nothing from other sites; its Content Security Policy forbids it), and nothing is
  kept after beam stops.

It does **not** protect against:

- **an active attacker on the local network** (man in the middle). The page itself
  reaches the phone over plain `http://`; someone who can modify that traffic can
  replace the page's script and with it read the key. This is the price of "scan
  and use, no app, no certificate warning". For sensitive content, put the computer
  on the phone's own hotspot, or use beam only on a private network you trust;
- a computer or phone that is already compromised;
- `--plain` mode and direct downloads, which are not encrypted by design (requests
  are still authenticated). The page and the terminal state the mode plainly.

## Verify a release

Releases are built by GitHub Actions from the public tag
(`.github/workflows/release.yml`), never on a personal machine, and carry GitHub's
build provenance attestation (SLSA). Each release has `SHA256SUMS.txt` and
`acuens-release.json`.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify beam-v1.0.0-linux-x86_64 --repo acuens/beam
chmod +x beam-v1.0.0-linux-x86_64 && ./beam-v1.0.0-linux-x86_64 --selftest
```

Replace `v1.0.0` with the release you downloaded. The Linux binary needs glibc 2.34
or newer; the Windows binary is not code-signed and imports only system DLLs; a macOS
binary, in the releases that include one (it is built only when asked for), runs on
macOS 12 or newer (Apple silicon). Changes between releases: [CHANGELOG.md](CHANGELOG.md).

## Build from source

Requirements: clang with the wasm32 target and lld (`wasm-ld`) for the WASM module;
a C99 compiler for the program (MinGW-w64 gcc on Windows); Python 3.8+; Bun or
Node.js to run the WASM module in tests; optionally Chrome for the browser test.

```sh
./build.sh wasm      # build/beam_crypto.wasm, then build/web_assets.inc (web/ packed gzip -9 by tools/pack_web.py)
./build.sh cli       # build/beam (build/beam.exe on Windows), the page and the WASM module inside
./build.sh test      # C unit tests, then test/e2e_test.py
./build.sh audit     # hard gates: WASM, program, web page, privacy
./build.sh           # all four
./build.sh browser   # headless Chrome against a real beam (test/browser_check.mjs)
SANITIZE=1 ./build.sh test   # Linux, macOS: the same tests on builds with ASan, UBSan and LSan
```

Generated files stay in `build/`; nothing generated is committed. CI
(`.github/workflows/ci.yml`, started by hand) builds, tests and audits on Linux and on
Windows (with GCC and with Clang and its own lld); macOS only when asked for
(`-f include_macos=true`), never blocking.

`./build.sh test` runs:

- `test/test_core.c`: the FIPS 180-4, RFC 4231, RFC 5869 and RFC 8439 vectors
  (2.3.2, 2.4.2, 2.5.2, 2.6.2, 2.8.2, A.3 #1), plus Poly1305 carry cases checked
  against the Python reference; tampering with chunked streams (a flipped
  bit of ciphertext, tag or AAD, swapped chunks, a stream cut short, the other
  direction, the other key: all refused); file name edge cases (`../etc/passwd`,
  `..\a\b`, `CON.txt`, empty names, long UTF-8, control and bidi characters,
  overlong UTF-8, numbering); QR structure and a pinned matrix; the self-test;
  `beam_wipe`; and, on real folders, `plat_ensure_dir` (several missing levels, again on
  an existing folder, refused over a regular file of the same name, which stays as it
  is, and never through a dangling link) and `plat_file_kind` (links not followed).
- `test/e2e_test.py` (Python standard library only), with an independent Python
  implementation of the protocol (`test/beam_ref.py`) and an independent QR decoder
  (`test/qr_decode.py`):
  - the native core and `beam_crypto.wasm` (run in Bun or Node.js by
    `test/wasm_check.mjs`: 0 imports, allow-listed exports, a memory that cannot grow)
    produce the same bytes as the Python reference;
  - QR codes for URLs of every length from 1 to 271 bytes (versions 1 to 10) decode;
  - a real `beam` on the loopback interface, driven as a phone and as the console:
    requests without auth, with a wrong key, replayed, stale, or for the console from
    another address are refused; forged tags and cut connections leave no file and no
    `.part`; `../` names land inside the inbox; duplicate names are numbered; an empty
    file, a UTF-8 name and a 3.5 MiB file (4 chunks) upload, and a 4.5 MiB file
    (5 chunks) downloads, with equal SHA-256; texts go both ways; the QR codes in the
    terminal and in the console's SVG decode to the phone URL; Ctrl+C and "Stop" wipe
    the keys and delete unfinished files;
  - deletion: texts deleted from either side (401 without the key, 404 a second time,
    400 for a bad id), `msg_ids` updated, a waiting long poll answering at once, ids
    still growing; received files deleted by the console only (403 for a phone), 409
    while receiving or when changed on disk, a link or folder in their place left
    untouched;
  - canary texts (ASCII, Chinese, emoji) sent from both sides, refused, deleted, preloaded
    with `--text` or joined to an option by mistake are nowhere in all of stdout and stderr,
    where each text is a line with its number, side and size; the API gives them in full
    until they are deleted;
  - files deleted by hand leave the list within 2 s (a preview right after answers 410
    and drops them at once); the whole inbox deleted: the list empties, the next upload
    makes it again (on Linux and macOS "Open folder" too); a regular file in its place
    makes uploads fail cleanly and stays byte for byte; an upload cut by its deletion
    fails with a JSON error and the next one works;
  - on a terminal (a pseudo-terminal; on Windows a pipe named like an MSYS2
    terminal's) the QR code is drawn in colour, square, with 2 light modules on every
    side; with a fake browser opener on Linux and macOS, beam opens the console by
    itself at a terminal, and not with `--no-open`, `CI`, `SSH_CONNECTION`, `SSH_TTY`,
    a pipe, or (Linux) without `DISPLAY` and `WAYLAND_DISPLAY`;
  - the embedded page: with `Accept-Encoding: gzip` the gzip bytes, without it (or with
    `q=0`) the same files inflated by the server, equal to `web/` byte for byte;
  - `src/net/gunzip.c` (through `test/gunzip_check.c`) against about 1,900 vectors:
    zlib output at several levels and with every strategy, every optional header
    field, every truncation, random bit flips and hand-made invalid streams, with
    buffers of exactly the right size.
- `./build.sh browser`: headless Chrome loads the console and, under a LAN-like
  host name (not a secure context, no `crypto.subtle`), the phone page at 390 px;
  real encrypted uploads, downloads and texts; a saved dark theme from the first frame
  (`data-theme`, the root's `#0b0d0e`, `no-anim`, then transitions back); pages of 10
  for texts, files for the phone, received files and transfers, kept across long polls,
  stepping back when emptied, thumbnails fetched page by page; deletion in the page, a
  file deleted on disk leaving the list, an open preview of it closing; every text shown
  in full in the pages and none in the terminal; 0 console errors, 0 failed or outside
  requests; the CSP blocks an injected inline script.

`./build.sh audit` fails on: a WASM module of 14,336 bytes or more, with imports, other
exports, custom sections or a growable memory; a program of 204,800 bytes or more,
linking anything but the system libraries (`libc.so.6`; `libSystem.B.dylib`; system
DLLs, no MinGW runtime DLL), without its hardening (PIE, RELRO, BIND_NOW,
non-executable stack, stack protector; ASLR and DEP on Windows), or failing
`--selftest`; a page with a CSP other than the required one, inline code, outside
resources, colours and fonts other than acuens.github.io's, or a `theme.js` that is not
the synchronous acuens.dev theme script under 200 bytes gzip'd; workflows that start by
themselves, block on macOS or install Clang on Windows without its lld; personal directory
paths, access tokens, private keys or e-mail addresses (other than GitHub noreply)
in any file, git object or commit, or a commit by another identity.

## Layout

```
src/core/    beam.h, beam_crypto.c (primitives, keys, chunks, envelopes), beam_qr.c, beam_name.c, beam_selftest.c
src/net/     plat.h, plat_posix.c, plat_win.c (sockets, interfaces, files, clipboard), server.c, server.h,
             gunzip.c, gunzip.h (inflates the embedded page for clients without gzip)
src/cli.c    the program; src/wasm_api.c: the WASM module's exports
web/         index.html, style.css, theme.js, app.js, icon.svg (embedded into the program)
tools/       pack_web.py
test/        test_core.c, gunzip_check.c, e2e_test.py, beam_ref.py, qr_decode.py, wasm_check.mjs, browser_check.mjs,
             audit.py
docs/        PROTOCOL.md
```

## License

MIT, © Acuens. See [LICENSE](LICENSE).
