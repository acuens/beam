# beam protocol, version 1

This is the wire format between a beam hub (the `beam` program on a computer) and
its clients: the web page it serves to phones, the same page as the computer's
console, and any future native client (a Phase 2 Android share target is meant to
reuse it unchanged). The reference implementations are `src/core/beam_crypto.c`,
`src/net/server.c`, `web/app.js` and, independently, `test/beam_ref.py`.

All integers are little-endian unless stated otherwise. `||` is concatenation.

## 1. Session keys

At start the hub draws, from the operating system's CSPRNG (`getrandom(2)` with a
`/dev/urandom` fallback, `arc4random_buf`, `BCryptGenRandom`):

- `K`, 32 bytes: the session master key;
- `H`, 16 bytes: the console token, for calls that only the computer itself may make.

Both live only in memory and are wiped on exit. They reach clients only in the
fragment of a URL, which browsers never send over the network (RFC 3986, section 3.5):

```
phone:    http://<lan-ip>:<port>/#k=<base64url(K)>
console:  http://127.0.0.1:<port>/#k=<base64url(K)>&host=<base64url(H)>
```

base64url is RFC 4648 section 5 without padding. The phone URL is shown as a QR
code; the console URL is printed in the terminal and opened in the default browser
when beam starts at a desktop terminal or from a double-click (always with `--open`,
never with `--no-open`, over SSH, in CI or with the output redirected).

Four keys are derived with HKDF-SHA256 (RFC 5869). `K` is 32 uniformly random bytes,
so it is used directly as the pseudorandom key of HKDF-Expand:

```
k_auth = HKDF-Expand(K, "acuens-beam-v1|auth", 32)   request authentication
k_p2c  = HKDF-Expand(K, "acuens-beam-v1|p2c", 32)    file chunks, client to computer
k_c2p  = HKDF-Expand(K, "acuens-beam-v1|c2p", 32)    file chunks, computer to client
k_msg  = HKDF-Expand(K, "acuens-beam-v1|msg", 32)    texts and metadata, both ways
```

## 2. Request authentication

Every request under `/api/` except `GET /api/hello` carries:

```
X-Beam-Nonce: <t>-<r>
X-Beam-Auth:  base64url(HMAC-SHA256(k_auth, method || "\n" || target || "\n" || nonce))
```

- `t`: the hub's clock in milliseconds, 1 to 15 decimal digits. Clients learn the
  hub's clock from `GET /api/hello` (`{"v":1,"now":<ms>,"mode":"aead"|"plain","chunk":1048576}`)
  and keep the offset to their own clock.
- `r`: 16 lower-case hex digits (64 random bits).
- `target`: the request target exactly as on the request line, path and query.
- The tag is the full 32 bytes (43 base64url characters).

The hub checks the tag first (constant-time comparison), then that `t` is within
90 seconds of its clock, then that the pair `(t, r)` was not accepted before (a cache
of 16,384 entries, each kept for twice the window). Answers:

| Status | Body | Meaning |
| --- | --- | --- |
| 401 | `{"err":"auth"}` | no or wrong tag (also: wrong key) |
| 401 | `{"err":"clock"}` | valid tag, `t` outside the window: fetch `/api/hello` and retry |
| 401 | `{"err":"replay"}` | valid tag, nonce already used |
| 503 | `{"err":"busy"}` | replay cache full of live entries |

### Console calls

Paths under `/api/host/` additionally require all of:

- the TCP peer is `127.0.0.1`;
- the `Host` header is `127.0.0.1:<port>` or `localhost:<port>` (no DNS rebinding);
- `X-Beam-Host: base64url(H)`.

A request that carries `X-Beam-Host` and fails any of these is refused with
`403 {"err":"host"}`, whatever its path. Messages sent with a valid console token
are marked as coming from the computer.

## 3. Message envelopes

Texts, upload metadata, the state document and download tickets travel in envelopes
sealed with ChaCha20-Poly1305 (RFC 8439, section 2.8) under `k_msg`:

```
envelope = nonce[12] || ciphertext || tag[16]       (28 bytes of overhead)
aad      = u8(dir) || u8(kind)
```

The sender draws the 12-byte nonce at random for each envelope (the hub from its
CSPRNG, the page from `crypto.getRandomValues`).

| `dir` | |
| --- | --- |
| 1 | client to computer (`P2C`) |
| 2 | computer to client (`C2P`) |

| `kind` | content |
| --- | --- |
| 1 | a text message, UTF-8 |
| 2 | upload metadata: `u64(size) || salt[4] || file name (UTF-8)` |
| 3 | the state document, JSON |
| 4 | a direct-download token, 32 hex digits |

`dir` stops reflection (an envelope from the hub sent back to it is refused), `kind`
stops an envelope of one purpose being used for another.

In `--plain` mode the envelope is the payload itself; `/api/hello` and the state
document say `"mode":"plain"`. Requests are still authenticated as in section 2.

## 4. Chunked AEAD streams (files)

A file of `size` bytes is cut into chunks of 1 MiB (1,048,576 bytes); the last one may
be shorter, and an empty file is one empty chunk, so a file has
`n = max(1, ceil(size / 1 MiB))` chunks. Chunk `i` is sealed with ChaCha20-Poly1305:

```
key   = k_p2c (dir 1) or k_c2p (dir 2)
nonce = salt[4] || u32(stream) || u32(i)
aad   = u8(dir) || u32(stream) || u32(i) || u8(i == n - 1)
frame = u32(plain_len) || ciphertext[plain_len] || tag[16]
```

- `stream` is assigned by the hub, never reused in a session for a direction: uploads
  get `1, 2, 3...` in direction 1, downloads get `1, 2, 3...` in direction 2 (a new
  stream for every download, even of the same file). With the stream id in the nonce,
  a nonce never repeats under a key; the random `salt` (chosen by the sender) adds
  margin.
- The AAD binds each chunk to its direction, stream, position and finality: a chunk
  moved, removed, replayed into another stream, sent back the other way, or a stream
  cut short (an earlier chunk presented as the last) fails authentication.
- The whole stream of a file is `size + 20 n` bytes.

Memory stays bounded: each side holds one chunk (about 1 MiB) at a time.

## 5. Endpoints

| Method and path | Auth | Request body | Answer |
| --- | --- | --- | --- |
| `GET /`, `/theme.js`, `/app.js`, `/style.css`, `/icon.svg`, `/beam_crypto.wasm` | none | | the embedded page (CSP header on `/`), stored gzip -9 compressed: with an `Accept-Encoding` that accepts `gzip` (a `gzip` member whose `q` is not 0) sent as is with `Content-Encoding: gzip`, otherwise inflated by the server; `Vary: Accept-Encoding` either way |
| `GET /api/hello` | none | | clock and mode, see section 2 |
| `GET /api/state?v=<ver>&m=<msg>` | yes | | envelope kind 3 (long poll) |
| `POST /api/msg` | yes | envelope kind 1 (at most 1 MiB of text) | `{"id":N}` |
| `POST /api/msg/<id>/del` | yes | | deletes that message for everyone, phone or console alike (see "Deleting"): `{"ok":1}`; 404 `{"err":"gone"}` if there is no such message (deleted already, perhaps from the other side); 400 `{"err":"bad"}` if `<id>` is not a positive decimal integer |
| `POST /api/up` | yes | envelope kind 2 | `{"stream":S,"chunks":n}`; 507 `{"err":"inbox"}` if the inbox is gone and cannot be made again (a regular file has its name) |
| `POST /api/up/<S>/<i>` | yes | frame of chunk `i` | `{"ok":1}`, last one `{"ok":1,"done":1}` |
| `POST /api/up/<S>/cancel` | yes | | `{"ok":1}` |
| `GET /api/dl/<id>` | yes | | the framed stream (section 4) |
| `POST /api/dl/<id>/ticket` | yes | | envelope kind 4 |
| `GET /d/<token>/<name>` | token | | the file, unencrypted, `Content-Disposition: attachment` |
| `GET /api/host/info` | console | | addresses, port, inbox, mode (JSON) |
| `GET /api/host/qr.svg?ip=<a.b.c.d>` | console | | the phone URL for that address as an SVG QR code |
| `GET /api/host/in/<id>` | console | | a received file (upload complete, still a regular file of the received size in the inbox; else 404 `{"err":"file"}` for no such completed file, 410 `{"err":"gone"}` when it is no longer there, the entry then leaving the list at once, 410 `{"err":"changed"}` for another size), inline with its type for images `.png .jpg .jpeg .webp .gif .bmp .avif .ico`, video `.mp4 .m4v .webm .mov .ogv`, audio `.mp3 .m4a .wav .ogg .flac .aac`, `.pdf`, and as `text/plain; charset=utf-8` for `.txt .md .log .json .csv .yml .yaml .toml .ini .conf .c .h .py .js .ts .css .sh`; anything else (SVG, HTML, XHTML, XML, executables, archives...) as `application/octet-stream` with `Content-Disposition: attachment` |
| `POST /api/host/in/<id>/reveal` | console | | selects that received file in the file manager (Windows `explorer.exe /select,`, macOS `open -R`, Linux: its folder); never opens or runs the file; no path from the client; 404 / 410 as above, 500 `{"err":"open"}` if the file manager cannot be started |
| `POST /api/host/in/<id>/del` | console | | deletes that received file from the inbox and the list (see "Deleting"): `{"ok":1}`, or `{"ok":1,"missing":1}` when only the entry went; 409 `{"err":"busy"}` while it is being received, 409 `{"err":"changed"}` for a file changed on disk since, 404 `{"err":"gone"}` for no such entry, 500 `{"err":"io"}` if the file could not be deleted |
| `POST /api/host/inbox/open` | console | | shows the inbox folder in the file manager (Windows `explore`, `open`, `xdg-open`), made again first if it was deleted; no path is taken from the client; 500 `{"err":"inbox"}` if it cannot be made again, 500 `{"err":"open"}` if the file manager fails |
| `POST /api/host/add` | console | the file; `X-Beam-Name: <percent-encoded name>` | `{"id":N}` |
| `POST /api/host/del/<id>` | console | | `{"ok":1}` |
| `POST /api/host/clip/send` | console | | the computer's clipboard text becomes a message |
| `POST /api/host/clip/set/<msg>` | console | | that message goes to the computer's clipboard |
| `POST /api/host/stop` | console | | `{"ok":1}`, then the hub stops |

Errors are JSON `{"err":"<word>"}` with a 4xx or 5xx status. Bodies use
`Content-Length`; chunked transfer coding is refused (501).

### State document

```json
{"ver":12,"now":1765500000000,"mode":"aead",
 "out":[{"id":1,"name":"photo.jpg","size":2345678}],
 "msgs":[{"id":5,"from":"phone","t":1765500000000,"text":"..."}],
 "more":0,
 "msg_ids":[2,5],
 "in":[{"id":3,"name":"clip.mp4","size":9000000,"got":9000000,"t":1765500000000,"st":"ok","sha":"<sha-256 hex>"}]}
```

- `ver` changes whenever anything changes. The hub answers at once when `v` differs
  from `ver` or a message newer than `m` exists; otherwise it waits up to 25 seconds.
- `msgs` holds the messages newer than `m` (at most 50 are kept, in memory only).
  `more: 1` means there are further messages: ask again with the new `m`.
- `msg_ids` lists the ids of every message the hub still keeps, oldest first (50 at
  most). A client drops the messages it shows that are not in it (deleted), then adds
  the new ones from `msgs`. Message ids only grow and are never reused, even when the
  newest message is deleted, so `m` stays valid.
- `in` (files received, with progress and SHA-256) is sent to the console only.

### Upload

1. `POST /api/up` with the metadata envelope. The hub sanitizes the name, makes the
   inbox again if it was deleted (see "Received files on disk"), creates
   `.beam.<random>.<S>.part` in it and answers the stream id `S` and chunk count.
2. `POST /api/up/S/i` for `i = 0 .. n-1`, in order, one at a time. A chunk out of
   order gets 409; a wrong length, a wrong tag or a cut connection deletes the
   `.part` file and ends the stream (400 or nothing).
3. After the last chunk the `.part` file is renamed to the sanitized name, never
   replacing a file: `name (1).ext`, `name (2).ext`... A stream idle for 60 seconds is
   deleted. At most 32 uploads run at once. If the inbox is deleted while a file is
   being received, the chunk that cannot be written or the final rename gets 507
   `{"err":"write"}` or `{"err":"rename"}`; the stream is failed, its handle closed and
   its `.part` removed; the next upload makes the inbox again.

File names are reduced to their last path component and made valid UTF-8 without
control, bidirectional-override or `< > : " / \ | ? *` characters; no leading dot, no
trailing dot or space, Windows device names (`CON`, `NUL`, `COM1`...) prefixed with
`_`, at most 200 bytes with the extension kept, `unnamed` if nothing is left.

### Download

`GET /api/dl/<id>` answers headers `X-Beam-Stream`, `X-Beam-Salt` (8 hex digits) and
`X-Beam-Size`, then the framed stream. The client opens each frame as it arrives and
refuses the file if any frame fails, if a frame is missing or if anything follows
the last one.

For files too large to hold in a phone browser's memory (the page uses this above
128 MB, or when asked), `POST /api/dl/<id>/ticket` returns a 128-bit token in an
envelope, and `GET /d/<token>/<name>` streams the file unencrypted to the browser's
download manager. A token is valid for 10 minutes and is used up by one complete
download. The page says plainly that this path is not encrypted.

A file leaves the outgoing list when the console removes it, or, for a file named on
the command line, within a second of being deleted on disk (the hub checks every
second; a changed size is updated too). Either way its tickets are revoked and `ver`
changes, so a waiting long poll answers at once. Clients bound each long poll by a
deadline a little above 25 s (the page uses 32 s) and ask with `v=0` when they come
back to the foreground, regain focus or the network, so that a phone that slept never
keeps showing a stale list.

### Deleting

`POST /api/msg/<id>/del` (any authenticated client: the phone or the console) wipes the
message's text in the hub's memory (`beam_wipe`), frees it and removes it from the list;
`ver` changes, so waiting long polls answer at once, and every client drops it on the
next state document (`msg_ids`). No confirmation is asked: a message is easy to send
again. The hub's terminal output never holds any of a message, so nothing of it is left
there either: `text #<id> from phone (<N> bytes)` or `from console` when it arrives (`N` in
UTF-8 bytes), `text #<id> deleted from phone` or `from console` when it goes.

`POST /api/host/in/<id>/del` (console only) acts on the hub's own record: the path is the
inbox the hub started with and the name it saved the file under; nothing but the id comes
from the client. Under the hub's lock (no upload can finish into that name meanwhile):

| The entry | What happens | Answer |
| --- | --- | --- |
| being received | nothing | 409 `{"err":"busy"}` |
| failed (its `.part` already deleted) | removed from the list | `{"ok":1}` |
| completed, nothing at its path any more (`ENOENT`, `ENOTDIR`, `ERROR_FILE_NOT_FOUND`, `ERROR_PATH_NOT_FOUND`) | removed from the list | `{"ok":1,"missing":1}` |
| completed, its path is now a symbolic link, a junction or another reparse point, a folder or a device (POSIX `lstat`, Windows `GetFileAttributesExW`: links are never followed) | removed from the list; **nothing on disk is deleted**, neither the link nor what it points to | `{"ok":1,"missing":1}` |
| completed, a regular file of another size than it was received with (changed by hand) | **kept**, on disk and in the list | 409 `{"err":"changed"}` |
| completed, a regular file of the received size | deleted (`unlink` / `DeleteFileW`, which remove a link itself and never its target, should one appear in the instant between), then removed from the list | `{"ok":1}`, or 500 `{"err":"io"}` if the system refuses |

### Received files on disk

Once a second (with the check of the outgoing list) the hub looks at every completed
received file, links not followed. One that is gone (deleted, moved, or the whole inbox
deleted) or is no longer a regular file (a link or a folder in its place) leaves the list
and `ver` changes, so the console's waiting long poll gets the new list within a second.
Files being received are never looked at; failed entries stay until removed. The hub logs
one line per change it sees, however many files went. A `GET /api/host/in/<id>` or
`POST .../reveal` that finds the file gone before that answers 410 `{"err":"gone"}` and
removes the entry in the same call; the page then asks for a fresh state at once and
closes a preview of that file.

When the inbox itself is gone, the next `POST /api/up` and `POST /api/host/inbox/open`
make it again, with its missing parent folders (`plat_ensure_dir`: POSIX `mkdir` mode
0755 per level, Windows `CreateDirectoryW` per level after the drive or `\\server\share`
root; another process creating a level at the same time is fine). Only the inbox the hub
started with is ever made this way, and if anything at its path, or at one of its
parents, is not a folder (say a text file named like it), nothing is created or changed:
the upload gets 507 `{"err":"inbox"}`, Open folder 500 `{"err":"inbox"}`, and that file
stays as it is.

## 6. Limits

| | |
| --- | --- |
| connections | 16 at once (more get 503), 30 s idle timeout, 16 KiB of headers |
| texts | 1 MiB each, the last 50 kept in memory |
| uploads | 32 at once, 60 s without data ends one |
| outgoing files | 256 |
| tickets | 64, 10 minutes each |
| clock window | 90 s, replay cache 16,384 nonces |

## 7. What this protects, and what it does not

It protects against people on the same network who use the service without the key
(every request is signed and used once) and against passive sniffing (contents, file
names and texts are encrypted end to end; the key never crosses the network).

It does not protect against an active attacker on the local network: the page itself
is served over plain `http://`, so whoever can modify that traffic can replace the
script that holds the key. A native client that brings its own code (Phase 2) does
not have this limit for its own traffic. Nor does it protect a computer or phone that
is already compromised.
