# Changelog

All notable user-facing changes to this project are documented here. The wire protocol
of [docs/PROTOCOL.md](docs/PROTOCOL.md) and `beam_crypto.wasm` are unchanged since v1.0.0:
any page and client of v1.0.x works with v1.1.0.

## v1.1.0

- **No white flash in dark mode**: a small synchronous `theme.js` (served by beam, under
  200 bytes gzip'd, no inline script: the Content Security Policy is as strict as before)
  sets the saved or `?theme=` theme and freezes transitions before the first paint, as on
  acuens.dev; the root element is painted in the theme's page colour and declares its
  `color-scheme`; the page lifts the freeze two frames after its first render. The
  `#k=...&host=...` fragment is never touched.
- **Pages**: texts, files for the phone, received files and transfers show 10 entries a
  page, newest first (files for the phone in the order they were queued), with a page bar
  (`← Prev`, `Page X / Y · N items`, `Next →`) only past 10. A long poll with news keeps
  the page you are on; a page emptied by deletions steps back. Thumbnails are fetched
  for the page shown only, and at most 40 kept. "Clear done" removes finished, cancelled
  and failed transfers.
- **Deleting texts**: `POST /api/msg/<id>/del`, from the phone or the console. The text is
  wiped in beam's memory; every client drops it through the new `msg_ids` of the state
  document; ids are never reused.
- **Deleting received files** (console only): `POST /api/host/in/<id>/del`. "Delete" asks
  once ("Delete?") for a saved file. beam deletes only the file it saved, still of the
  received size: a file changed by hand since is kept (409), a link or folder in its
  place is never followed or deleted (only the entry goes), a file being received cannot
  be deleted (409). An open preview of a deleted file closes.
- **Files deleted on disk**: received files deleted, moved or replaced by hand leave the
  console's list within a second (checked with links not followed), and a preview or
  "Show in folder" that finds one gone drops it at once (410). When the whole inbox folder
  is deleted, the list empties, and the next upload or "Open folder" makes it again with
  its parents, never over a regular file of the same name (507 / 500 instead). An upload
  cut short by it fails cleanly with a JSON error.
- **Windows**: no `wchar_t` in the Win32 code (`WCHAR`); sockets made and accepted with
  `WSASocketW` and `WSAAccept` (what `socket` and `accept` did); `-fanalyzer` clean.
- **CI and releases**: Linux and Windows by default, Windows with GCC and with Clang and
  the lld of the same release; macOS only with `include_macos` (false by default), in a
  job of its own that never blocks, and a release without it when it was not asked for or
  failed. The build provenance attestation is guarded by `!github.event.repository.private`
  too.
- **Build and tests**: `SANITIZE=1 ./build.sh test` (Linux, macOS) runs the unit tests and
  the end-to-end test on builds with ASan, UBSan and LSan; `-fno-unroll-loops` keeps a
  Clang build's program near GCC's size. New tests for every item above: `test/test_core.c`
  (`plat_ensure_dir`, `plat_file_kind`, `beam_wipe`), `test/e2e_test.py` (deletion, files
  and the inbox deleted on disk, an upload cut short), `test/browser_check.mjs` (the theme
  from the first frame, pages, deletion in the page), `test/audit.py` (`theme.js`, the
  workflows).

## v1.0.1

- The console opens in the browser by itself when beam starts at a desktop terminal
  (Windows Terminal, Command Prompt, PowerShell, MSYS2 and Git Bash, the macOS Terminal, a
  Linux terminal with a display), not over SSH, in CI or with the output redirected;
  `--no-open` keeps it closed.
- MSYS2 and Cygwin terminals on Windows are recognized: colours and the QR code as in
  any terminal.
- The QR code in the terminal has a quiet zone of 2 modules on every side (the bottom one
  was 3).

## v1.0.0

- First release: files and texts both ways between a computer and a phone on the same
  network, end-to-end encrypted with ChaCha20-Poly1305 by a 0-import WebAssembly module,
  one C99 program with the web page inside, no app on the phone, no cloud.
