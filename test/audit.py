#!/usr/bin/env python3
"""Static audit gates of acuens/beam (./build.sh audit). Standard library only.

    audit.py --wasm build/beam_crypto.wasm   size, sections, imports, exports, memory
    audit.py --web web                       CSP, no inline code, no outside resources, theme.js, type and colours
    audit.py --workflows .github/workflows   started by hand, pinned actions, Linux + Windows, macOS optional
    audit.py --privacy .                     personal paths, tokens, keys and e-mail addresses in files, git
                                             objects and commits; commit identity; file modes
"""
import argparse
import gzip
import os
import re
import subprocess
import sys

WASM_MAX = 14336
WASM_EXPORTS = {"memory", "beam_wasm_io", "beam_wasm_io_cap", "beam_wasm_key", "beam_wasm_init", "beam_wasm_auth",
                "beam_wasm_seal_chunk", "beam_wasm_open_chunk", "beam_wasm_seal_msg", "beam_wasm_open_msg",
                "beam_wasm_wipe", "beam_wasm_selftest"}
CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; "
       "media-src blob:; frame-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none';")
COLORS = {
    "light": {"--bg": "#faf8f4", "--page-bg": "#f1ede5", "--fg": "#181715", "--accent": "#a84c12"},
    "dark": {"--bg": "#111315", "--page-bg": "#0b0d0e", "--fg": "#f0eee8", "--accent": "#d68a50"},
}
checks = 0


def check(cond, msg):
    global checks
    checks += 1
    if not cond:
        print(f"audit: FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------- WASM

def leb(b, p):
    v = s = 0
    while True:
        c = b[p]
        p += 1
        v |= (c & 0x7F) << s
        s += 7
        if not c & 0x80:
            return v, p


def audit_wasm(path):
    b = open(path, "rb").read()
    check(len(b) < WASM_MAX, f"{path}: {len(b)} bytes, limit {WASM_MAX}")
    check(b[:8] == b"\0asm\1\0\0\0", "WASM magic and version 1")
    p, ids, exports, mem = 8, [], set(), None
    while p < len(b):
        sid = b[p]
        size, p = leb(b, p + 1)
        body = b[p:p + size]
        ids.append(sid)
        if sid == 7:  # exports
            n, q = leb(body, 0)
            for _ in range(n):
                ln, q = leb(body, q)
                exports.add(body[q:q + ln].decode())
                q += ln + 1
                _, q = leb(body, q)
        if sid == 5:  # memory: flags, initial, maximum
            n, q = leb(body, 0)
            check(n == 1, "one memory")
            flags, q = leb(body, q)
            initial, q = leb(body, q)
            maximum, q = leb(body, q) if flags & 1 else (None, q)
            mem = (initial, maximum)
        p += size
    check(p == len(b), "sections end with the file")
    check(0 not in ids, "no custom sections")
    check(2 not in ids, "no import section (0 imports)")
    check(exports == WASM_EXPORTS, f"exports {sorted(exports)}")
    check(mem is not None and mem[1] == mem[0], f"memory cannot grow (initial = maximum): {mem}")
    print(f"audit wasm: {len(b)} bytes (< {WASM_MAX}), 0 imports, 0 custom sections, {len(exports)} allow-listed exports, "
          f"fixed memory of {mem[0]} pages")


# ---------------------------------------------------------------- web

def css_block(css, selector):
    m = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    check(m is not None, f"style.css: no {selector} block")
    return dict(re.findall(r"(--[a-z-]+)\s*:\s*([^;]+);", m.group(1)))


def audit_web(d):
    names = ("index.html", "style.css", "theme.js", "app.js", "icon.svg")
    text = {}
    for n in names:
        with open(os.path.join(d, n), encoding="utf-8") as f:
            text[n] = f.read()
        check("\r" not in text[n], f"{n}: LF line endings")
    html, css, js, theme = text["index.html"], text["style.css"], text["app.js"], text["theme.js"]
    # every file of web/ is served (tools/pack_web.py ASSETS), and nothing else is
    pack = open(os.path.join(os.path.dirname(os.path.abspath(d)), "tools", "pack_web.py"), encoding="utf-8").read()
    served = set(re.findall(r'\("/[^"]*", "web/([^"]+)", "', pack))
    check(served == set(names), f"pack_web.py serves exactly web/{sorted(names)}: {sorted(served)}")
    check('("/theme.js", "web/theme.js", "text/javascript; charset=utf-8")' in pack, "/theme.js served as text/javascript")

    m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', html)
    check(m is not None and m.group(1) == CSP, "index.html: the CSP is exactly the required policy")
    # the HTTP header sent by the server is the same policy
    root = os.path.dirname(os.path.abspath(d))
    server_c = open(os.path.join(root, "src", "net", "server.c"), encoding="utf-8").read()
    sm = re.search(r"static const char CSP\[\] = ((?:\s*\"[^\"]*\")+);", server_c)
    check(sm is not None and "".join(re.findall(r"\"([^\"]*)\"", sm.group(1))) == CSP, "server.c: the CSP header equals the page's")
    # the program's own version is the newest entry of the change log
    vm = re.search(r'^#define BEAM_VERSION "(\d+\.\d+\.\d+)"', open(os.path.join(root, "src", "net", "server.h"), encoding="utf-8").read(), re.M)
    newest = re.search(r"^## v(\S+)$", open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8").read(), re.M)
    check(vm and newest and vm.group(1) == newest.group(1),
          f"BEAM_VERSION in server.h is the first version in CHANGELOG.md: {vm and vm.group(1)} / {newest and newest.group(1)}")
    # phones: the system photo picker, any file, the camera
    for want in ('id="file-media" accept="image/*,video/*" multiple', 'id="file-any" multiple',
                 'id="file-cam" accept="image/*" capture="environment"'):
        check(want in html, f"index.html: phone picker <input {want}>")
    check(html.index("Content-Security-Policy") < min(html.index("<link"), html.index("<script")), "CSP before any resource")
    for bad in ("unsafe-inline", "'unsafe-eval'", "unsafe-hashes", "strict-dynamic"):
        check(bad not in html, f"index.html contains {bad}")
    scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, re.S)
    for attrs, body in scripts:
        check(not body.strip(), "no inline <script>")
    check([a.strip() for a, _ in scripts] == ['src="theme.js"', 'src="app.js" defer'] and len(re.findall(r"<script\b", html)) == 2,
          f"two scripts: theme.js (synchronous: no defer, no async) then app.js (defer): {scripts}")
    head = html[:html.index("</head>")]
    check(head.index('<link rel="stylesheet" href="style.css">') < head.index('<script src="theme.js"></script>') <
          head.index('<script src="app.js" defer></script>'), "theme.js right after the stylesheet, before app.js, in <head>")
    # theme.js: acuens.dev's theme script (?theme= first, then localStorage acuens_card_theme,
    # anything but "dark" is light; data-theme and no-anim set before the first paint, nothing
    # on an error), written in one line so that it stays under 200 bytes gzip'd. Its own
    # block scope (let inside try): no global names that app.js could collide with.
    want_theme = ("try{let t=new URLSearchParams(location.search).get('theme')||localStorage.getItem('acuens_card_theme'),"
                  "d=document.documentElement;d.setAttribute('data-theme',t==='dark'?t:'light');"
                  "d.classList.add('no-anim')}catch(_){}\n")
    check(theme == want_theme, "theme.js is the acuens.dev theme script, in one line")
    theme_gz = len(gzip.compress(theme.encode(), compresslevel=9, mtime=0))
    check(theme_gz < 200, f"theme.js gzip -9: {theme_gz} bytes, under 200")
    check("requestAnimationFrame(() => requestAnimationFrame(() => document.documentElement.classList.remove('no-anim')));" in js,
          "app.js lifts no-anim two frames after its first render")
    check("location.hash =" not in js and "history." not in js and "location.replace" not in js and "location.assign" not in js,
          "app.js never rewrites the URL: the #k=...&host=... fragment stays as it was opened")
    check(re.search(r"<[^>]*\son[a-z]+\s*=", html, re.I) is None, "no on* event attributes")
    check(re.search(r"<[^>]*\sstyle\s*=", html, re.I) is None and "<style" not in html, "no inline style")
    check(re.search(r"\beval\s*\(|new Function|innerHTML|outerHTML|insertAdjacentHTML|document\.write", js) is None,
          "app.js: no eval and no HTML injection")
    check(re.search(r"setAttribute\(\s*['\"](style|on[a-z]+)", js) is None, "app.js: no style or handler attributes")
    for n, t in text.items():
        check("javascript:" not in t.lower(), f"{n}: no javascript: URL")

    # outside references: only <a href="https://github.com/acuens/..."> and the SVG namespace
    links = set(re.findall(r'<a\b[^>]*\shref="(https://[^"]+)"', html))
    check(all(u.startswith("https://github.com/acuens/") for u in links), f"links {links}")
    for n, t in text.items():
        for m in re.finditer(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s\"'()<>`]*", t):
            url = m.group(0)
            ok = (n == "index.html" and url in links) or url == "http://www.w3.org/2000/svg"
            check(ok, f"{n}: outside reference {url}")
    check(not re.search(r"""(src|href)\s*=\s*["']//|url\(\s*["']?(https?:)?//""", html + css), "no protocol-relative or remote url()")
    check(re.search(r"@import", css) is None, "style.css: no @import")
    check("url(" not in css, "style.css: no url() resources (fonts come from local() only)")
    check(re.search(r"\bfetch\(\s*['\"`](?!/api/|beam_crypto\.wasm)", js) is None, "app.js: fetch only /api/ and the WASM")
    for ref in re.findall(r'\s(?:src|href)="([^"#:]+)"', html):
        check(ref in ("style.css", "theme.js", "app.js", "icon.svg"), f"index.html references {ref}")

    # type and colours, as on acuens.github.io; the root painted in the theme's page colour
    check(re.search(r"\nhtml\s*\{\s*font-synthesis:\s*none;\s*background:\s*var\(--page-bg\);\s*color-scheme:\s*light;\s*\}", css)
          is not None, "html { font-synthesis: none; background: var(--page-bg); color-scheme: light; }")
    check(re.search(r'\nhtml\[data-theme="dark"\]\s*\{\s*color-scheme:\s*dark;\s*\}', css) is not None,
          'html[data-theme="dark"] { color-scheme: dark; }')
    check(re.search(r"\nhtml\.no-anim,\s*html\.no-anim \*\s*\{\s*transition:\s*none !important;\s*\}", css) is not None,
          "html.no-anim, html.no-anim * { transition: none !important; }")
    check(re.search(r"button,\s*input,\s*select,\s*textarea\s*\{\s*font-family:\s*inherit;\s*\}", css) is not None,
          "form controls inherit the font")
    check("local('LXGW WenKai GB Screen')" in css and "local('霞鹜文楷 GB 屏幕阅读版')" in css, "WenKai from local() only")
    body = re.search(r"\nbody\s*\{([^}]*)\}", css)
    check(body is not None and re.search(r"font-family:\s*'WenKaiLocal'", body.group(1)) is not None,
          "body font starts with WenKaiLocal (installed LXGW WenKai on desktops)")
    check(re.search(r"font-family:[^;]*\bsystem-ui\b", body.group(1)) is not None, "body font falls back to system-ui")
    check(not re.search(r"PingFang|Hiragino|Microsoft YaHei", body.group(1)), "no platform font named before system-ui")
    touch = re.search(r"@media \(hover: none\) and \(pointer: coarse\)\s*\{\s*body\s*\{\s*"
                      r"font-family:\s*system-ui, -apple-system, sans-serif;\s*\}\s*\}", css)
    check(touch is not None, "phones and tablets follow the device's system font")
    # .mono is for technical fields only (badge, URLs, paths, digests, addresses), never for
    # translated status lines or times
    check("'item-meta mono" not in js and "el('span', 'mono', new Date" not in js and "'pill mono" not in js,
          "status lines, message times and address pills are not .mono")
    check(re.search(r"\.mono\s*\{[^}]*font-family:\s*'WenKaiMonoLocal'[^}]*ui-monospace[^}]*tabular-nums", css, re.S) is not None,
          ".mono: WenKaiMonoLocal, ui-monospace, tabular-nums")
    for theme, sel in (("light", ':root, [data-theme="light"]'), ("dark", '[data-theme="dark"]')):
        got = css_block(css, sel)
        for k, v in COLORS[theme].items():
            check(got.get(k) == v, f"{theme} {k} = {got.get(k)}, want {v}")
    for key in ("acuens_card_lang", "acuens_card_theme"):
        check(js.count(key) >= 2, f"app.js reads and writes localStorage {key}")
    check("overflow-wrap: anywhere" in css and "overflow-x: hidden" in css, "long URLs and names wrap on phones")
    check('name="viewport" content="width=device-width, initial-scale=1' in html, "mobile viewport")
    # both languages carry the same keys
    zh = set(re.findall(r"^\s{4}(\w+):", js[js.index("zh: {"):js.index("en: {")], re.M))
    en = set(re.findall(r"^\s{4}(\w+):", js[js.index("en: {"):js.index("// ---- session")], re.M))
    check(zh == en and len(zh) > 40, f"zh and en strings: {sorted(zh ^ en)}")
    check({"secProtects", "secLimits", "plainBanner", "directLabel"} <= zh, "security notes in both languages")
    check('data-t="secProtects"' in html and 'data-t="secLimits"' in html, "the page shows both security notes")
    print(f"audit web: exact CSP, 0 inline script/style/handlers, 0 outside resources, theme.js synchronous before "
          f"app.js ({theme_gz} bytes gzip'd), WenKai via local() only, "
          f"acuens.github.io colours (light and dark), localStorage keys, {len(zh)} strings in zh and en ({checks} checks)")


# ---------------------------------------------------------------- privacy

# Generic leak patterns only. No person, account, repository or machine is named in this
# repository, in any form; lists of such names belong to the auditor, outside it. Each
# pattern is written so that its own source text does not match it.
LEAKS = [
    ("a Windows or MSYS user directory", re.compile(rb"\b[a-z]:[/\\]+(?:users|home)[/\\]", re.I)),
    ("an MSYS drive path to a user directory", re.compile(rb"/[a-z]/(?:users|home)/", re.I)),
    ("a Unix home directory", re.compile(rb"/(?:home|users)/[a-z0-9._-]+/", re.I)),
    ("a GitHub token", re.compile(rb"github_pat_[A-Za-z0-9_]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("a private key", re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_OK = re.compile(rb"[0-9]+\+[a-z0-9-]+@users\.noreply\.github\.com|noreply@github\.com")


def leaks(data):
    found = [what for what, rx in LEAKS if rx.search(data)]
    for m in EMAIL.finditer(data):
        if not EMAIL_OK.fullmatch(m.group(0)):
            found.append("an e-mail address other than a GitHub noreply address")
            break
    return found


def audit_privacy(root, identity_required=True):
    identity = "Acuens <367625276+acuens@users.noreply.github.com>"
    web_flow = "GitHub <noreply@github.com>"
    out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         capture_output=True, check=True).stdout
    files = sorted(set(p for p in out.decode().split("\0") if p and os.path.isfile(os.path.join(root, p))))
    check(files, "git lists the files")
    for f in files:
        found = leaks(open(os.path.join(root, f), "rb").read()) + leaks(f.encode())
        check(not found, f"{f} contains {', '.join(found)}")
    # every object in the repository (all commits, trees and blobs ever stored), not only the current tree
    raw = subprocess.run(["git", "-C", root, "cat-file", "--batch-all-objects", "--batch"], capture_output=True).stdout
    nobj, p = 0, 0
    while p < len(raw):
        nl = raw.index(b"\n", p)
        sha, kind, size = raw[p:nl].split()
        body = raw[nl + 1:nl + 1 + int(size)]
        p = nl + 1 + int(size) + 1
        nobj += 1
        found = leaks(body)
        check(not found, f"git object {sha[:12].decode()} ({kind.decode()}) contains {', '.join(found)}")
    commits = 0
    log = subprocess.run(["git", "-C", root, "log", "--all", "--format=%an <%ae>%x00%cn <%ce>%x00%B%x01"],
                         capture_output=True, text=True, encoding="utf-8")
    if log.returncode == 0:
        for entry in filter(None, (e.strip() for e in log.stdout.split("\x01"))):
            author, committer, body = entry.split("\x00", 2)
            commits += 1
            if identity_required:
                check(author == identity and committer in (identity, web_flow), f"commit identity {author} / {committer}")
            found = leaks(body.encode())
            check(not found, f"a commit message contains {', '.join(found)}")
    modes = subprocess.run(["git", "-C", root, "ls-files", "-s"], capture_output=True, text=True).stdout
    for line in modes.splitlines():
        mode, _, _, path = line.split(None, 3)
        if path in ("build.sh", "tools/pack_web.py", "test/e2e_test.py", "test/audit.py"):
            check(mode == "100755", f"{path} is executable in git (mode {mode})")
        elif path.endswith((".c", ".h", ".js", ".mjs", ".css", ".html", ".svg", ".md", ".yml")):
            check(mode == "100644", f"{path} is not executable in git (mode {mode})")
    print(f"audit privacy: {len(files)} files, {nobj} git objects and {commits} commits: 0 personal directory paths, "
          f"tokens, private keys or non-noreply e-mail addresses" +
          (f"; every commit by {identity}" if commits and identity_required else ""))


# ---------------------------------------------------------------- workflows

def audit_workflows(d):
    ci = open(os.path.join(d, "ci.yml"), encoding="utf-8").read()
    rel = open(os.path.join(d, "release.yml"), encoding="utf-8").read()
    for name, y in (("ci.yml", ci), ("release.yml", rel)):
        on = re.search(r"^on:\n((?:[ \t].*\n|\n)*?)^\S", y, re.M)
        check(on is not None, f"{name}: an on: block")
        triggers = re.findall(r"^  (\w[\w-]*):", on.group(1), re.M)
        check(triggers == ["workflow_dispatch"], f"{name}: started only by hand, triggers {triggers}")
        for bad in ("push:", "pull_request", "pull_request_target", "schedule:", "workflow_run", "release:"):
            check(re.search(r"^\s*" + re.escape(bad), y, re.M) is None, f"{name}: {bad}")
        uses = re.findall(r"uses:\s*(\S+)", y)
        check(uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), f"{name}: actions pinned to a commit: {uses}")
        for m in re.finditer(r"retention-days:\s*(\d+)", y):
            check(m.group(1) == "1", f"{name}: retention-days {m.group(1)}")
        check("persist-credentials: false" in y, f"{name}: checkout without persisted credentials")
    check(re.search(r"^permissions:\n  contents: read", ci, re.M) is not None, "ci.yml: contents: read")
    check(re.search(r"^permissions: \{\}", rel, re.M) is not None, "release.yml: no default permissions")
    for os_ in ("ubuntu-24.04", "macos-26", "windows-latest"):
        check(os_ in ci and os_ in rel, f"runner {os_}")

    def jobs(y):
        """name -> body of each job under jobs:"""
        body = y.split("\njobs:\n", 1)[1]
        parts = re.split(r"^  ([\w-]+):\n", body, flags=re.M)
        return dict(zip(parts[1::2], parts[2::2]))

    # Linux and Windows by default; macOS only when asked for (include_macos, false by
    # default), in a job of its own that may fail without blocking anything
    for name, y in (("ci.yml", ci), ("release.yml", rel)):
        check(re.search(r"\n      include_macos:\n(?:        .*\n)*?        type: boolean\n        default: false\n", y) is not None,
              f"{name}: input include_macos, boolean, false by default")
        check("all_platforms" not in y, f"{name}: no all_platforms input")
        js = jobs(y)
        mac = [n for n, b in js.items() if "macos-26" in b]
        check(len(mac) == 1 and "if: ${{ inputs.include_macos }}" in js[mac[0]] and "continue-on-error: true" in js[mac[0]],
              f"{name}: macos-26 only in one job, run if include_macos, continue-on-error: {mac}")
        check(all("continue-on-error" not in b for n, b in js.items() if n not in mac), f"{name}: no other job may fail")
        check(all("macos" not in b for n, b in js.items() if n not in mac and n != "publish"),
              f"{name}: no default job builds for macOS")
        win = [n for n, b in js.items() if "windows-latest" in b]
        check(len(win) == 1 and "if:" not in js[win[0]].split("steps:")[0], f"{name}: Windows runs by default: {win}")
        # SCAR-048: clang on Windows always with the lld of the same release
        wb = js[win[0]]
        check("mingw-w64-ucrt-x86_64-clang" in wb and '[ -x /c/msys64/ucrt64/bin/ld.lld.exe ] || pkgs="$pkgs mingw-w64-ucrt-x86_64-lld"' in wb,
              f"{name}: Windows installs clang with mingw-w64-ucrt-x86_64-lld")
    cj = jobs(ci)
    check("CC: clang" in cj["windows"] and cj["windows"].count("./build.sh audit cli") == 2,
          "ci.yml: Windows builds, tests and audits with GCC and with Clang")
    check('[ "$cv" = "$lv" ]' in cj["windows"], "ci.yml: clang and ld.lld of the same major version")
    check(re.search(r"dry_run:\n(?:.*\n)*?\s+default: true", rel) is not None, "release.yml: dry_run defaults to true")
    check(r"^v[0-9]+\.[0-9]+\.[0-9]+$" in rel, "release.yml: the tag is checked")
    rj = jobs(rel)
    pub = rj.get("publish", "")
    check("needs: [build-wasm, build-cli, build-macos]" in pub and "contents: write" in pub, "a separate publish job")
    check("if: ${{ !cancelled() && needs.build-wasm.result == 'success' && needs.build-cli.result == 'success' }}" in pub,
          "publish runs after build-wasm and build-cli succeed, with or without macOS")
    check(rel.count("contents: write") == 1, "only publish may write")
    check("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2" in pub, "SLSA attestation pinned to v4.2.2")
    att = pub[pub.index("Build provenance attestation"):pub.index("actions/attest-build-provenance@")]
    check("if: ${{ !inputs.dry_run && !github.event.repository.private }}" in att,
          "attestation (Rekor) guarded by !inputs.dry_run && !github.event.repository.private alone")
    for f in ("beam-$TAG-linux-x86_64", "beam-$TAG-macos-arm64", "beam-$TAG-windows-x86_64.exe", "SHA256SUMS.txt", "acuens-release.json"):
        check(f in pub, f"release asset {f}")
    check('if [ -f "beam-$TAG-macos-arm64" ]; then' in pub, "the macOS program is released only when it was built")
    for k in ('"name"', '"version"', '"tag"', '"commit"', '"license"', '"homepage"', '"repository"', '"artifacts"'):
        check(k in pub, f"acuens-release.json field {k}")
    print("audit workflows: ci.yml and release.yml start only by hand (workflow_dispatch), actions pinned to commits, "
          "Linux and Windows by default (Windows with GCC and Clang + lld of the same release), macos-26 only with "
          "include_macos and never blocking, artifacts kept 1 day, separate publish job with SLSA attestation "
          "(public repositories) and acuens-release.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wasm")
    ap.add_argument("--web")
    ap.add_argument("--workflows")
    ap.add_argument("--privacy")
    ap.add_argument("--any-author", action="store_true")
    a = ap.parse_args()
    if a.wasm:
        audit_wasm(a.wasm)
    if a.web:
        audit_web(a.web)
    if a.workflows:
        audit_workflows(a.workflows)
    if a.privacy:
        audit_privacy(a.privacy, not a.any_author)


if __name__ == "__main__":
    main()
