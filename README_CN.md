# beam

[English](README.md) · 中文

在自己的电脑和手机之间传文件、传文字，只走局域网。不用网盘，不用给自己发邮件，不用注册
账号，手机上也不用装 App：在电脑上运行 `beam`，用手机相机扫一下二维码，两边就能互相发
文件、照片、视频、文字和链接。Android、iPhone、iPad 都一样，用的就是手机自带的浏览器。

- **一个文件，零依赖。** `beam` 是单个 C99 程序（Windows 与 Linux 上约 160 KB，上限 200 KB），
  只链接系统库。加密原语、二维码编码器、HTTP/1.1 服务器、网卡探测、gzip 解码器和网页，全部在
  本仓库里从零写成，不含任何第三方代码。网页以 gzip 压缩的形式内嵌，浏览器（都支持 gzip）
  直接收到压缩数据；不支持 gzip 的客户端收到的是程序当场解压的原文。
- **端到端加密，不用证书。** 文件内容、文件名和文字都由 `beam_crypto.wasm` 用
  ChaCha20-Poly1305（RFC 8439）加密。这个约 10 KB 的 WebAssembly 模块由同一份 C 源码编译，
  **0 个导入**。密钥只在二维码里，从不经过网络（原理见下文）。
- **大文件，小内存。** 文件按 1 MiB 分块认证加密：传 4 GB 的视频，电脑端也只用约 2 MiB
  内存，手机端直接从文件里逐块读取。
- **不留痕迹。** 消息只在内存里；退出时（Ctrl+C，或控制台里的「安全停止服务」）抹除密钥
  和消息，删除没传完的文件。

## 用法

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

其他选项：`-c`/`--clip` 在启动时把电脑剪贴板里的文字发给手机；`--no-encrypt` 等同于
`--plain`。

1. 在终端运行 `beam`。它会打印二维码、手机地址、控制台地址，以及收到的文件存到哪里（当前
   目录，或 `-o DIR` 指定的目录）。
2. 让手机和电脑连同一个网络（或者让电脑连手机热点），扫二维码，手机浏览器里就打开了页面。
3. 在手机上：用「照片 / 视频」（系统相册，可多选）、「其他文件」（文件管理器：PDF、ZIP、文档等）
   或「拍照」把文件发给电脑；输入或粘贴文字；下载电脑这边放出来的文件。终端里会逐条记录
   每次传输和速度。文字的内容绝不会显示在终端里，只记录序号、来源和字节数：
   `text #1 from phone (12 bytes)`。

**控制台**：在桌面终端里启动（Windows Terminal、命令提示符、PowerShell、MSYS2 和 Git Bash、
macOS 终端、设置了 `DISPLAY` 或 `WAYLAND_DISPLAY` 的 Linux 终端），或在 Windows 上双击运行时，
beam 会用默认浏览器打开本机控制台 `http://127.0.0.1:<端口>/`。输出写到文件或管道、通过 SSH
登录（`SSH_CONNECTION`、`SSH_TTY`）、在 CI 里（`CI`）或加了 `--no-open` 时不打开；`--open`
则无论如何都打开（两个都给时以后一个为准）。控制台上有大号二维码；本机所有局域网地址（点一下就切换二维码；
真实的 Wi-Fi 和有线网卡排在前面，VirtualBox、WSL、Docker、VPN 等虚拟网卡排在后面）；收件
目录及「打开文件夹」按钮；从手机收到的文件及其 SHA-256（图片带缩略图；图片、视频、音频、PDF
和纯文本可直接在页面里查看；每个文件都有「打开位置」，在资源管理器或访达里选中它）；文字消息流，带「读取电脑剪贴板发给手机」和「写入电脑
剪贴板」；可以把文件拖进来发给手机的区域；以及「安全停止服务」按钮。双击启动时，文件默认
存到 `Downloads\beam`（或程序旁边的 `beam-inbox`），并显示完整路径。

**列表与删除。** 会越来越长的列表（文字、等待手机下载的文件、来自手机的文件、传输记录）每页
10 条，最新的在前（等待下载的文件按加入顺序），超过 10 条才出现分页条；来了新文字或新文件也不会
把你从正在看的那页踢走，删光一页后自动回到前一页。「清除已完成」清掉结束了的传输记录。两边都能
删除任何一条文字（「删除」，两边同时消失，文字从 beam 内存中抹除）。控制台可以删除收到的文件：
第一次点只是询问（「确认删除？」），再点一次才从收件文件夹删掉；如果文件收到后在磁盘上被改过
（大小不同）就保留不删，如果它已变成链接或文件夹，也绝不顺着链接去删，只移除列表项。手动删掉的
文件、甚至整个收件文件夹被删，都会在 1 秒内从列表消失（正在预览的会自动关闭）；下次上传或点
「打开文件夹」时自动重建收件文件夹，但绝不覆盖同名的普通文件。页面按你选的主题启动（与
acuens.dev 相同：深色从第一帧就是深色，不闪白）。

第一次运行时，Windows Defender 防火墙会询问是否允许 `beam.exe` 接受连接：请允许「专用网络」，
否则手机连不上。macOS 版没有做公证：先按下文校验，再执行
`xattr -d com.apple.quarantine beam`。

## 工作原理

```
电脑：beam                                         手机：浏览器，什么都不用装
  K（32 字节）、H（16 字节）来自系统 CSPRNG
  二维码：http://192.168.1.23:52817/#k=<K> ───── 相机 ────► 页面 + beam_crypto.wasm
                                                              K 只留在 #片段 里
  HKDF-SHA256(K) → k_auth、k_p2c、k_c2p、k_msg               WASM 里做同样的派生
  每个请求：HMAC-SHA256(k_auth, 方法, 路径, nonce)          ◄── 签名，且只能用一次
  文件：1 MiB 分块，ChaCha20-Poly1305（k_p2c / k_c2p）     ◄─► 在 WASM 里加密、解密
  文字、文件名、状态：ChaCha20-Poly1305（k_msg）            ◄─►
```

**为什么要一个 WebAssembly 模块。** 从 `http://192.168.x.x` 打开的页面不是「安全上下文」，
浏览器不给它用 `crypto.subtle`；改用自签名 HTTPS 证书，每次扫码都会先弹一整页红色警告。
但 WebAssembly 在普通 `http://` 下照样能跑。所以同一份纯 C99 核心
（`src/core/beam_crypto.c`：SHA-256、HMAC-SHA256、HKDF-SHA256、ChaCha20、Poly1305、
ChaCha20-Poly1305，不用 libc、不做动态内存分配）编译两次：一次编进原生程序，一次编成
`beam_crypto.wasm`（独立的 wasm32 模块，只用 WebAssembly 1.0 指令，12 个导出，固定内存
不可增长，没有自定义段），由程序内嵌并提供给手机。

**密钥靠相机传递。** 密钥 `K` 放在网址的片段（`#k=...`）里，浏览器发请求时从不发送片段
（RFC 3986）。在同一 Wi-Fi 上抓包的人，看到的网址里没有它。控制台地址还带一个 `H`，它只在
`127.0.0.1` 上有效，用于只有电脑自己才能做的操作（停止服务、读写剪贴板、列出网卡地址）。

**分块 AEAD。** 文件的第 `i` 块用 nonce `salt || u32(stream) || u32(i)`，并认证
`方向 || stream || i || 是否最后一块`。所以任何一块被改动、挪位、删掉、重放、反射回去，或者
整条流被截短，都会认证失败。收到的文件先写入 `.beam.<id>.part`，最后一块认证通过后才改名为
正式文件名，且绝不覆盖已有文件（自动编号为 `photo (1).jpg`）；传输失败或中断时立即删除
`.part` 文件。文件名会被净化成一个安全的单独名字（去掉 `../`，避开 `CON`、`NUL` 等保留名，
保证是合法 UTF-8，最长 200 字节）。

**电脑发给手机的文件**在 WASM 模块里逐块解密，然后从内存保存。手机浏览器装不下几百 MB 这样
处理的数据，所以超过 128 MB 的文件（或勾选了开关的任何文件）改用**直连流**：一个只能用一次的
链接，内容**不加密**。页面在开关旁边写明了这一点。

完整的线路格式（供其他客户端实现）：[docs/PROTOCOL.md](docs/PROTOCOL.md)。

## 防什么，不防什么

防得住：

- 同一网络里的人发现并使用这个服务：每个请求都要用由 `K` 派生的密钥签名，并且只被接受一次
  （90 秒时间窗加重放缓存），所以扫端口、重放流量或乱猜，得到的都是 `401`/`403`；
- 同一 Wi-Fi 上的被动嗅探：文件内容、文件名、文字和剪贴板内容都端到端加密；
- 云端：没有服务器，没有账号，没有任何外部请求（页面不从其他站点加载任何东西，内容安全策略
  也禁止它这样做），beam 停止后什么都不留。

防不住：

- **同一局域网里的主动攻击者**（中间人）。网页本身是通过普通 `http://` 送到手机上的，能改动
  这段流量的人可以换掉网页脚本，进而拿到密钥。这是「扫码即用、不装 App、没有证书警告」的
  代价。内容敏感时，请让电脑连手机自己的热点，或者只在你信任的私有网络里使用；
- 已经被攻破的电脑或手机；
- `--plain` 模式和直连下载：这两者按设计就不加密（请求仍然要签名）。页面和终端都会明确标出
  当前模式。

## 校验发布版本

发布版本由 GitHub Actions 从公开的标签构建（`.github/workflows/release.yml`），从不在个人
电脑上构建，并附有 GitHub 的构建来源证明（SLSA）。每个发布都带 `SHA256SUMS.txt` 和
`acuens-release.json`。

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify beam-v1.0.0-linux-x86_64 --repo acuens/beam
chmod +x beam-v1.0.0-linux-x86_64 && ./beam-v1.0.0-linux-x86_64 --selftest
```

把 `v1.0.0` 换成你下载的版本。Linux 版需要 glibc 2.34 或更新；Windows 版没有代码签名，只导入
系统 DLL；macOS 版只在指定构建时才有，带 macOS 版的发布支持 macOS 12 及以上（Apple 芯片）。
各版本的变化见 [CHANGELOG.md](CHANGELOG.md)。

## 从源码构建

需要：带 wasm32 目标和 lld（`wasm-ld`）的 clang，用于编译 WASM 模块；一个 C99 编译器
（Windows 上用 MinGW-w64 gcc）；Python 3.8+；Bun 或 Node.js，用于在测试中运行 WASM 模块；
浏览器测试另需 Chrome（可选）。

```sh
./build.sh wasm      # build/beam_crypto.wasm，再生成 build/web_assets.inc（tools/pack_web.py 用 gzip -9 打包 web/）
./build.sh cli       # build/beam（Windows 上是 build/beam.exe），网页和 WASM 模块都在里面
./build.sh test      # C 单元测试，然后 test/e2e_test.py
./build.sh audit     # 硬性闸门：WASM、程序、网页、隐私
./build.sh           # 以上四步
./build.sh browser   # 用无头 Chrome 测真实运行的 beam（test/browser_check.mjs）
SANITIZE=1 ./build.sh test   # Linux、macOS：在 ASan、UBSan、LSan 构建上跑同一套测试
```

生成的文件都在 `build/` 里，仓库不提交任何生成物。CI（`.github/workflows/ci.yml`，手动启动）
在 Linux 和 Windows 上构建、测试、审计（Windows 上分别用 GCC 和 Clang，Clang 配同版本的 lld）；
macOS 只在指定时运行（`-f include_macos=true`），失败也不阻塞。

`./build.sh test` 会跑：

- `test/test_core.c`：FIPS 180-4、RFC 4231、RFC 5869、RFC 8439 的标准向量（2.3.2、2.4.2、
  2.5.2、2.6.2、2.8.2、A.3 #1），以及与 Python 参考实现对照的 Poly1305 进位边界用例；分块流的
  篡改测试（翻转密文、标签或 AAD 的一位，调换块顺序，截短整条流，换方向，换密钥：全部被拒绝）；
  文件名边界（`../etc/passwd`、`..\a\b`、`CON.txt`、空名、超长 UTF-8、控制字符和双向控制
  字符、超长编码的 UTF-8、自动编号）；二维码结构和一个固定矩阵；内置自检；`beam_wipe`；
  以及在真实文件夹上测试 `plat_ensure_dir`（一次补齐多级缺失目录、对已有目录重复调用、遇到同名
  普通文件时拒绝且该文件原封不动、绝不穿过悬空链接去建目录）和 `plat_file_kind`（不跟随链接）。
- `test/e2e_test.py`（只用 Python 标准库），带一份独立的 Python 协议实现
  （`test/beam_ref.py`）和一个独立的二维码解码器（`test/qr_decode.py`）：
  - 原生核心和 `beam_crypto.wasm`（由 `test/wasm_check.mjs` 在 Bun 或 Node.js 里运行：
    0 个导入、导出在白名单内、内存不可增长）与 Python 参考实现逐字节一致；
  - 长度从 1 到 271 字节的网址（版本 1 到 10）生成的二维码全部能解码；
  - 在回环接口上拉起真实的 `beam`，分别模拟手机和控制台：无鉴权、错误密钥、重放、过期，以及
    从其他地址调用控制台接口的请求都被拒绝；伪造的标签和中断的连接不留下任何文件和 `.part`；
    带 `../` 的文件名落在收件目录里；同名文件自动编号；空文件、UTF-8 文件名和 3.5 MiB 文件
    （4 块）上传、4.5 MiB 文件（5 块）下载，SHA-256 一致；文字双向往返；终端里和控制台 SVG
    里的二维码都能解出手机地址；Ctrl+C 和「停止」都会抹除密钥、删除未完成的文件；
  - 删除：两边都能删文字（无密钥 401、重复删 404、非法 id 400），`msg_ids` 随之更新，等待中的
    长轮询立即返回，新消息 id 仍然递增；收到的文件只有控制台能删（手机 403），接收中或磁盘上被改过
    时返回 409，被换成链接或文件夹时不碰磁盘；
  - 金丝雀文字（ASCII、中文、表情）：从两边发送、被拒绝、被删除、用 `--text` 预置，或误与选项连写，
    在完整的 stdout 和 stderr 里都一次也不出现，每条文字只有一行序号、来源和字节数；删除之前 API
    仍返回完整原文；
  - 手动删掉的文件 2 秒内从列表消失（紧接着预览会得到 410 并立即移除）；整个收件文件夹被删时
    列表清空，下次上传自动重建（Linux 和 macOS 上「打开文件夹」也会重建）；原位置变成同名普通
    文件时上传干净失败、该文件逐字节不变；上传中途文件夹被删时返回 JSON 错误，下一次上传正常；
  - 在终端里（伪终端；Windows 上用按 MSYS2 终端规则命名的管道）二维码彩色输出、正方形、四边
    各 2 格静区；Linux 和 macOS 上用假的浏览器启动程序检查：在终端里会自动打开控制台，加
    `--no-open`、设置了 `CI`、`SSH_CONNECTION`、`SSH_TTY`、输出到管道，或（Linux）既没有
    `DISPLAY` 也没有 `WAYLAND_DISPLAY` 时都不打开；
  - 内嵌网页：带 `Accept-Encoding: gzip` 时收到 gzip 数据，不带（或 `q=0`）时收到服务端解压的原文，
    两种情况都与 `web/` 里的文件逐字节相同；
  - `src/net/gunzip.c`（经 `test/gunzip_check.c`）跑约 1,900 条向量：zlib 多个压缩级别与全部策略、
    所有可选头字段、每一种截断、随机位翻转和手工构造的非法流，缓冲区都按精确长度分配。
- `./build.sh browser`：无头 Chrome 打开控制台，并用一个类似局域网的主机名（不是安全上下文，
  没有 `crypto.subtle`）以 390 px 宽打开手机页；真实地加密上传、下载和收发文字；保存为深色时
  第一帧就是深色（`data-theme`、根元素背景 `#0b0d0e`、`no-anim`，加载后恢复过渡动画）；文字、
  等待下载、来自手机和传输记录四个列表每页 10 条，长轮询刷新不跳页，删光一页自动回退，缩略图按页
  拉取；页面内删除、磁盘上删掉的文件从列表消失、正在预览的文件被删时灯箱自动关闭；文字在页面里
  完整显示、在终端里一条也没有；0 条控制台报错，0 个失败或外部请求；CSP 拦下了注入的内联脚本。

`./build.sh audit` 在以下任一情况下失败：WASM 模块达到 14,336 字节，或有导入、多余的导出、
自定义段、可增长的内存；程序达到 204,800 字节，或链接了系统库以外的东西（`libc.so.6`；
`libSystem.B.dylib`；系统 DLL，不能有 MinGW 运行时 DLL），或缺少加固（PIE、RELRO、BIND_NOW、
不可执行栈、栈保护；Windows 上的 ASLR 和 DEP），或 `--selftest` 不通过；网页的 CSP 与规定
不一致，有内联代码、外部资源，配色与字体和 acuens.github.io 不一致，或 `theme.js` 不是 gzip 后
小于 200 字节的同步 acuens.dev 主题脚本；workflow 会自动启动、会被 macOS 阻塞，或在 Windows 上装
Clang 却不装配套的 lld；任何文件、Git 对象或提交
里出现个人目录路径、访问令牌、私钥或邮箱地址（GitHub noreply 地址除外），或有其他身份的提交。

## 目录

```
src/core/    beam.h、beam_crypto.c（原语、密钥、分块、信封）、beam_qr.c、beam_name.c、beam_selftest.c
src/net/     plat.h、plat_posix.c、plat_win.c（套接字、网卡、文件、剪贴板）、server.c、server.h、
             gunzip.c、gunzip.h（给不支持 gzip 的客户端解压内嵌网页）
src/cli.c    主程序；src/wasm_api.c：WASM 模块的导出
web/         index.html、style.css、theme.js、app.js、icon.svg（内嵌进程序）
tools/       pack_web.py
test/        test_core.c、gunzip_check.c、e2e_test.py、beam_ref.py、qr_decode.py、wasm_check.mjs、
             browser_check.mjs、audit.py
docs/        PROTOCOL.md
```

## 许可证

MIT，© Acuens。见 [LICENSE](LICENSE)。
