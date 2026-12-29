# Building for and testing on Windows 9x from a Mac

## 1. Toolchain: Open Watcom v2 on macOS

Open Watcom v2 builds and runs natively on macOS, including Apple Silicon.
It cross-compiles Win32 programs that run on Windows 95/98/ME.

Option A: build from source (about 30–60 minutes, needs Xcode command-line tools):

```sh
git clone --depth 1 https://github.com/open-watcom/open-watcom-v2 ~/src/open-watcom-v2
cd ~/src/open-watcom-v2
./build.sh ; ./build.sh rel           # binaries land in ./rel
sudo cp -R rel /opt/watcom
```

If `./build.sh` ends with an error about DOSBox or `wgml`, only the
documentation and help files failed. The compilers, linker and Win32
libraries are already built, so run `./build.sh rel` anyway. (This is what
happened when Win9XTLS's own Watcom build was first verified.)

Option B: use a prebuilt snapshot from the project's GitHub releases page, if
one is published for your Mac's architecture.

Then, in each shell where you build:

```sh
export WATCOM=/opt/watcom
export PATH=$WATCOM/armo64:$PATH       # Apple Silicon; Intel Macs: $WATCOM/bino64
export INCLUDE=$WATCOM/h:$WATCOM/h/nt
make TARGET=watcom
make TARGET=watcom check-imports
```

The folder name for the host binaries depends on the host and on the Open
Watcom version. Run `ls $WATCOM` and pick the folder that contains `owcc`.

### MinGW-w64 (the release build)

```sh
brew install mingw-w64
make TARGET=mingw && make TARGET=mingw check-imports
make TARGET=mingw dll && make TARGET=mingw bench
```

GitHub's CI builds all of this on every push (job "MinGW-w64 build for
Windows 9x"), so you don't need MinGW locally: download the
**win9xtls-mingw** artifact from the run's Summary page. It contains the
programs, `dll/W9XTLS.DLL` with its test program, and `W9XTLS.iso`, a CD
image ready for 86Box.

GCC's code runs the handshake maths about 2.3x faster than Open Watcom's
(498 ms vs 1126 ms of CPU per Wikipedia handshake on a Pentium 166). The
cost: MinGW programs need `MSVCRT.DLL`, which early Windows 95 installs
lack (it came with later releases and applications such as IE 4); the
Watcom build links its C runtime in. Modern MinGW-w64 can also pull in
MSVCRT functions Windows 9x doesn't have, and `libwinpthread` (XP and
later). The Makefile avoids the known traps (`-D__USE_MINGW_ANSI_STDIO=0`,
static libgcc, no threads), and `check-imports` flags anything that slips
through.

## 2. Emulator

| | 86Box | UTM (QEMU) |
|---|---|---|
| Best for | realistic speed (handshake timing) | fast edit-build-test loops |
| Apple Silicon | native universal build | x86 emulated by QEMU |
| Suggested machine | Pentium 200 MMX or Pentium II, 64 MB RAM | i386 PC, 128 MB RAM |
| Network card | an NE2000-compatible or RTL8139 card with SLiRP networking | `ne2k_pci` or `rtl8139` with shared networking |

For Windows 95, install Microsoft's "Windows Sockets 2 for Windows 95"
update before running anything; without it `W9XGET.EXE` fails to load
because `WS2_32.DLL` is missing.

Win9x needs a driver for whatever network card you emulate. NE2000-compatible
cards work with drivers that ship on the Windows 95, 98 and ME CDs.

## 3. Getting builds into the guest

- **CD image:** `make TARGET=watcom iso` → mount `build/watcom/W9XTLS.iso`.
- **HTTP:** run `scripts/serve_build.sh build/watcom` on the Mac, then browse
  to `http://<Mac IP>:8098/` in the guest's Internet Explorer. Under
  UTM/QEMU user networking the host is usually `10.0.2.2`.

## 4. Test plan on Windows 9x

Run these in a DOS box, in the folder holding `W9XGET.EXE`:

```
W9XGET --list-cas
W9XGET --time
W9XGET -v https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare
W9XGET -v --tls12 https://en.wikipedia.org/
W9XGET -v https://www.google.com/
W9XGET -v https://letsencrypt.org/
W9XGET --bench 3 --no-resume https://en.wikipedia.org/   (full handshakes)
W9XGET --bench 5 https://en.wikipedia.org/      (2nd onward should say "resumed")
W9XGET https://expired.badssl.com/              (must FAIL; may report "not trusted"
                                                  because its old chain ends at a root
                                                  that isn't built in)
W9XGET https://wrong.host.badssl.com/           (must FAIL: host name)
W9XGET https://untrusted-root.badssl.com/       (must FAIL: not trusted)
W9XGET -o EARTH.JSN https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare
```

Things to record for each emulator and for real hardware:
- **Entropy:** the `entropy N bits` line from `-v`. It must be at least 256;
  note how much comes from jitter alone (try deleting `W9XTLS.RND`).
- **Handshake time:** from `--bench` (86Box with a period CPU): full
  handshakes, and resumed ones (the `full handshakes ... resumed ...` line).
- **Errors:** any "linked to missing export" loader errors.
  `check-imports` should have caught them, so report them as bugs.

**Run the tests from the hard disk.** Copy everything off the CD first
(`MD C:\W9XTLS`, then `COPY D:\*.* C:\W9XTLS`) and run `RUNTESTS` from
`C:\W9XTLS`. Windows 98 SE in 86Box once froze completely when the tests ran
straight from the CD image. Use the `COPY` command rather than selecting
files in Explorer: Explorer hides `.DLL` files by default, so `W9XTLS.DLL`
gets left behind.

**Start console programs from an MS-DOS Prompt.** In 86Box, Windows 98 SE
freezes completely when any console program is double-clicked in Explorer.
Microsoft's own `PING.EXE` does it too, so it isn't a Win9XTLS bug. Typed at
an MS-DOS Prompt, `W9XGET`, `W9XPROXY` and the tests run normally.
`W9XPTRAY.EXE` is a Windows program, so double-clicking it is fine.

Files copied from a CD stay read-only, so when updating to a newer build,
clear that first or `COPY` says "Access denied":

```
ATTRIB -R C:\W9XTLS\*.*
COPY /Y D:\*.* C:\W9XTLS
```

### Wrong-clock test (optional, manual)

To see the clock fallback work: set the VM's date back, e.g. to 2015, in
**Control Panel → Date/Time**. Then:

```
W9XGET -v https://en.wikipedia.org/              (fails: certificate dates)
W9XGET -v --auto-clock https://en.wikipedia.org/ (works, and says how far off
                                                  the PC's clock is)
```

Set the date back to today afterwards.

### Profiling run: `PHASE3.BAT` (optional)

Shows where handshake time goes on a slow CPU. Build the benchmark programs
as well before making the CD:

```
make TARGET=watcom && make TARGET=watcom dll && make TARGET=watcom bench
make TARGET=watcom iso
```

`make bench` builds `W9XBENCH.EXE` (times each kind of public-key operation
a handshake may need: X25519, ECDSA P-256 / P-384, RSA-2048 / 4096, plus
ChaCha20-Poly1305 and SHA-2 speed) and two variants built with
`WOLFSSL_SP_4096`, wolfSSL's dedicated RSA-4096 code: `W9XB4K.EXE` and
`W9XGET4K.EXE`. Copy the CD to `C:\W9XTLS` as above, then run `PHASE3` from
there. It takes about five minutes on a Pentium 166 and writes
`C:\W9XTLS\PHASE3.TXT`:

1. a cold start (no seed file) and a warm start, with entropy and init time
2. both crypto benchmarks
3. per site: one request plus three full handshakes with each W9XGET,
   each split into DNS, TCP and TLS time, and TLS into CPU time and time
   spent waiting for the server ("network wait")

`W9XGET -v` prints the same breakdown for any request. Sites that are down
or refuse old clients show up as `FAILED`; that is a result, not a test
failure.

### W9XTLS.DLL

`RUNTESTS.BAT` runs `W9XDLLT C:\W9XTLS` as test [11] when `W9XDLLT.EXE` is on
the CD next to `W9XTLS.DLL`. To run it by hand: `W9XDLLT C:\W9XTLS` (the
folder is where its seed file and test download go). It loads the DLL by
name the way Visual Basic does, checks every export, then fetches a few
Wikipedia pages through the import library. Every line should say `ok`.

## 5. Getting files and text back to the Mac

86Box has no shared clipboard or shared folders. Two ways out:

- **Network upload (easiest):** run `python3 scripts/receive_files.py` on the
  Mac, then in the guest's Internet Explorer open `http://10.0.2.2:8099/`.
  Upload a file (for example `C:\W9XTLS\RESULTS.TXT`) or paste text. It lands
  in `build/received/`. Stop the script with Ctrl-C when done.
- **Floppy image:** Media → Floppy 1 → New image… (1.44 MB), format it in
  Windows, copy files to A:, eject it in 86Box, then on the Mac:
  `hdiutil attach -imagekey diskimage-class=CRawDiskImage xfer.img`.

For screenshots, 86Box's **Action → Take screenshot** saves a PNG in the
machine's folder.

## 6. Testing W9XPROXY

1. Copy `W9XPROXY.EXE` to the machine (it is on the same CD image as W9XGET).
2. In an MS-DOS Prompt, `D:` then `W9XPROXY`. Leave the window open; each
   request is logged there.
3. Internet Explorer: **Tools → Internet Options → Connections → LAN
   Settings**: tick **Use a proxy server**, address `127.0.0.1`, port
   `8080`. Leave **Bypass proxy server for local addresses** unticked.
   (IE 3: **View → Options → Connection → Settings…**, and fill in both
   **HTTP** and **Secure** with `127.0.0.1` / `8080`; otherwise IE 3 sends
   `https://` addresses directly and fails.)
4. Try, typing `http://` (not `https://`):
   - `http://w9xproxy/`: status page (entropy, handshakes, reused connections)
   - `http://text.npr.org/` and `http://lite.cnn.com/`: simple text sites
     served over HTTPS
   - `http://en.wikipedia.org/wiki/Encarta`: a heavy modern page; expect rough
     layout, but readable text
   - `http://info.cern.ch/`: a site with no HTTPS; the log should say
     `fallback-http`
   - `http://expired.badssl.com/`: must show the **Certificate problem** page
5. Parallel connections: open a page with many images, such as
   `http://en.wikipedia.org/wiki/Windows_98`. The log should show requests
   overlapping (several starting before others finish), the status page a
   non-zero **Browser connections now** while it loads, and no more than
   four `https` or `https-resumed` connections per site at a time. Use
   `W9XPROXY --log PROXY.LOG` to get the log as a file.
6. Tray mode: close W9XPROXY, then double-click `W9XPTRAY.EXE`. A padlock
   appears next to the clock; its tooltip counts requests. Double-click it
   for the status page, browse as before, then right-click: tick **Start
   with Windows**, restart Windows and check the padlock comes back; untick
   it again and use **Exit**.
7. Note in the W9XPROXY window how long first and repeat requests take
   (`https` = new connection with a full handshake, `https-resumed` = new
   connection that resumed an earlier TLS session, `https-reused` = an idle
   connection reused with no handshake at all).
