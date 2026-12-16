@ECHO OFF
REM Win9XTLS Phase 3 profiling run. SPDX-License-Identifier: GPL-3.0-or-later
REM Copy the CD to C:\W9XTLS and run this from there (not from the CD).
REM Takes about 5 minutes on a Pentium 166. Results go to PHASE3.TXT.
REM Nothing here is expected to fail, but a site that is down or blocks
REM old clients is a result too: just send the file back.

IF NOT EXIST W9XBENCH.EXE GOTO notready
IF NOT EXIST P3SITE.BAT GOTO notready
SET OUT=C:\W9XTLS\PHASE3.TXT
SET G=W9XGET --diag-stdout --seed C:\W9XTLS\W9XTLS.RND

ECHO Win9XTLS Phase 3 profiling: about 5 minutes; results go to %OUT%
ECHO Win9XTLS Phase 3 profiling > %OUT%
VER >> %OUT%

ECHO [1] cold start: no seed file, then warm start with one
ECHO [1] cold start: no seed file >> %OUT%
IF EXIST C:\W9XTLS\COLD.RND DEL C:\W9XTLS\COLD.RND
W9XGET --diag-stdout --seed C:\W9XTLS\COLD.RND -v -I https://en.wikipedia.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
ECHO [1] warm start: seed file from the run above >> %OUT%
W9XGET --diag-stdout --seed C:\W9XTLS\COLD.RND -v -I https://en.wikipedia.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%

ECHO [2] crypto benchmark (shipped build), about 15 seconds
ECHO [2] crypto benchmark (shipped build) >> %OUT%
W9XBENCH >> %OUT%
ECHO [3] crypto benchmark (fast RSA-4096 build), about 15 seconds
ECHO [3] crypto benchmark (fast RSA-4096 build) >> %OUT%
IF EXIST W9XB4K.EXE W9XB4K >> %OUT%

ECHO [4] handshake profiles, about 20 seconds per site
ECHO [4] handshake profiles >> %OUT%
CALL P3SITE en.wikipedia.org
CALL P3SITE letsencrypt.org
CALL P3SITE www.google.com
CALL P3SITE github.com
CALL P3SITE www.microsoft.com
CALL P3SITE www.amazon.com
ECHO [5] Cloudflare-fronted sites
ECHO [5] Cloudflare-fronted sites >> %OUT%
CALL P3SITE www.cloudflare.com
CALL P3SITE developers.cloudflare.com
CALL P3SITE one.one.one.one
CALL P3SITE 1.1.1.1

ECHO Done. Results are in %OUT%
TYPE %OUT% | MORE
GOTO end

:notready
ECHO Run this from C:\W9XTLS after copying the whole CD there:
ECHO     MD C:\W9XTLS
ECHO     ATTRIB -R C:\W9XTLS\*.*
ECHO     COPY /Y D:\*.* C:\W9XTLS
ECHO     C:
ECHO     CD \W9XTLS
ECHO     PHASE3

:end
SET G=
SET OUT=
