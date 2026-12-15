@ECHO OFF
REM Win9XTLS on-target test run. SPDX-License-Identifier: GPL-3.0-or-later
REM Run from the folder (or CD) holding W9XGET.EXE. Results go to RESULTS.TXT
REM in C:\W9XTLS so they survive when run from a read-only CD.
REM Positive tests should say OK; the badssl.com tests are EXPECTED to fail.
REM Progress is shown on screen; the full output goes to the file.

IF NOT EXIST C:\W9XTLS\NUL MD C:\W9XTLS
SET OUT=C:\W9XTLS\RESULTS.TXT
SET G=W9XGET --diag-stdout --seed C:\W9XTLS\W9XTLS.RND

ECHO Win9XTLS test run: about a minute; results go to %OUT%
ECHO Win9XTLS test run > %OUT%
VER >> %OUT%

ECHO [1] built-in roots
ECHO [1] built-in roots >> %OUT%
%G% --list-cas >> %OUT%

ECHO [2] clock check
ECHO [2] clock check >> %OUT%
%G% --time >> %OUT%
IF ERRORLEVEL 1 ECHO     clock check FAILED or clock is off >> %OUT%

ECHO [3] Wikipedia TLS 1.3
ECHO [3] Wikipedia TLS 1.3 >> %OUT%
%G% -v -o C:\W9XTLS\EARTH.JSN https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [4] Wikipedia forced TLS 1.2
ECHO [4] Wikipedia forced TLS 1.2 >> %OUT%
%G% -v -I --tls12 https://en.wikipedia.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [5] Google
ECHO [5] Google >> %OUT%
%G% -v -I https://www.google.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [6] Let's Encrypt
ECHO [6] Let's Encrypt >> %OUT%
%G% -v -I https://letsencrypt.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [7] handshake benchmark (full, then with session resumption)
ECHO [7] handshake benchmark (full, then with session resumption) >> %OUT%
%G% --bench 3 --no-resume https://en.wikipedia.org/ >> %OUT%
%G% --bench 5 https://en.wikipedia.org/ >> %OUT%

ECHO [8] expired certificate (must FAIL)
ECHO [8] expired certificate (must FAIL) >> %OUT%
%G% https://expired.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted an expired certificate >> %OUT%

ECHO [9] wrong host name (must FAIL)
ECHO [9] wrong host name (must FAIL) >> %OUT%
%G% https://wrong.host.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted a wrong host name >> %OUT%

ECHO [10] untrusted root (must FAIL)
ECHO [10] untrusted root (must FAIL) >> %OUT%
%G% https://untrusted-root.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted an untrusted root >> %OUT%

ECHO [11] W9XTLS.DLL (W9XDLLT)
ECHO [11] W9XTLS.DLL (W9XDLLT) >> %OUT%
REM Explorer hides .DLL files by default, so copying with Explorer can
REM leave W9XTLS.DLL behind: check before running the test.
IF NOT EXIST W9XDLLT.EXE ECHO     skipped - W9XDLLT.EXE not here >> %OUT%
IF NOT EXIST W9XTLS.DLL ECHO     skipped - W9XTLS.DLL not here >> %OUT%
IF NOT EXIST W9XTLS.DLL ECHO W9XTLS.DLL missing: copy with COPY D:\*.* C:\W9XTLS
IF EXIST W9XDLLT.EXE IF EXIST W9XTLS.DLL W9XDLLT C:\W9XTLS >> %OUT%

ECHO Done. Results are in %OUT%
TYPE %OUT% | MORE
