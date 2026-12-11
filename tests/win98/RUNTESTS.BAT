@ECHO OFF
REM Win98TLS on-target test run. SPDX-License-Identifier: GPL-3.0-or-later
REM Run from the folder (or CD) holding W98GET.EXE. Results go to RESULTS.TXT
REM in C:\W98TLS so they survive when run from a read-only CD.
REM Positive tests should say OK; the badssl.com tests are EXPECTED to fail.

IF NOT EXIST C:\W98TLS\NUL MD C:\W98TLS
SET OUT=C:\W98TLS\RESULTS.TXT
SET G=W98GET --diag-stdout --seed C:\W98TLS\W98TLS.RND

ECHO Win98TLS test run > %OUT%
VER >> %OUT%

ECHO [1] built-in roots >> %OUT%
%G% --list-cas >> %OUT%

ECHO [2] clock check >> %OUT%
%G% --time >> %OUT%
IF ERRORLEVEL 1 ECHO     clock check FAILED or clock is off >> %OUT%

ECHO [3] Wikipedia TLS 1.3 >> %OUT%
%G% -v -o C:\W98TLS\EARTH.JSN https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [4] Wikipedia forced TLS 1.2 >> %OUT%
%G% -v -I --tls12 https://en.wikipedia.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [5] Google >> %OUT%
%G% -v -I https://www.google.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [6] Let's Encrypt >> %OUT%
%G% -v -I https://letsencrypt.org/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     OK >> %OUT%

ECHO [7] handshake benchmark >> %OUT%
%G% --bench 5 https://en.wikipedia.org/ >> %OUT%

ECHO [8] expired certificate (must FAIL) >> %OUT%
%G% https://expired.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted an expired certificate >> %OUT%

ECHO [9] wrong host name (must FAIL) >> %OUT%
%G% https://wrong.host.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted a wrong host name >> %OUT%

ECHO [10] untrusted root (must FAIL) >> %OUT%
%G% https://untrusted-root.badssl.com/ >> %OUT%
IF ERRORLEVEL 1 ECHO     OK - rejected >> %OUT%
IF NOT ERRORLEVEL 1 ECHO     PROBLEM - accepted an untrusted root >> %OUT%

ECHO Done. Results are in %OUT%
TYPE %OUT% | MORE
