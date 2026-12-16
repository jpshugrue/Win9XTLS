@ECHO OFF
REM Called by PHASE3.BAT: profile one site (host name or IP address in %1).
REM One request with the time breakdown, then three full handshakes with
REM the shipped W9XGET and three with W9XGET4K (fast RSA-4096 maths).
ECHO     %1
ECHO. >> %OUT%
ECHO --- %1 >> %OUT%
%G% -v -I https://%1/ >> %OUT%
IF ERRORLEVEL 1 ECHO     FAILED >> %OUT%
IF ERRORLEVEL 1 GOTO end
ECHO     W9XGET: >> %OUT%
%G% -v --bench 3 --no-resume https://%1/ >> %OUT%
IF NOT EXIST W9XGET4K.EXE GOTO end
ECHO     W9XGET4K: >> %OUT%
W9XGET4K --diag-stdout --seed C:\W9XTLS\W9XTLS.RND -v --bench 3 --no-resume https://%1/ >> %OUT%
:end
