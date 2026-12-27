#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# End-to-end TLS tests of a native w9xget build against `openssl s_server`
# on localhost. No internet needed. Exercises: TLS 1.3, TLS 1.2, ECDSA and
# RSA server keys, chain verification, hostname verification, untrusted CA
# rejection, expired-certificate (clock) detection, HTTP over TLS.
#
# usage: tests/tls_local.sh build/posix/w9xget
set -u
W9XGET=${1:-build/posix/w9xget}
WORK=build/posix/tls-test
PORT=${TLS_TEST_PORT:-44330}
PASS=0
FAIL=0
mkdir -p "$WORK"
cd "$WORK" || exit 1
W9XGET=$(cd - >/dev/null; cd "$(dirname "$W9XGET")" && pwd)/$(basename "$W9XGET")

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1"; exit 1; }; }
need openssl
need python3

# ---- Test PKI ------------------------------------------------------------
cat > ext.cnf <<'EOF'
[srv]
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF

mkca() { # name keyopts
  openssl req -x509 -new -nodes -newkey "$2" -keyout "$1.key" -out "$1.pem" \
    -days 3650 -subj "/CN=Win9XTLS Test $1" -extensions ca -config ext.cnf \
    >/dev/null 2>&1 \
    || openssl req -x509 -new -nodes -newkey "$2" -keyout "$1.key" -out "$1.pem" \
       -days 3650 -subj "/CN=Win9XTLS Test $1" \
       -addext basicConstraints=critical,CA:TRUE \
       -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
}
mksrv() { # name ca keyopts days
  openssl req -new -nodes -newkey "$3" -keyout "$1.key" -out "$1.csr" \
    -subj "/CN=localhost" >/dev/null 2>&1
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial \
    -out "$1.pem" -days "$4" -extfile ext.cnf -extensions srv >/dev/null 2>&1
}

if [ ! -f ca_ec.pem ]; then
  openssl ecparam -name prime256v1 -out p256.param >/dev/null 2>&1
  mkca ca_ec "ec:p256.param"
  mkca ca_rsa "rsa:2048"
  mkca ca_other "ec:p256.param"
  mksrv srv_ec ca_ec "ec:p256.param" 365
  mksrv srv_rsa ca_rsa "rsa:2048" 365
fi
# An already-expired server certificate (valid 2001-2002) for the clock test.
if [ ! -f srv_old.pem ]; then
  openssl req -new -nodes -newkey ec:p256.param -keyout srv_old.key -out srv_old.csr \
    -subj "/CN=localhost" >/dev/null 2>&1
  if openssl x509 -help 2>&1 | grep -q -- '-not_before'; then
    openssl x509 -req -in srv_old.csr -CA ca_ec.pem -CAkey ca_ec.key -CAcreateserial \
      -out srv_old.pem -not_before 20010101000000Z -not_after 20020101000000Z \
      -extfile ext.cnf -extensions srv >/dev/null 2>&1
  else
    # Older openssl: use `openssl ca` with explicit dates.
    mkdir -p ca_db && : > ca_db/index.txt && echo 01 > ca_db/serial
    cat > ca.cnf <<EOF
[ca]
default_ca=d
[d]
database=ca_db/index.txt
serial=ca_db/serial
new_certs_dir=ca_db
default_md=sha256
policy=p
[p]
commonName=supplied
EOF
    openssl ca -batch -config ca.cnf -cert ca_ec.pem -keyfile ca_ec.key \
      -in srv_old.csr -out srv_old.pem -startdate 20010101000000Z \
      -enddate 20020101000000Z -extfile ext.cnf -extensions srv >/dev/null 2>&1
  fi
fi
echo "Win9XTLS says hello over TLS" > index.html  # served by s_server -WWW

# ---- Helpers -------------------------------------------------------------
SERVER_PID=
start_server() { # cert key extra-args...
  cert=$1; key=$2; shift 2
  openssl s_server -accept "$PORT" -cert "$cert" -key "$key" -WWW -quiet "$@" \
    >server.log 2>&1 &
  SERVER_PID=$!
  i=0
  while [ $i -lt 50 ]; do
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null; then break; fi
    sleep 0.1; i=$((i + 1))
  done
  sleep 0.3
}
stop_server() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null; SERVER_PID=; }
trap stop_server EXIT

expect() { # description expected-exit grep-pattern command...
  desc=$1; want=$2; pat=$3; shift 3
  out=$("$@" 2>&1); got=$?
  if [ "$got" -eq "$want" ] && printf '%s' "$out" | grep -q -- "$pat"; then
    PASS=$((PASS + 1)); echo "ok   - $desc"
  else
    FAIL=$((FAIL + 1)); echo "FAIL - $desc (exit $got, wanted $want)"; printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

expect_absent() { # description pattern command...   (exit 0, pattern absent)
  desc=$1; pat=$2; shift 2
  out=$("$@" 2>&1); got=$?
  if [ "$got" -eq 0 ] && ! printf '%s' "$out" | grep -q -- "$pat"; then
    PASS=$((PASS + 1)); echo "ok   - $desc"
  else
    FAIL=$((FAIL + 1)); echo "FAIL - $desc (exit $got)"; printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

URL=https://localhost:$PORT/index.html
G="$W9XGET --seed seed.rnd"

# ---- Tests ---------------------------------------------------------------
start_server srv_ec.pem srv_ec.key
expect "TLS 1.3 ECDSA, trusted CA"     0 "TLSv1.3" $G -v --ca-only --ca ca_ec.pem "$URL"
expect "body delivered"                0 "Win9XTLS says hello" $G --ca-only --ca ca_ec.pem "$URL"
expect "TLS 1.2 forced"                0 "TLSv1.2" $G -v --tls12 --ca-only --ca ca_ec.pem "$URL"
expect "untrusted CA rejected"         2 "not trusted" $G --ca-only --ca ca_other.pem "$URL"
expect "built-in roots don't trust it" 2 "not trusted" $G "$URL"
expect "hostname mismatch rejected"    2 "not trusted\|match" $G --ca-only --ca ca_ec.pem "https://127.0.0.1:$PORT/index.html"
expect "insecure mode connects"        0 "Win9XTLS says hello" $G --insecure "https://127.0.0.1:$PORT/index.html"
expect "benchmark mode"                0 "avg" $G --bench 3 --ca-only --ca ca_ec.pem "$URL"
expect "TLS 1.3 session resumed"       0 "handshake 2: .*resumed" $G --bench 3 --ca-only --ca ca_ec.pem "$URL"
expect "TLS 1.3 ticket renewed each time" 0 "handshake 4: .*resumed" $G --bench 4 --ca-only --ca ca_ec.pem "$URL"
expect "TLS 1.2 session resumed"       0 "handshake 2: .*TLSv1.2.*resumed" $G --bench 3 --tls12 --ca-only --ca ca_ec.pem "$URL"
expect_absent "--no-resume: full handshakes" "resumed" $G --bench 3 --no-resume --ca-only --ca ca_ec.pem "$URL"
stop_server

start_server srv_ec.pem srv_ec.key -num_tickets 0 -tls1_3
expect "server without tickets: full handshakes work" 0 "did not offer" $G --bench 3 --ca-only --ca ca_ec.pem "$URL"
stop_server

start_server srv_rsa.pem srv_rsa.key
expect "TLS 1.3 RSA (PSS signatures)"  0 "TLSv1.3" $G -v --ca-only --ca ca_rsa.pem "$URL"
expect "TLS 1.2 RSA"                   0 "TLSv1.2" $G -v --tls12 --ca-only --ca ca_rsa.pem "$URL"
expect "-v shows where the time went"  0 "network wait" $G -v --ca-only --ca ca_rsa.pem "$URL"
expect "--bench -v shows it per handshake" 0 "cpu [0-9]" $G -v --bench 2 --ca-only --ca ca_rsa.pem "$URL"
stop_server

start_server srv_ec.pem srv_ec.key -tls1_2
expect "negotiates down to TLS 1.2"    0 "TLSv1.2" $G -v --ca-only --ca ca_ec.pem "$URL"
expect "--tls13 refuses a 1.2 server"  2 "handshake" $G --tls13 --ca-only --ca ca_ec.pem "$URL"
stop_server

if [ -s srv_old.pem ]; then
  start_server srv_old.pem srv_old.key
  expect "expired cert -> expired message" 2 "expired" $G --ca-only --ca ca_ec.pem "$URL"
  stop_server
fi

# HTTP features over TLS, against a Python HTTPS server.
HERE_TESTS=$(cd "$(dirname "$W9XGET")/../../tests" && pwd)
python3 "$HERE_TESTS/https_server.py" srv_ec.pem srv_ec.key "$PORT" >py.log 2>&1 &
SERVER_PID=$!
i=0
while [ $i -lt 50 ]; do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break
  sleep 0.1; i=$((i + 1))
done
B=https://localhost:$PORT
expect "HEAD request"                  0 "HTTP/1.1 200" $G -I --ca-only --ca ca_ec.pem "$B/hello"
expect "chunked body over TLS"         0 "chunked transfer over TLS works" $G --ca-only --ca ca_ec.pem "$B/chunked"
expect "8 KB response header"         0 "long headers" $G --ca-only --ca ca_ec.pem "$B/longheader"
expect "8 KB header with HEAD (-I)"    0 "HTTP/1.1 200" $G -I --ca-only --ca ca_ec.pem "$B/longheader"
expect "404 gives HTTP exit code"      3 "" $G --ca-only --ca ca_ec.pem "$B/missing"
rm -f big.bin
expect "1 MiB download"                0 "1048576 body bytes" $G -v -o big.bin --ca-only --ca ca_ec.pem "$B/big"
WANT=$(grep 'big sha256' py.log | awk '{print $3}')
GOT=$(python3 -c "import hashlib,sys; print(hashlib.sha256(open('big.bin','rb').read()).hexdigest())" 2>/dev/null)
if [ -n "$WANT" ] && [ "$WANT" = "$GOT" ]; then PASS=$((PASS + 1)); echo "ok   - 1 MiB download is byte-exact"
else FAIL=$((FAIL + 1)); echo "FAIL - 1 MiB download corrupted ($GOT vs $WANT)"; fi

# The one-call fetch API (w9xtls_fetch_mem / _file), if built.
FT="$(dirname "$W9XGET")/fetch_test"
if [ -x "$FT" ]; then
  if "$FT" ca_ec.pem "$PORT" >fetch.log 2>&1; then
    n=$(grep -c '^ok' fetch.log); PASS=$((PASS + n)); grep '^ok' fetch.log
  else
    n=$(grep -c '^ok' fetch.log); PASS=$((PASS + n))
    m=$(grep -c '^FAIL' fetch.log); FAIL=$((FAIL + (m > 0 ? m : 1)))
    sed 's/^/       /' fetch.log
  fi
fi

# Several threads sharing one context, if built.
TT="$(dirname "$W9XGET")/thread_test"
if [ -x "$TT" ]; then
  if "$TT" ca_ec.pem "$PORT" >thread.log 2>&1; then
    PASS=$((PASS + 1)); grep '^ok' thread.log
  else
    FAIL=$((FAIL + 1)); sed 's/^/       /' thread.log | head -40
  fi
fi
stop_server

# The SNTP clock fallback: the "PC clock" is set 10 years back, a fake SNTP
# server gives the real time, another one an impossibly early time.
CT="$(dirname "$W9XGET")/clock_test"
if [ -x "$CT" ]; then
  python3 "$HERE_TESTS/https_server.py" srv_ec.pem srv_ec.key "$PORT" >py.log 2>&1 &
  SERVER_PID=$!
  SP1=$((PORT + 11)); SP2=$((PORT + 12))
  python3 "$HERE_TESTS/fake_sntp.py" $SP1 now >/dev/null 2>&1 & S1=$!
  python3 "$HERE_TESTS/fake_sntp.py" $SP2 ancient >/dev/null 2>&1 & S2=$!
  i=0
  while [ $i -lt 50 ]; do
    python3 -c "import socket; socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break
    sleep 0.1; i=$((i + 1))
  done
  if W9XTLS_TEST_CLOCK_SKEW=-315360000 "$CT" ca_ec.pem "$PORT" $SP1 $SP2 >clock.log 2>&1; then
    n=$(grep -c '^ok' clock.log); PASS=$((PASS + n)); grep '^ok' clock.log
  else
    n=$(grep -c '^ok' clock.log); PASS=$((PASS + n))
    m=$(grep -c '^FAIL' clock.log); FAIL=$((FAIL + (m > 0 ? m : 1)))
    sed 's/^/       /' clock.log
  fi
  kill $S1 $S2 2>/dev/null; wait $S1 $S2 2>/dev/null
  stop_server
fi

# A server that issues TLS 1.3 tickets on the first connection only (as
# Wikipedia does in effect): the client must keep resuming with that ticket.
python3 "$HERE_TESTS/https_server.py" srv_ec.pem srv_ec.key "$PORT" --tickets-once >py.log 2>&1 &
SERVER_PID=$!
i=0
while [ $i -lt 50 ]; do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break
  sleep 0.1; i=$((i + 1))
done
expect "resumes when no new ticket is sent" 0 "handshake 5: .*resumed" $G --bench 5 --ca-only --ca ca_ec.pem "$B/"
stop_server

# Go's crypto/tls (if Go is installed): TLS 1.2 tickets with a lifetime hint
# of 0 ("unspecified"), which wolfSSL alone treats as already expired.
if command -v go >/dev/null 2>&1 &&
   (cd "$HERE_TESTS/go_tls_server" && GOFLAGS=-mod=mod GOPROXY=off go build -o "$OLDPWD/go_tls_server" .) >go_build.log 2>&1; then
  ./go_tls_server "127.0.0.1:$PORT" srv_ec.pem srv_ec.key >go.log 2>&1 &
  SERVER_PID=$!
  i=0
  while [ $i -lt 50 ]; do
    python3 -c "import socket; socket.create_connection(('127.0.0.1',$PORT),0.2)" 2>/dev/null && break
    sleep 0.1; i=$((i + 1))
  done
  expect "Go server: TLS 1.3 resumption" 0 "handshake 3: .*resumed" $G --bench 3 --ca-only --ca ca_ec.pem "$B/"
  expect "Go server: TLS 1.2 ticket with lifetime hint 0" 0 "handshake 3: .*TLSv1.2.*resumed" $G --bench 3 --tls12 --ca-only --ca ca_ec.pem "$B/"
  stop_server
else
  echo "skip - Go server tests (Go not installed)"
fi

expect "connection refused"            2 "connect" $G --ca-only --ca ca_ec.pem "https://127.0.0.1:1/"

echo
echo "TLS tests: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
