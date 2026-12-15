# Security policy

Win9XTLS puts modern TLS on computers that are otherwise decades out of
date, and people rely on it to keep their connections private. Reports of
weaknesses are very welcome.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Instead use
GitHub's private reporting: on this repository, go to **Security → Report a
vulnerability**. Include what you found, how to reproduce it, and which
version or commit you tested.

You can expect an acknowledgement within a week. Fixes are released as a
new version, with credit in `CHANGELOG.md` unless you'd rather not be named.

## Scope

In scope: anything in this repository, for example certificate or host name
verification, the entropy pool and seed file, the HTTP parser, the gzip
decoder, the fetch API,
W9XPROXY, and the build configuration of wolfSSL (`config/user_settings.h`).

Problems in wolfSSL itself should go to wolfSSL
(<https://github.com/wolfSSL/wolfssl/security>); please tell us too, so the
pinned version can be updated.

## Supported versions

Only the latest release gets security fixes. The project is young and the
API is small, so upgrading should be straightforward.

## Known limitations (not vulnerabilities)

These are documented design choices:

- No certificate revocation checking (OCSP/CRL).
- Certificate validity depends on the computer's clock. The optional SNTP
  clock fallback (`W9XTLS_CLOCK_AUTO`, `--auto-clock`) trusts an
  unauthenticated time source, limited by a floor at the library's build
  date.
- The built-in root store is a snapshot and ages; update to new releases.
- The library must be used from one thread at a time.
- `insecure_no_verify` / `W9XGET --insecure` disable verification on
  purpose, for lab debugging.
- Windows 9x itself has no memory protection between programs and no
  modern exploit mitigations. Win9XTLS protects data in transit, not a
  compromised machine.
