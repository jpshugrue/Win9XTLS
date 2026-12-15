{ W9XTLS.PAS -- Delphi declarations for W9XTLS.DLL (ABI 1)
  SPDX-License-Identifier: GPL-3.0-or-later

  Add this unit to your uses clause and put W9XTLS.DLL next to your .EXE.
  All functions are stdcall. Call the library from one thread only.

    var Ctx: PW9xTlsCtx; Buf: array[0..65535] of AnsiChar;
        Len: Longint; Status, Rc: Integer;
    begin
      w9xtls_global_init('W9XTLS.RND');
      Ctx := w9xtls_ctx_new(nil);
      Rc := w9xtls_fetch_mem(Ctx,
              'https://en.wikipedia.org/api/rest_v1/page/summary/Encarta',
              'User-Agent: MyApp/1.0 (me@example.com)'#13#10,
              @Buf, SizeOf(Buf), Len, Status);
      if Rc <> W9XTLS_OK then
        ShowMessage(w9xtls_strerror(Rc) + ': ' + w9xtls_last_error_detail);
      w9xtls_ctx_free(Ctx);
      w9xtls_global_cleanup;
    end;
}
unit W9XTLS;

interface

const
  W9XTLS_DLL = 'W9XTLS.DLL';
  W9XTLS_ABI_VERSION = 1;

  W9XTLS_OK            = 0;
  W9XTLS_ERR_ARG       = -1;
  W9XTLS_ERR_NOMEM     = -2;
  W9XTLS_ERR_INIT      = -3;
  W9XTLS_ERR_ENTROPY   = -4;
  W9XTLS_ERR_RESOLVE   = -5;
  W9XTLS_ERR_CONNECT   = -6;
  W9XTLS_ERR_TIMEOUT   = -7;
  W9XTLS_ERR_HANDSHAKE = -8;
  W9XTLS_ERR_VERIFY    = -9;
  W9XTLS_ERR_CLOCK     = -10;
  W9XTLS_ERR_IO        = -11;
  W9XTLS_ERR_CLOSED    = -12;
  W9XTLS_ERR_CA        = -13;
  W9XTLS_ERR_URL       = -14;
  W9XTLS_ERR_HTTP      = -15;
  W9XTLS_ERR_REDIRECT  = -16;
  W9XTLS_ERR_BUFFER    = -17;
  W9XTLS_ERR_FILE      = -18;
  W9XTLS_ERR_TIME      = -19;

  W9XTLS_TLS_ANY = 0;
  W9XTLS_TLS12   = 12;
  W9XTLS_TLS13   = 13;

  W9XTLS_CLOCK_SYSTEM = 0;
  W9XTLS_CLOCK_AUTO   = 1;

  W9XTLS_POOL_SLOTS   = 4;

type
  PW9xTlsCtx  = Pointer;
  PW9xTlsConn = Pointer;

  { struct w9xtls_options: eight 4-byte fields. Fill it with
    w9xtls_options_default before changing fields. }
  TW9xTlsOptions = packed record
    min_version: Integer;
    max_version: Integer;
    timeout_ms: Cardinal;
    no_builtin_cas: Integer;
    insecure_no_verify: Integer;   { lab debugging only: never ship with 1 }
    cipher_list: PAnsiChar;        { nil = library default }
    alpn: PAnsiChar;               { nil = no ALPN }
    no_resumption: Integer;
  end;
  PW9xTlsOptions = ^TW9xTlsOptions;

{ Library lifetime }
function  w9xtls_global_init(seed_file: PAnsiChar): Integer; stdcall; external W9XTLS_DLL;
procedure w9xtls_global_cleanup; stdcall; external W9XTLS_DLL;
procedure w9xtls_entropy_event(msg, wparam, lparam: Cardinal); stdcall; external W9XTLS_DLL;

{ Contexts }
procedure w9xtls_options_default(opt: PW9xTlsOptions); stdcall; external W9XTLS_DLL;
function  w9xtls_ctx_new(opt: PW9xTlsOptions): PW9xTlsCtx; stdcall; external W9XTLS_DLL;
procedure w9xtls_ctx_free(ctx: PW9xTlsCtx); stdcall; external W9XTLS_DLL;
function  w9xtls_ctx_add_ca_der(ctx: PW9xTlsCtx; der: Pointer; len: Cardinal): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_ctx_add_ca_pem(ctx: PW9xTlsCtx; pem: PAnsiChar; len: Cardinal): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_ctx_add_ca_file(ctx: PW9xTlsCtx; path: PAnsiChar): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_builtin_ca_count: Cardinal; stdcall; external W9XTLS_DLL;
procedure w9xtls_ctx_forget_sessions(ctx: PW9xTlsCtx); stdcall; external W9XTLS_DLL;
{ Adds ROOTS.PEM from the program's folder: count, 0 if none, < 0 if unusable }
function  w9xtls_ctx_add_local_cas(ctx: PW9xTlsCtx): Integer; stdcall; external W9XTLS_DLL;

{ Connections }
function  w9xtls_connect(ctx: PW9xTlsCtx; host: PAnsiChar; port: Word; var err: Integer): PW9xTlsConn; stdcall; external W9XTLS_DLL;
function  w9xtls_read(c: PW9xTlsConn; buf: Pointer; len: Integer): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_write(c: PW9xTlsConn; buf: Pointer; len: Integer): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_write_all(c: PW9xTlsConn; buf: Pointer; len: Integer): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_conn_alive(c: PW9xTlsConn): Integer; stdcall; external W9XTLS_DLL;
procedure w9xtls_close(c: PW9xTlsConn); stdcall; external W9XTLS_DLL;
function  w9xtls_conn_version(c: PW9xTlsConn): PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_conn_cipher(c: PW9xTlsConn): PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_conn_handshake_ms(c: PW9xTlsConn): Cardinal; stdcall; external W9XTLS_DLL;
function  w9xtls_conn_resumed(c: PW9xTlsConn): Integer; stdcall; external W9XTLS_DLL;

{ One-call HTTPS fetch: returns W9XTLS_OK when a response arrived (check
  http_status), W9XTLS_ERR_BUFFER with the full size in body_len when the
  buffer was too small. extra_headers may be nil. }
function  w9xtls_fetch_mem(ctx: PW9xTlsCtx; url, extra_headers: PAnsiChar;
            buf: Pointer; bufsize: Longint; var body_len: Longint;
            var http_status: Integer): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_fetch_file(ctx: PW9xTlsCtx; url, extra_headers, path: PAnsiChar;
            var body_len: Longint; var http_status: Integer): Integer; stdcall; external W9XTLS_DLL;
{ Overall time limit (ms) for each fetch on this context; 0 = none }
procedure w9xtls_ctx_set_deadline(ctx: PW9xTlsCtx; total_ms: Cardinal); stdcall; external W9XTLS_DLL;
{ Reuse connections between fetches (keep-alive): up to 4 idle, 0 = off }
procedure w9xtls_ctx_set_keepalive(ctx: PW9xTlsCtx; max_idle: Integer); stdcall; external W9XTLS_DLL;
{ Ask for gzip and decompress it (default 1); 0 = plain downloads }
procedure w9xtls_ctx_set_gzip(ctx: PW9xTlsCtx; on_off: Integer); stdcall; external W9XTLS_DLL;

{ Clock (for PCs with a wrong date); sntp_server nil = pool.ntp.org }
function  w9xtls_set_clock_mode(mode: Integer; sntp_server: PAnsiChar): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_sync_clock(sntp_server: PAnsiChar; var offset_s: Longint): Integer; stdcall; external W9XTLS_DLL;
function  w9xtls_clock_offset: Longint; stdcall; external W9XTLS_DLL;

{ Diagnostics }
function  w9xtls_strerror(err: Integer): PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_last_error_detail: PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_version: PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_wolfssl_version: PAnsiChar; stdcall; external W9XTLS_DLL;
function  w9xtls_abi_version: Integer; stdcall; external W9XTLS_DLL;

implementation

end.
