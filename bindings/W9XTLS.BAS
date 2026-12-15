Attribute VB_Name = "W9XTLS"
' W9XTLS.BAS -- Visual Basic 5/6 declarations for W9XTLS.DLL (ABI 1)
' SPDX-License-Identifier: GPL-3.0-or-later
'
' Add this module to your project and put W9XTLS.DLL next to your .EXE
' (or in C:\WINDOWS\SYSTEM). Pointers (contexts, connections, C strings)
' are held in Longs. Call the library from one thread only.
'
'   Dim ctx As Long, text As String, status As Long, errText As String
'   If w9xtls_global_init(App.Path & "\W9XTLS.RND") <> W9XTLS_OK Then ...
'   ctx = w9xtls_ctx_new_default(0)
'   text = W9xGetText(ctx, "https://en.wikipedia.org/api/rest_v1/page/summary/Encarta", _
'                     "User-Agent: MyApp/1.0 (me@example.com)" & vbCrLf, status, errText)
'   w9xtls_ctx_free ctx
'   w9xtls_global_cleanup
Option Explicit

Public Const W9XTLS_ABI_VERSION As Long = 1

' Error codes
Public Const W9XTLS_OK As Long = 0
Public Const W9XTLS_ERR_ARG As Long = -1
Public Const W9XTLS_ERR_NOMEM As Long = -2
Public Const W9XTLS_ERR_INIT As Long = -3
Public Const W9XTLS_ERR_ENTROPY As Long = -4
Public Const W9XTLS_ERR_RESOLVE As Long = -5
Public Const W9XTLS_ERR_CONNECT As Long = -6
Public Const W9XTLS_ERR_TIMEOUT As Long = -7
Public Const W9XTLS_ERR_HANDSHAKE As Long = -8
Public Const W9XTLS_ERR_VERIFY As Long = -9
Public Const W9XTLS_ERR_CLOCK As Long = -10
Public Const W9XTLS_ERR_IO As Long = -11
Public Const W9XTLS_ERR_CLOSED As Long = -12
Public Const W9XTLS_ERR_CA As Long = -13
Public Const W9XTLS_ERR_URL As Long = -14
Public Const W9XTLS_ERR_HTTP As Long = -15
Public Const W9XTLS_ERR_REDIRECT As Long = -16
Public Const W9XTLS_ERR_BUFFER As Long = -17
Public Const W9XTLS_ERR_FILE As Long = -18
Public Const W9XTLS_ERR_TIME As Long = -19

' Protocol versions
Public Const W9XTLS_TLS_ANY As Long = 0
Public Const W9XTLS_TLS12 As Long = 12
Public Const W9XTLS_TLS13 As Long = 13

' Clock modes (w9xtls_set_clock_mode)
Public Const W9XTLS_CLOCK_SYSTEM As Long = 0
Public Const W9XTLS_CLOCK_AUTO As Long = 1

' Matches struct w9xtls_options: eight 4-byte fields. Fill it with
' w9xtls_options_default before changing fields. cipher_list and alpn are
' C string pointers: leave them 0 (library defaults).
Public Type W9XTLS_OPTIONS
    min_version As Long
    max_version As Long
    timeout_ms As Long
    no_builtin_cas As Long
    insecure_no_verify As Long   ' lab debugging only: never ship with 1
    cipher_list As Long
    alpn As Long
    no_resumption As Long
End Type

' ---- Library lifetime -------------------------------------------------
Public Declare Function w9xtls_global_init Lib "W9XTLS.DLL" (ByVal seed_file As String) As Long
Public Declare Sub w9xtls_global_cleanup Lib "W9XTLS.DLL" ()
Public Declare Sub w9xtls_entropy_event Lib "W9XTLS.DLL" (ByVal msg As Long, ByVal wParam As Long, ByVal lParam As Long)

' ---- Contexts ----------------------------------------------------------
Public Declare Sub w9xtls_options_default Lib "W9XTLS.DLL" (opt As W9XTLS_OPTIONS)
Public Declare Function w9xtls_ctx_new Lib "W9XTLS.DLL" (opt As W9XTLS_OPTIONS) As Long
' The same function with default options: pass 0.
Public Declare Function w9xtls_ctx_new_default Lib "W9XTLS.DLL" Alias "w9xtls_ctx_new" (ByVal no_options As Long) As Long
Public Declare Sub w9xtls_ctx_free Lib "W9XTLS.DLL" (ByVal ctx As Long)
' der: pass the first element of a Byte array, e.g. w9xtls_ctx_add_ca_der(ctx, b(0), n)
Public Declare Function w9xtls_ctx_add_ca_der Lib "W9XTLS.DLL" (ByVal ctx As Long, der As Byte, ByVal length As Long) As Long
Public Declare Function w9xtls_ctx_add_ca_pem Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal pem As String, ByVal length As Long) As Long
Public Declare Function w9xtls_ctx_add_ca_file Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal path As String) As Long
Public Declare Function w9xtls_builtin_ca_count Lib "W9XTLS.DLL" () As Long
Public Declare Sub w9xtls_ctx_forget_sessions Lib "W9XTLS.DLL" (ByVal ctx As Long)
' Adds ROOTS.PEM from the program's folder: count, 0 if none, < 0 if unusable
Public Declare Function w9xtls_ctx_add_local_cas Lib "W9XTLS.DLL" (ByVal ctx As Long) As Long

' ---- Connections -------------------------------------------------------
Public Declare Function w9xtls_connect Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal host As String, ByVal port As Long, err As Long) As Long
' buf: first element of a Byte array
Public Declare Function w9xtls_read Lib "W9XTLS.DLL" (ByVal conn As Long, buf As Byte, ByVal length As Long) As Long
Public Declare Function w9xtls_write Lib "W9XTLS.DLL" (ByVal conn As Long, buf As Byte, ByVal length As Long) As Long
Public Declare Function w9xtls_write_all Lib "W9XTLS.DLL" (ByVal conn As Long, buf As Byte, ByVal length As Long) As Long
' The same, sending a String (ANSI) instead of bytes
Public Declare Function w9xtls_write_all_str Lib "W9XTLS.DLL" Alias "w9xtls_write_all" (ByVal conn As Long, ByVal text As String, ByVal length As Long) As Long
Public Declare Function w9xtls_conn_alive Lib "W9XTLS.DLL" (ByVal conn As Long) As Long
Public Declare Sub w9xtls_close Lib "W9XTLS.DLL" (ByVal conn As Long)
' These return C string pointers: wrap them in W9xStr()
Public Declare Function w9xtls_conn_version Lib "W9XTLS.DLL" (ByVal conn As Long) As Long
Public Declare Function w9xtls_conn_cipher Lib "W9XTLS.DLL" (ByVal conn As Long) As Long
Public Declare Function w9xtls_conn_handshake_ms Lib "W9XTLS.DLL" (ByVal conn As Long) As Long
Public Declare Function w9xtls_conn_resumed Lib "W9XTLS.DLL" (ByVal conn As Long) As Long

' ---- One-call HTTPS fetch ------------------------------------------------
' extra_headers: "" for none, or lines ending in vbCrLf.
' buf: first element of a Byte array of at least bufsize bytes.
Public Declare Function w9xtls_fetch_mem Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal url As String, ByVal extra_headers As String, buf As Byte, ByVal bufsize As Long, body_len As Long, http_status As Long) As Long
Public Declare Function w9xtls_fetch_file Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal url As String, ByVal extra_headers As String, ByVal path As String, body_len As Long, http_status As Long) As Long
' Overall time limit (ms) for each fetch on this context; 0 = none
Public Declare Sub w9xtls_ctx_set_deadline Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal total_ms As Long)
' Reuse connections between fetches (keep-alive): up to 4 idle, 0 = off
Public Const W9XTLS_POOL_SLOTS As Long = 4
Public Declare Sub w9xtls_ctx_set_keepalive Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal max_idle As Long)
' Ask for gzip and decompress it (default 1); 0 = plain downloads
Public Declare Sub w9xtls_ctx_set_gzip Lib "W9XTLS.DLL" (ByVal ctx As Long, ByVal on_off As Long)

' ---- Clock (for PCs with a wrong date) ------------------------------------
' sntp_server: "" for pool.ntp.org
Public Declare Function w9xtls_set_clock_mode Lib "W9XTLS.DLL" (ByVal mode As Long, ByVal sntp_server As String) As Long
Public Declare Function w9xtls_sync_clock Lib "W9XTLS.DLL" (ByVal sntp_server As String, offset_s As Long) As Long
Public Declare Function w9xtls_clock_offset Lib "W9XTLS.DLL" () As Long

' ---- Diagnostics (C string pointers: wrap them in W9xStr) -----------------
Public Declare Function w9xtls_strerror Lib "W9XTLS.DLL" (ByVal err As Long) As Long
Public Declare Function w9xtls_last_error_detail Lib "W9XTLS.DLL" () As Long
Public Declare Function w9xtls_version Lib "W9XTLS.DLL" () As Long
Public Declare Function w9xtls_wolfssl_version Lib "W9XTLS.DLL" () As Long
Public Declare Function w9xtls_abi_version Lib "W9XTLS.DLL" () As Long

Private Declare Function lstrlenA Lib "kernel32" (ByVal p As Long) As Long
Private Declare Sub CopyMemory Lib "kernel32" Alias "RtlMoveMemory" (dest As Any, ByVal src As Long, ByVal n As Long)

' Copy a C string returned by the DLL into a VB String.
Public Function W9xStr(ByVal p As Long) As String
    Dim n As Long, b() As Byte
    If p = 0 Then Exit Function
    n = lstrlenA(p)
    If n = 0 Then Exit Function
    ReDim b(0 To n - 1)
    CopyMemory b(0), p, n
    W9xStr = StrConv(b, vbUnicode)
End Function

' Error code plus detail as text, e.g. "server certificate not trusted: ..."
Public Function W9xErrorText(ByVal rc As Long) As String
    Dim detail As String
    W9xErrorText = W9xStr(w9xtls_strerror(rc))
    detail = W9xStr(w9xtls_last_error_detail())
    If Len(detail) > 0 Then W9xErrorText = W9xErrorText & ": " & detail
End Function

' GET an https:// URL as text (converted from the ANSI code page; UTF-8
' pages show non-ASCII characters as two or three odd characters).
' Returns "" and fills errText on failure; status gets the HTTP status.
Public Function W9xGetText(ByVal ctx As Long, ByVal url As String, _
                           Optional ByVal headers As String = "", _
                           Optional status As Long, _
                           Optional errText As String) As String
    Dim buf() As Byte, size As Long, n As Long, rc As Long
    size = 65536
    Do
        ReDim buf(0 To size - 1)
        rc = w9xtls_fetch_mem(ctx, url, headers, buf(0), size, n, status)
        If rc = W9XTLS_ERR_BUFFER And n >= size Then
            size = n + 1            ' now we know the size: try once more
        Else
            Exit Do
        End If
    Loop
    If rc <> W9XTLS_OK Then
        errText = W9xErrorText(rc)
        Exit Function
    End If
    errText = ""
    If n > 0 Then W9xGetText = Left$(StrConv(buf, vbUnicode), n)
End Function
