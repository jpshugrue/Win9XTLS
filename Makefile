# Win9XTLS -- GNU make build for every target, run from macOS or Linux.
# SPDX-License-Identifier: GPL-3.0-or-later
#
#   make                      native build (macOS/Linux) for fast testing
#   make test                 unit tests (no network, no wolfSSL needed)
#   make proxy-test           end-to-end W9XPROXY tests on localhost
#   make tls-test             end-to-end TLS 1.2/1.3 tests against a local
#                             `openssl s_server` (needs wolfSSL fetched)
#   make TARGET=watcom        Windows 9x build with Open Watcom v2 (owcc)
#   make TARGET=mingw         Windows 9x build with i686-w64-mingw32-gcc
#   make TARGET=watcom check-imports   verify the .exe only uses Win9x APIs
#   make TARGET=watcom dll    W9XTLS.DLL and its test program (also mingw)
#   make TARGET=watcom bench  W9XBENCH and the fast RSA-4096 variants (also mingw)
#   make c89check             compile portable sources as strict C89
#   make cas                  regenerate src/ca_bundle_data.c
#
# Outputs go to build/<target>/: libw9xtls.a (or w9xtls.lib), w9xget[.exe]
# and w9xproxy[.exe]

TARGET      ?= posix
WOLFSSL_DIR ?= third_party/wolfssl
OUT         := build/$(TARGET)
OBJ         := $(OUT)/obj

LIB_SRC := src/w9xtls.c src/w9x_sha256.c src/w9x_entropy.c src/w9x_pem.c \
           src/w9x_http.c src/w9x_sntp.c src/w9x_fetch.c src/w9x_gunzip.c \
           src/w9x_miniz.c src/ca_bundle_data.c
PORTABLE_SRC := src/w9x_sha256.c src/w9x_entropy.c src/w9x_pem.c \
                src/w9x_http.c src/w9x_sntp.c src/ca_bundle_data.c

# wolfSSL: compile every top-level source file. Files that are #included by
# others, or belong to disabled features, compile to nothing thanks to
# WOLFSSL_IGNORE_FILE_WARN and the feature macros in config/user_settings.h.
WOLF_SRC := $(sort $(wildcard $(WOLFSSL_DIR)/src/*.c) \
                   $(wildcard $(WOLFSSL_DIR)/wolfcrypt/src/*.c))

INCLUDES := -Iinclude -Isrc -Iconfig -I$(WOLFSSL_DIR)
DEFINES  := -DWOLFSSL_USER_SETTINGS

# ---------------------------------------------------------------------------
ifeq ($(TARGET),posix)
  CC       ?= cc
  AR       ?= ar
  CFLAGS   ?= -O2 -g
  CFLAGS   += -Wall -Wextra -Wno-unused-parameter -pthread
  PLAT_SRC := src/platform_posix.c
  EXE      :=
  LIBFILE  := $(OUT)/libw9xtls.a
  LDLIBS   := -pthread
  OBJEXT   := o
  ARCHIVE   = $(AR) rcs $@ $^
  LINK      = $(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

else ifeq ($(TARGET),mingw)
  CC       := i686-w64-mingw32-gcc
  AR       := i686-w64-mingw32-ar
  # i586 = Pentium. -D__USE_MINGW_ANSI_STDIO=0 keeps printf in MSVCRT.DLL
  # (MinGW's own stdio pulls in functions Win9x's MSVCRT lacks).
  CFLAGS   ?= -O2
  CFLAGS   += -march=i586 -mtune=pentium -D__USE_MINGW_ANSI_STDIO=0 \
              -D_WIN32_WINNT=0x0400 -DWINVER=0x0400 -Wall -Wno-unused-parameter
  PLAT_SRC := src/platform_win32.c
  EXE      := .exe
  LIBFILE  := $(OUT)/libw9xtls.a
  LDLIBS   := -static -static-libgcc -lws2_32 -ladvapi32 -luser32 -lkernel32
  OBJEXT   := o
  ARCHIVE   = $(AR) rcs $@ $^
  LINK      = $(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

else ifeq ($(TARGET),watcom)
  # Open Watcom v2: set WATCOM and put its host binaries on PATH first,
  # e.g. on Apple Silicon:  export WATCOM=/opt/watcom PATH=$WATCOM/armo64:$PATH
  #                         export INCLUDE=$WATCOM/h:$WATCOM/h/nt
  CC       := owcc
  # -bnt: Win32 console target (runs on Win95/98/ME and NT).
  # -march=i586: Pentium code generation; use i486 for 486 machines.
  CFLAGS   ?= -O2
  # -wcd=202: silence "defined but not referenced" for wolfSSL's static
  # inline helpers in headers (hundreds of lines of noise otherwise).
  # -mthreads: the multithreaded C runtime (W9XPROXY runs a thread per
  # browser connection, and wolfSSL's locks need it).
  CFLAGS   += -bnt -mthreads -march=i586 -std=c99 -Wall -fno-short-enum -Wc,-wcd=202
  PLAT_SRC := src/platform_win32.c
  EXE      := .exe
  LIBFILE  := $(OUT)/w9xtls.lib
  LDLIBS   := ws2_32.lib advapi32.lib user32.lib kernel32.lib
  OBJEXT   := obj
  ARCHIVE   = rm -f $@ && wlib -q -n -b $@ $(addprefix +,$^)
  LINK      = $(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)
  # W9XTLS.DLL: the same sources compiled for a DLL target (-bnt_dll).
  DLL_CFLAGS = $(subst -bnt ,-bnt_dll ,$(CFLAGS))

else
  $(error unknown TARGET '$(TARGET)'; use posix, mingw or watcom)
endif

ALL_LIB_SRC := $(LIB_SRC) $(PLAT_SRC) $(WOLF_SRC)
LIB_OBJ     := $(patsubst %.c,$(OBJ)/%.$(OBJEXT),$(ALL_LIB_SRC))
TOOL_OBJ    := $(OBJ)/tools/w9xget.$(OBJEXT)
W9XGET      := $(OUT)/w9xget$(EXE)
PROXY_OBJ   := $(OBJ)/tools/w9xproxy.$(OBJEXT)
W9XPROXY    := $(OUT)/w9xproxy$(EXE)

# W9XPTRAY: the same proxy as a tray icon (Windows programs only).
ifneq ($(filter watcom mingw,$(TARGET)),)
  TRAY_OBJ := $(OBJ)/tools/w9xproxy_traymain.$(OBJEXT) $(OBJ)/tools/w9xproxy_tray.$(OBJEXT)
  W9XPTRAY := $(OUT)/w9xptray$(EXE)
  ifeq ($(TARGET),watcom)
    TRAY_LINK = $(CC) $(subst -bnt ,-bnt_win ,$(CFLAGS)) -o $@ $^ $(LDLIBS) shell32.lib
  else
    TRAY_LINK = $(CC) $(CFLAGS) -mwindows -o $@ $^ $(LDLIBS) -lshell32
  endif
endif

.PHONY: fuzz fuzz-smoke miniz-check bench tsan-test
.PHONY: all lib tool dll test unit tls-test proxy-test c89check check-imports cas clean \
        wolfssl-check iso

all: wolfssl-check $(W9XGET) $(W9XPROXY) $(W9XPTRAY) $(LIBFILE)

lib: wolfssl-check $(LIBFILE)
tool: wolfssl-check $(W9XGET) $(W9XPROXY) $(W9XPTRAY)

wolfssl-check: miniz-check
	@test -f $(WOLFSSL_DIR)/wolfssl/ssl.h || { \
	  echo "wolfSSL not found in $(WOLFSSL_DIR)."; \
	  echo "Run: scripts/fetch_wolfssl.sh"; exit 1; }

miniz-check:
	@test -f third_party/miniz/miniz.c || { \
	  echo "miniz not found in third_party/miniz (it is part of this repository;"; \
	  echo "see third_party/miniz/README.md)."; exit 1; }

# Set V=1 to see full command lines.
ifeq ($(V),1)
  Q :=
else
  Q := @
endif

# Header dependencies (kept simple: no compiler-generated .d files, since
# Open Watcom's differ). Settings changes rebuild everything; our own
# headers rebuild our own code.
OWN_OBJ  := $(patsubst %.c,$(OBJ)/%.$(OBJEXT),$(LIB_SRC) $(PLAT_SRC)) $(TOOL_OBJ) $(PROXY_OBJ) $(TRAY_OBJ)
$(LIB_OBJ) $(TOOL_OBJ) $(PROXY_OBJ) $(TRAY_OBJ): config/user_settings.h
$(TRAY_OBJ): tools/w9xproxy_tray.h
$(OWN_OBJ): $(wildcard include/*.h src/*.h)

$(OBJ)/%.$(OBJEXT): %.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC      $<")
	$(Q)$(CC) $(CFLAGS) $(INCLUDES) $(DEFINES) -c -o $@ $<

# ---- W9XTLS.DLL --------------------------------------------------------------
# Exports plain names (w9xtls_connect, ...) for the __stdcall functions; the
# import library maps the decorated C symbols (_w9xtls_connect@16) to them,
# so C programs, Visual Basic and Delphi all find the same names.
DLL_OUT    := $(OUT)/dll
DLL_FILE   := $(DLL_OUT)/w9xtls.dll
DLL_TEST   := $(DLL_OUT)/w9xdllt$(EXE)

# One generator run writes all three files (no grouped targets: macOS ships
# GNU make 3.81).
$(DLL_OUT)/w9xtls_exports.lnk: include/w9xtls.h scripts/dll_exports.py
	$(Q)python3 scripts/dll_exports.py gen $(DLL_OUT)
$(DLL_OUT)/w9xtls_implib.lbc $(DLL_OUT)/W9XTLS.DEF: $(DLL_OUT)/w9xtls_exports.lnk
	@:

ifeq ($(TARGET),watcom)
# Open Watcom: the sources compiled again for a DLL target (-bnt_dll).
DLL_OBJ    := $(patsubst %.c,$(OUT)/objdll/%.$(OBJEXT),$(ALL_LIB_SRC))
DLL_IMPLIB := $(DLL_OUT)/w9xtls_dll.lib

$(DLL_OBJ): config/user_settings.h
$(patsubst %.c,$(OUT)/objdll/%.$(OBJEXT),$(LIB_SRC) $(PLAT_SRC)): $(wildcard include/*.h src/*.h)

$(OUT)/objdll/%.$(OBJEXT): %.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC(dll) $<")
	$(Q)$(CC) $(DLL_CFLAGS) $(INCLUDES) $(DEFINES) -c -o $@ $<

$(DLL_FILE): $(DLL_OBJ) $(DLL_OUT)/w9xtls_exports.lnk
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(CC) -bnt_dll -o $@ $(DLL_OBJ) $(LDLIBS) -Wl,@$(DLL_OUT)/w9xtls_exports.lnk

$(DLL_IMPLIB): $(DLL_OUT)/w9xtls_implib.lbc
	@$(if $(Q),echo "  IMPLIB  $@")
	$(Q)rm -f $@ && wlib -q -n $@ @$(DLL_OUT)/w9xtls_implib.lbc

$(DLL_TEST): tests/win9x/dlltest.c $(DLL_IMPLIB) include/w9xtls.h
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(CC) $(CFLAGS) -Iinclude -o $@ tests/win9x/dlltest.c $(DLL_IMPLIB) kernel32.lib

else ifeq ($(TARGET),mingw)
# MinGW-w64: the static library's objects need nothing different. W9XTLS.DEF
# lists the decorated names (w9xtls_connect@16); --kill-at exports them
# without the @16, and dlltool -k builds the matching import library.
DLL_OBJ    := $(LIB_OBJ)
DLL_IMPLIB := $(DLL_OUT)/libw9xtls_dll.a
DLLTOOL    := i686-w64-mingw32-dlltool

# W9XTLS.DEF has CRLF line endings for Windows users; GNU ld and dlltool
# get an LF copy.
$(DLL_OUT)/w9xtls_mingw.def: $(DLL_OUT)/W9XTLS.DEF
	$(Q)tr -d '\r' < $< > $@

$(DLL_FILE): $(DLL_OBJ) $(DLL_OUT)/w9xtls_mingw.def
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(CC) $(CFLAGS) -shared -o $@ $(DLL_OBJ) $(DLL_OUT)/w9xtls_mingw.def \
	    -Wl,--kill-at -static-libgcc -lws2_32 -ladvapi32 -luser32 -lkernel32

$(DLL_IMPLIB): $(DLL_OUT)/w9xtls_mingw.def
	@$(if $(Q),echo "  IMPLIB  $@")
	$(Q)$(DLLTOOL) -k -d $(DLL_OUT)/w9xtls_mingw.def -D W9XTLS.DLL -l $@

$(DLL_TEST): tests/win9x/dlltest.c $(DLL_IMPLIB) include/w9xtls.h
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(CC) $(CFLAGS) -Iinclude -o $@ tests/win9x/dlltest.c $(DLL_IMPLIB) \
	    -static -static-libgcc -lkernel32
endif

dll: wolfssl-check
ifneq ($(filter watcom mingw,$(TARGET)),)
	$(MAKE) TARGET=$(TARGET) $(DLL_FILE) $(DLL_IMPLIB) $(DLL_TEST)
	python3 scripts/dll_exports.py check $(DLL_FILE)
	python3 scripts/check_win9x_imports.py $(DLL_FILE) $(DLL_TEST)
else
	@echo "W9XTLS.DLL is a Windows build: make TARGET=watcom dll (or TARGET=mingw)"; exit 1
endif

$(LIBFILE): $(LIB_OBJ)
	@$(if $(Q),echo "  AR      $@")
	$(Q)$(ARCHIVE)

$(W9XGET): $(TOOL_OBJ) $(LIB_OBJ)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

$(W9XPROXY): $(PROXY_OBJ) $(LIB_OBJ)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

$(OBJ)/tools/w9xproxy_traymain.$(OBJEXT): tools/w9xproxy.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC      $< (tray)")
	$(Q)$(CC) $(CFLAGS) $(INCLUDES) $(DEFINES) -DW9XPROXY_TRAY -c -o $@ $<

$(W9XPTRAY): $(TRAY_OBJ) $(LIB_OBJ)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(TRAY_LINK)

# ---- Benchmarks (Phase 3 profiling) -----------------------------------------
# w9xbench: times the handshake's crypto with the shipped configuration.
# The "4k" variants are the same programs built with WOLFSSL_SP_4096 (the
# dedicated RSA-4096 code), to measure whether it is worth its size.
BENCH_OBJ   := $(OBJ)/tools/w9xbench.$(OBJEXT)
W9XBENCH    := $(OUT)/w9xbench$(EXE)
OBJ4K       := $(OUT)/obj4k
LIB_OBJ4K   := $(patsubst %.c,$(OBJ4K)/%.$(OBJEXT),$(ALL_LIB_SRC))
W9XB4K      := $(OUT)/w9xb4k$(EXE)
W9XGET4K    := $(OUT)/w9xget4k$(EXE)

$(BENCH_OBJ): config/user_settings.h $(wildcard include/*.h src/*.h)
$(LIB_OBJ4K): config/user_settings.h

$(OBJ4K)/%.$(OBJEXT): %.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC(4k)  $<")
	$(Q)$(CC) $(CFLAGS) $(INCLUDES) $(DEFINES) -DWOLFSSL_SP_4096 -c -o $@ $<

$(W9XBENCH): $(BENCH_OBJ) $(LIB_OBJ)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

$(W9XB4K): $(OBJ4K)/tools/w9xbench.$(OBJEXT) $(LIB_OBJ4K)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

$(W9XGET4K): $(OBJ4K)/tools/w9xget.$(OBJEXT) $(LIB_OBJ4K)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

bench: wolfssl-check $(W9XBENCH) $(W9XB4K) $(W9XGET4K)
ifneq ($(filter watcom mingw,$(TARGET)),)
	python3 scripts/check_win9x_imports.py $(W9XBENCH) $(W9XB4K) $(W9XGET4K)
endif

# ---------------------------------------------------------------------------
# Tests (native only)

UNIT_SRC := tests/unit_tests.c $(PORTABLE_SRC) src/platform_posix.c
UNIT_BIN := build/posix/unit_tests

test unit: $(UNIT_BIN)
	$(UNIT_BIN)
	python3 tests/test_sntp.py build/posix/sntp_probe
	python3 tests/test_gunzip.py build/posix/gunzip_probe
	python3 tests/test_check_imports.py
	python3 tests/test_ca_bundle.py
	python3 tests/test_dll_exports.py

$(UNIT_BIN): $(UNIT_SRC) tests/sntp_probe.c tests/gunzip_probe.c src/w9x_gunzip.c \
		src/w9x_miniz.c $(wildcard include/*.h src/*.h) | miniz-check
	@mkdir -p build/posix
	$(CC) -O1 -g -Wall -Wextra -Isrc -Iinclude -o $@ $(UNIT_SRC)
	$(CC) -O1 -g -Wall -Wextra -Isrc -Iinclude -o build/posix/sntp_probe \
	   tests/sntp_probe.c src/w9x_sntp.c src/platform_posix.c \
	   src/w9x_entropy.c src/w9x_sha256.c
	$(CC) -O1 -g -Wall -Wextra -Isrc -o build/posix/gunzip_probe \
	   tests/gunzip_probe.c src/w9x_gunzip.c src/w9x_miniz.c

# ---- Fuzzing (native) --------------------------------------------------------
# fuzz-smoke: every target with AddressSanitizer + UBSan, over its seed
#             corpus plus random mutations (works with gcc or clang).
# fuzz:       coverage-guided libFuzzer runs (clang), FUZZ_TIME seconds each.
FUZZ_TARGETS := http pem sntp url gunzip
FUZZ_SRC_http := src/w9x_http.c
FUZZ_SRC_pem  := src/w9x_pem.c
FUZZ_SRC_sntp := src/w9x_sntp.c src/platform_posix.c src/w9x_entropy.c src/w9x_sha256.c
FUZZ_SRC_url  := src/w9x_http.c
FUZZ_SRC_gunzip := src/w9x_gunzip.c src/w9x_miniz.c
FUZZ_FLAGS    := -g -O1 -Isrc -Iinclude -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_ITERS    ?= 20000
FUZZ_TIME     ?= 60
FUZZ_CC       ?= clang

fuzz-smoke:
	@mkdir -p build/fuzz
	@set -e; for t in $(FUZZ_TARGETS); do \
	  case $$t in http) src="$(FUZZ_SRC_http)";; pem) src="$(FUZZ_SRC_pem)";; \
	    sntp) src="$(FUZZ_SRC_sntp)";; url) src="$(FUZZ_SRC_url)";; \
	    gunzip) src="$(FUZZ_SRC_gunzip)";; esac; \
	  $(CC) $(FUZZ_FLAGS) -o build/fuzz/smoke_$$t tests/fuzz/fuzz_$$t.c \
	    tests/fuzz/standalone.c $$src; \
	  build/fuzz/smoke_$$t -n $(FUZZ_ITERS) tests/fuzz/corpus/$$t/*; \
	done

fuzz:
	@mkdir -p build/fuzz
	@set -e; for t in $(FUZZ_TARGETS); do \
	  case $$t in http) src="$(FUZZ_SRC_http)";; pem) src="$(FUZZ_SRC_pem)";; \
	    sntp) src="$(FUZZ_SRC_sntp)";; url) src="$(FUZZ_SRC_url)";; \
	    gunzip) src="$(FUZZ_SRC_gunzip)";; esac; \
	  $(FUZZ_CC) $(FUZZ_FLAGS) -fsanitize=fuzzer -o build/fuzz/fuzz_$$t \
	    tests/fuzz/fuzz_$$t.c $$src; \
	  mkdir -p build/fuzz/corpus_$$t; \
	  build/fuzz/fuzz_$$t -max_total_time=$(FUZZ_TIME) -max_len=16384 \
	    -artifact_prefix=build/fuzz/crash_$${t}_ build/fuzz/corpus_$$t tests/fuzz/corpus/$$t; \
	done

tls-test:
	$(MAKE) TARGET=posix all
	$(CC) -O1 -g -Wall -Wextra -Iinclude -o build/posix/fetch_test tests/fetch_test.c \
	   build/posix/libw9xtls.a
	$(CC) -O1 -g -Wall -Wextra -Iinclude -o build/posix/clock_test tests/clock_test.c \
	   build/posix/libw9xtls.a
	$(CC) -O1 -g -Wall -Wextra -pthread -Iinclude -o build/posix/thread_test \
	   tests/thread_test.c build/posix/libw9xtls.a
	sh tests/tls_local.sh build/posix/w9xget

# The same end-to-end tests with everything built under ThreadSanitizer:
# reports any data race between threads (thread_test, W9XPROXY's workers).
TSAN_FLAGS ?= -O1 -g -fsanitize=thread
tsan-test:
	$(MAKE) TARGET=posix OUT=build/tsan CFLAGS="$(TSAN_FLAGS)" all
	$(CC) $(TSAN_FLAGS) -pthread -Iinclude -o build/tsan/fetch_test tests/fetch_test.c \
	   build/tsan/libw9xtls.a
	$(CC) $(TSAN_FLAGS) -pthread -Iinclude -o build/tsan/thread_test tests/thread_test.c \
	   build/tsan/libw9xtls.a
	TSAN_OPTIONS="halt_on_error=1 exitcode=66" sh tests/tls_local.sh build/tsan/w9xget
	TSAN_OPTIONS="halt_on_error=1 exitcode=66" python3 tests/test_proxy.py build/tsan/w9xproxy

proxy-test:
	$(MAKE) TARGET=posix tool
	python3 tests/test_proxy.py build/posix/w9xproxy

c89check:
	@for f in $(PORTABLE_SRC) src/platform_posix.c src/w9x_fetch.c src/w9x_gunzip.c; do \
	  echo "c89: $$f"; \
	  cc -std=c89 -pedantic -Werror -Wall -Wextra -Wdeclaration-after-statement \
	     -Isrc -Iinclude -c -o /dev/null $$f || exit 1; \
	done

check-imports: $(W9XGET) $(W9XPROXY) $(W9XPTRAY)
	python3 scripts/check_win9x_imports.py $(W9XGET) $(W9XPROXY) $(W9XPTRAY)

cas:
	python3 scripts/ca_bundle.py generate

iso: $(W9XGET) $(W9XPROXY)
	sh scripts/make_transfer_iso.sh $(OUT)

clean:
	rm -rf build
