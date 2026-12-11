# Win98TLS -- GNU make build for every target, run from macOS or Linux.
# SPDX-License-Identifier: GPL-3.0-or-later
#
#   make                      native build (macOS/Linux) for fast testing
#   make test                 unit tests (no network, no wolfSSL needed)
#   make tls-test             end-to-end TLS 1.2/1.3 tests against a local
#                             `openssl s_server` (needs wolfSSL fetched)
#   make TARGET=watcom        Windows 98 build with Open Watcom v2 (owcc)
#   make TARGET=mingw         Windows 98 build with i686-w64-mingw32-gcc
#   make TARGET=watcom check-imports   verify the .exe only uses Win98 APIs
#   make c89check             compile portable sources as strict C89
#   make cas                  regenerate src/ca_bundle_data.c
#
# Outputs go to build/<target>/: libw98tls.a (or w98tls.lib) and w98get[.exe]

TARGET      ?= posix
WOLFSSL_DIR ?= third_party/wolfssl
OUT         := build/$(TARGET)
OBJ         := $(OUT)/obj

LIB_SRC := src/w98tls.c src/w98_sha256.c src/w98_entropy.c src/w98_pem.c \
           src/w98_http.c src/w98_sntp.c src/ca_bundle_data.c
PORTABLE_SRC := src/w98_sha256.c src/w98_entropy.c src/w98_pem.c \
                src/w98_http.c src/w98_sntp.c src/ca_bundle_data.c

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
  CFLAGS   += -Wall -Wextra -Wno-unused-parameter
  PLAT_SRC := src/platform_posix.c
  EXE      :=
  LIBFILE  := $(OUT)/libw98tls.a
  LDLIBS   :=
  OBJEXT   := o
  ARCHIVE   = $(AR) rcs $@ $^
  LINK      = $(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

else ifeq ($(TARGET),mingw)
  CC       := i686-w64-mingw32-gcc
  AR       := i686-w64-mingw32-ar
  # i586 = Pentium. -D__USE_MINGW_ANSI_STDIO=0 keeps printf in MSVCRT.DLL
  # (MinGW's own stdio pulls in functions Win98's MSVCRT lacks).
  CFLAGS   ?= -O2
  CFLAGS   += -march=i586 -mtune=pentium -D__USE_MINGW_ANSI_STDIO=0 \
              -D_WIN32_WINNT=0x0400 -DWINVER=0x0400 -Wall -Wno-unused-parameter
  PLAT_SRC := src/platform_win32.c
  EXE      := .exe
  LIBFILE  := $(OUT)/libw98tls.a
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
  CFLAGS   += -bnt -march=i586 -std=c99 -Wall -fno-short-enum -Wc,-wcd=202
  PLAT_SRC := src/platform_win32.c
  EXE      := .exe
  LIBFILE  := $(OUT)/w98tls.lib
  LDLIBS   := ws2_32.lib advapi32.lib user32.lib kernel32.lib
  OBJEXT   := obj
  ARCHIVE   = rm -f $@ && wlib -q -n -b $@ $(addprefix +,$^)
  LINK      = $(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

else
  $(error unknown TARGET '$(TARGET)'; use posix, mingw or watcom)
endif

ALL_LIB_SRC := $(LIB_SRC) $(PLAT_SRC) $(WOLF_SRC)
LIB_OBJ     := $(patsubst %.c,$(OBJ)/%.$(OBJEXT),$(ALL_LIB_SRC))
TOOL_OBJ    := $(OBJ)/tools/w98get.$(OBJEXT)
W98GET      := $(OUT)/w98get$(EXE)

.PHONY: all lib tool test unit tls-test c89check check-imports cas clean \
        wolfssl-check iso

all: wolfssl-check $(W98GET) $(LIBFILE)

lib: wolfssl-check $(LIBFILE)
tool: wolfssl-check $(W98GET)

wolfssl-check:
	@test -f $(WOLFSSL_DIR)/wolfssl/ssl.h || { \
	  echo "wolfSSL not found in $(WOLFSSL_DIR)."; \
	  echo "Run: scripts/fetch_wolfssl.sh"; exit 1; }

# Set V=1 to see full command lines.
ifeq ($(V),1)
  Q :=
else
  Q := @
endif

$(OBJ)/%.$(OBJEXT): %.c
	@mkdir -p $(dir $@)
	@$(if $(Q),echo "  CC      $<")
	$(Q)$(CC) $(CFLAGS) $(INCLUDES) $(DEFINES) -c -o $@ $<

$(LIBFILE): $(LIB_OBJ)
	@$(if $(Q),echo "  AR      $@")
	$(Q)$(ARCHIVE)

$(W98GET): $(TOOL_OBJ) $(LIB_OBJ)
	@$(if $(Q),echo "  LINK    $@")
	$(Q)$(LINK)

# ---------------------------------------------------------------------------
# Tests (native only)

UNIT_SRC := tests/unit_tests.c $(PORTABLE_SRC) src/platform_posix.c
UNIT_BIN := build/posix/unit_tests

test unit: $(UNIT_BIN)
	$(UNIT_BIN)
	python3 tests/test_sntp.py build/posix/sntp_probe
	python3 tests/test_check_imports.py
	python3 tests/test_ca_bundle.py

$(UNIT_BIN): $(UNIT_SRC) tests/sntp_probe.c
	@mkdir -p build/posix
	cc -O1 -g -Wall -Wextra -Isrc -Iinclude -o $@ $(UNIT_SRC)
	cc -O1 -g -Wall -Wextra -Isrc -Iinclude -o build/posix/sntp_probe \
	   tests/sntp_probe.c src/w98_sntp.c src/platform_posix.c \
	   src/w98_entropy.c src/w98_sha256.c

tls-test:
	$(MAKE) TARGET=posix tool
	sh tests/tls_local.sh build/posix/w98get

c89check:
	@for f in $(PORTABLE_SRC) src/platform_posix.c; do \
	  echo "c89: $$f"; \
	  cc -std=c89 -pedantic -Werror -Wall -Wextra -Wdeclaration-after-statement \
	     -Isrc -Iinclude -c -o /dev/null $$f || exit 1; \
	done

check-imports: $(W98GET)
	python3 scripts/check_win98_imports.py $(W98GET)

cas:
	python3 scripts/ca_bundle.py generate

iso: $(W98GET)
	sh scripts/make_transfer_iso.sh $(OUT)

clean:
	rm -rf build
