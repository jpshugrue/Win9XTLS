/*
 * w9x_miniz.c -- builds the decompression half of miniz (third_party/miniz,
 * MIT license) with Win9XTLS's settings. Only the raw inflate and CRC-32
 * code end up in the library: no compressor, zip archives, stdio or time.
 * SPDX-License-Identifier: GPL-3.0-or-later (this wrapper)
 */
#include "w9x_miniz.h"
#include "../third_party/miniz/miniz.c"
