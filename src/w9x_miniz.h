/*
 * w9x_miniz.h -- miniz configured for Win9XTLS (decompression only).
 * Include this instead of miniz.h so the settings always match.
 * SPDX-License-Identifier: GPL-3.0-or-later (this wrapper)
 */
#ifndef W9X_MINIZ_H
#define W9X_MINIZ_H

#define MINIZ_NO_DEFLATE_APIS          /* no compressor                  */
#define MINIZ_NO_ARCHIVE_APIS          /* no zip files                   */
#define MINIZ_NO_STDIO
#define MINIZ_NO_TIME
#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES /* only mz_* names: no clash with
                                          a program's own zlib          */
#include "../third_party/miniz/miniz.h"

#endif
