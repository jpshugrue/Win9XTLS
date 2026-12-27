/*
 * w9xproxy_tray.h -- the tray-icon front end of W9XPTRAY.EXE.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef W9XPROXY_TRAY_H
#define W9XPROXY_TRAY_H

/* In w9xproxy.c (built with -DW9XPROXY_TRAY): */
int  proxy_main(int argc, char **argv);   /* sets up, then calls tray_run  */
void proxy_get_stats(unsigned long *requests, int *active);
void proxy_save_seed(void);

/* In w9xproxy_tray.c: */
void tray_message(const char *text);      /* message box (startup errors)  */
int  tray_run(unsigned short port, const char *host);  /* until Exit      */

#endif
