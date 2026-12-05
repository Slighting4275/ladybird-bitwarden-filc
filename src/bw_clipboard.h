#ifndef BW_CLIPBOARD_H
#define BW_CLIPBOARD_H

/* Cross-display CLI/TUI clipboard helper (wl-copy -> xclip -> xsel -> OSC 52). */

#include <stdbool.h>

bool bw_clipboard_copy(const char *text);

#endif
