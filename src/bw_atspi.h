#ifndef BW_ATSPI_H
#define BW_ATSPI_H

/* The address of the tab shown in a Ladybird window, read from its address bar over the
   desktop accessibility bus (AT-SPI, a D-Bus bus). Ladybird's Qt UI publishes its widgets
   there when started with QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1, which ladybird-launcher sets.
   This needs no DevTools server, so Ladybird shows no "DevTools is enabled" banner and no
   local debug port is open. A minimal D-Bus client in plain C: no libdbus. */

#include <stdbool.h>
#include <stddef.h>

typedef struct bw_atspi bw_atspi_t;

typedef enum {
    BW_ATSPI_URL = 0,    /* out holds the shown tab's URL */
    BW_ATSPI_EDITING,    /* the address bar has focus: its text is being typed, not the page */
    BW_ATSPI_EMPTY,      /* found, but the bar is empty (e.g. a new tab) */
    BW_ATSPI_NOT_FOUND,  /* no Ladybird window with that title on the bus */
    BW_ATSPI_ERROR       /* the bus connection failed; reconnect later */
} bw_atspi_result_t;

/* Discover the AT-SPI bus address without X11 (AT_SPI_BUS_ADDRESS -> session D-Bus
   org.a11y.Bus.GetAddress -> $XDG_RUNTIME_DIR/at-spi/bus[_0]). Works on Wayland and X11. */
bool bw_atspi_discover_bus_address(char *out, size_t cap);

/* address: a D-Bus address such as the X root window's AT_SPI_BUS property
   ("unix:path=/run/user/1000/at-spi/bus_0,guid=..."). NULL on failure. */
bw_atspi_t *bw_atspi_connect(const char *address, char *err, size_t err_cap);

/* Connected-fd seam: takes ownership of an already-connected AF_UNIX socket fd,
   runs the SASL EXTERNAL + D-Bus Hello handshake, and returns a live handle. */
bw_atspi_t *bw_atspi_connect_fd(int fd, char *err, size_t err_cap);
void bw_atspi_close(bw_atspi_t *a);

/* The URL in the address bar of the visible tab of the Ladybird window whose title is
   window_title (the X11 _NET_WM_NAME; NULL or no exact match: the only Ladybird window). */
bw_atspi_result_t bw_atspi_ladybird_url(bw_atspi_t *a, const char *window_title,
                                        char *out, size_t cap);

/* Address-bar text to a URL: Ladybird hides "https://", so text without a scheme gets it
   back. False for empty text. */
bool bw_atspi_bar_text_to_url(const char *text, char *out, size_t cap);

#endif
