#ifndef BW_LADYBIRD_H
#define BW_LADYBIRD_H

#include "bw_types.h"

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

typedef enum {
    BW_LB_NONE = 0,
    BW_LB_WEBDRIVER = 1,
    BW_LB_DEVTOOLS = 2
} bw_lb_mode_t;

/* Optional WebDriver HTTP transport seam for in-memory testing.
   When set on bw_lb_conn_t, wd_request delegates to this callback instead of libcurl.
   Returns HTTP status (200..299 on success) and heap-allocated JSON body in *out_body. */
typedef bool (*bw_lb_wd_transport_fn)(void *ctx,
                                      const char *method,
                                      const char *path,
                                      const char *json_body,
                                      long *out_status,
                                      char **out_body);

typedef struct {
    bw_lb_mode_t mode;
    char host[128];
    int port;
    pid_t driver_pid;
    bool owns_driver;
    char *session_id;
    int devtools_fd;
    char last_error[256];
    bw_lb_wd_transport_fn wd_transport;
    void *wd_transport_ctx;
} bw_lb_conn_t;

void bw_lb_init(bw_lb_conn_t *c);
void bw_lb_close(bw_lb_conn_t *c);

bool bw_lb_launch_webdriver(bw_lb_conn_t *c,
                            const char *driver_bin,
                            int port,
                            bool headless,
                            const char *profile_name,
                            const char *profile_path,
                            const char *initial_url);

bool bw_lb_connect_webdriver(bw_lb_conn_t *c,
                             const char *host,
                             int port,
                             const char *existing_session_id);

bool bw_lb_connect_devtools(bw_lb_conn_t *c,
                            const char *host,
                            int port);
/* Connected-fd seam: takes ownership of a connected stream fd, performs the DevTools
   RDP root greeting handshake, and switches c into BW_LB_DEVTOOLS mode. */
bool bw_lb_connect_devtools_fd(bw_lb_conn_t *c, int fd);

bool bw_lb_navigate(bw_lb_conn_t *c, const char *url);

bool bw_lb_list_tabs(bw_lb_conn_t *c,
                     bw_browser_tab_t **out_tabs,
                     size_t *out_count);

void bw_lb_free_tabs(bw_browser_tab_t *tabs, size_t count);

bool bw_lb_get_active_tab(bw_lb_conn_t *c, bw_browser_tab_t *out_tab);
/* Which of the DevTools tabs is the one shown in the Ladybird window with this title?
   Ladybird's DevTools reply does not say which tab is selected, so the window title is
   the only evidence. Returns the tab index, or -1 when it cannot be told. */
long bw_lb_pick_tab_for_title(const bw_browser_tab_t *tabs, size_t count,
                              const char *x11_window_title);

bool bw_lb_find_active_tab_by_title(bw_lb_conn_t *c,
                                    const char *x11_window_title,
                                    bw_browser_tab_t *out_tab);

bool bw_lb_detect_form_fields(bw_lb_conn_t *c,
                              bool capture_values,
                              bw_form_fields_t *out_fields);

void bw_lb_free_form_fields(bw_form_fields_t *f);

bool bw_lb_autofill(bw_lb_conn_t *c,
                    const char *username,
                    const char *password,
                    const char *totp_code,
                    int *out_filled_count);

/* TOTP-aware cipher autofill: generates and wipes any TOTP code internally, autofills
   the active page, and writes a user-facing status/error message into msg_buf. */
bool bw_lb_autofill_cipher(bw_lb_conn_t *c,
                           const bw_cipher_t *cipher,
                           char *msg_buf,
                           size_t msg_cap);

bool bw_lb_get_element_property(bw_lb_conn_t *c,
                                const char *elem_id,
                                const char *prop_name,
                                char **out_val);

#endif
