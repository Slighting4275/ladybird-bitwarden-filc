#ifndef BW_GUI_H
#define BW_GUI_H

#include "bw_ladybird.h"
#include "bw_types.h"

#include <stdbool.h>
#include <stdint.h>

#define BW_EXIT_USER_DETACH 42

typedef struct {
    const char *db_path;
    const char *initial_server;
    const char *initial_email;
    const char *initial_url;
    const char *profile_name;
    const char *profile_path;
    int webdriver_port;
    int devtools_port;
    bool standalone;             /* Force standalone window instead of embedding in Ladybird */
    bool start_collapsed;        /* Start as toolbar shield only until user clicks it */
    bool auto_attach_devtools;
    bool headless_smoke_frames;  /* For automated X11 smoke testing */
    uint32_t *out_lb_xid;        /* Optional: receives the Ladybird window id attached to */
    bool key_link;               /* key_fd links to the watch daemon (see bw_keyhold.h) */
    int key_fd;                  /* every lock/unlock is reported there */
} bw_gui_opts_t;

int bw_gui_run(bw_vault_t *vault,
               bw_lb_conn_t *lb,
               const bw_gui_opts_t *opts);

#endif
