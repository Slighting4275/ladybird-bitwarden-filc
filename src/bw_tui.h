#ifndef BW_TUI_H
#define BW_TUI_H

#include "bw_ladybird.h"
#include "bw_types.h"

#include <stdbool.h>

typedef bool (*bw_sync_cb_t)(bw_vault_t *vault, const char *db_path, char *status_buf, size_t cap);

int bw_tui_run(bw_vault_t *vault,
               bw_lb_conn_t *lb,
               const char *db_path,
               bw_sync_cb_t on_sync);

#endif
