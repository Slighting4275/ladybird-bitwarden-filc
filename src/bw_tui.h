#ifndef BW_TUI_H
#define BW_TUI_H

#include "bw_ladybird.h"
#include "bw_types.h"

int bw_tui_run(bw_vault_t *vault,
               bw_lb_conn_t *lb,
               const char *db_path);

#endif
