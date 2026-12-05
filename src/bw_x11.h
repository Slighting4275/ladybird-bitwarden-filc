#ifndef BW_X11_H
#define BW_X11_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    BW_EV_NONE = 0,
    BW_EV_CLOSE,
    BW_EV_EXPOSE,
    BW_EV_RESIZE,
    BW_EV_PARENT_RESIZE,
    BW_EV_PARENT_DESTROY,
    BW_EV_PARENT_SUBSTRUCT,
    BW_EV_MOUSE_DOWN,
    BW_EV_MOUSE_UP,
    BW_EV_MOUSE_MOVE,
    BW_EV_SCROLL,
    BW_EV_KEY
} bw_x11_ev_type_t;

typedef enum {
    BW_KEY_CHAR = 0,
    BW_KEY_BACKSPACE,
    BW_KEY_DELETE,
    BW_KEY_RETURN,
    BW_KEY_TAB,
    BW_KEY_ESCAPE,
    BW_KEY_UP,
    BW_KEY_DOWN,
    BW_KEY_LEFT,
    BW_KEY_RIGHT,
    BW_KEY_HOME,
    BW_KEY_END,
    BW_KEY_PAGE_UP,
    BW_KEY_PAGE_DOWN
} bw_x11_key_t;

typedef struct {
    bw_x11_ev_type_t type;
    uint32_t window;
    int x;
    int y;
    int width;
    int height;
    int button;      /* 1=left, 2=middle, 3=right */
    int scroll_dir;  /* -1=up, +1=down */
    bw_x11_key_t key;
    char ch;
    bool shift;
    bool ctrl;
} bw_x11_event_t;

typedef struct bw_x11_conn bw_x11_conn_t;

typedef struct {
    bw_x11_conn_t *conn;
    uint32_t win_id;
    uint32_t gc_id;
    uint32_t parent_id;
    int x;
    int y;
    int width;
    int height;
    bool mapped;
    uint32_t *pixels;
} bw_x11_surface_t;

bw_x11_conn_t *bw_x11_connect(char *err_buf, size_t err_cap);
/* Connected-fd seam: takes ownership of an already-connected X11 socket fd,
   runs the X11 handshake + atom interning, and returns a live handle. */
bw_x11_conn_t *bw_x11_connect_fd(int fd, int disp_num, bool use_xauth, char *err_buf, size_t err_cap);
void bw_x11_disconnect(bw_x11_conn_t *c);
uint32_t bw_x11_root(const bw_x11_conn_t *c);
bool bw_x11_is_closed(const bw_x11_conn_t *c);
bool bw_x11_has_xtest(const bw_x11_conn_t *c);

bool bw_x11_find_ladybird(bw_x11_conn_t *c, uint32_t *out_xid, int *out_w, int *out_h);
int bw_x11_detect_chrome_height(bw_x11_conn_t *c, uint32_t lb_xid, int lb_w);
bool bw_x11_get_geometry(bw_x11_conn_t *c, uint32_t xid, int *out_x, int *out_y, int *out_w, int *out_h);
char *bw_x11_get_window_title(bw_x11_conn_t *c, uint32_t xid);
/* A STRING property of the root window (e.g. "AT_SPI_BUS"), or NULL. Caller frees. */
char *bw_x11_get_root_string(bw_x11_conn_t *c, const char *prop_name);
bool bw_x11_watch_window(bw_x11_conn_t *c, uint32_t xid);

bw_x11_surface_t *bw_x11_surface_create(bw_x11_conn_t *c,
                                        uint32_t parent_xid,
                                        int x, int y,
                                        int width, int height,
                                        const char *title,
                                        bool initially_mapped);
void bw_x11_surface_destroy(bw_x11_surface_t *s);
bool bw_x11_surface_show(bw_x11_surface_t *s);
bool bw_x11_surface_hide(bw_x11_surface_t *s);
bool bw_x11_surface_raise(bw_x11_surface_t *s);
bool bw_x11_surface_move_resize(bw_x11_surface_t *s, int x, int y, int width, int height);
bool bw_x11_surface_present(bw_x11_surface_t *s);
bool bw_x11_set_focus(bw_x11_conn_t *c, uint32_t xid);

/* Native pure-C23 X11 CLIPBOARD ownership & paste (zero external xclip/xsel forks!) */
bool bw_x11_clipboard_set(bw_x11_conn_t *c, uint32_t owner_win, const char *text);
void bw_x11_clipboard_clear(bw_x11_conn_t *c);
char *bw_x11_clipboard_get(bw_x11_conn_t *c, uint32_t requestor_win);

/* Pure-C23 X11 XTEST synthetic typing for autofilling attached Ladybird windows. */
bool bw_x11_type_text(bw_x11_conn_t *c, const char *text);
bool bw_x11_press_tab(bw_x11_conn_t *c);

bool bw_x11_poll(bw_x11_conn_t *c,
                 uint32_t watched_parent,
                 bw_x11_surface_t **surfaces,
                 size_t surface_count,
                 int timeout_ms,
                 bw_x11_event_t *out_ev,
                 bool *out_closed);

#endif
