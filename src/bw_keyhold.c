#include "bw_keyhold.h"
#include "bw_crypto.h"

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>

#define KH_MAGIC "BWK1"
#define KH_LEN (4 + 1 + 4 + BW_KEY_LEN + BW_KEY_LEN)

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void bw_keyhold_clear(bw_keyhold_rec_t *rec) {
    if (rec) bw_memzero(rec, sizeof(*rec));
}

bool bw_keyhold_send(int fd, const bw_keyhold_rec_t *rec) {
    if (fd < 0 || !rec) return false;
    uint8_t buf[KH_LEN] = {0};
    memcpy(buf, KH_MAGIC, 4);
    bool with_key = rec->has_key && rec->key.valid && rec->key.has_mac_key;
    buf[4] = with_key ? 1 : 0;
    put32(buf + 5, (uint32_t)(rec->timeout_min < 0 ? 0 : rec->timeout_min));
    if (with_key) {
        memcpy(buf + 9, rec->key.enc_key, BW_KEY_LEN);
        memcpy(buf + 9 + BW_KEY_LEN, rec->key.mac_key, BW_KEY_LEN);
    }
    ssize_t w;
    do { w = send(fd, buf, sizeof(buf), MSG_NOSIGNAL); } while (w < 0 && errno == EINTR);
    bw_memzero(buf, sizeof(buf));
    return w == (ssize_t)KH_LEN;
}

int bw_keyhold_recv(int fd, bw_keyhold_rec_t *rec, int timeout_ms) {
    bw_keyhold_clear(rec);
    if (fd < 0 || !rec) return -1;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int pr;
    do { pr = poll(&p, 1, timeout_ms); } while (pr < 0 && errno == EINTR);
    if (pr == 0) return 0;
    if (pr < 0 || (p.revents & (POLLERR | POLLNVAL))) return -1;
    if (!(p.revents & POLLIN)) return (p.revents & POLLHUP) ? -1 : 0;

    uint8_t buf[KH_LEN + 1];
    ssize_t r;
    do { r = recv(fd, buf, sizeof(buf), 0); } while (r < 0 && errno == EINTR);
    int rc = -1;
    if (r == (ssize_t)KH_LEN && memcmp(buf, KH_MAGIC, 4) == 0 && buf[4] <= 1) {
        rec->has_key = buf[4] == 1;
        rec->timeout_min = (int)get32(buf + 5);
        if (rec->has_key) {
            memcpy(rec->key.enc_key, buf + 9, BW_KEY_LEN);
            memcpy(rec->key.mac_key, buf + 9 + BW_KEY_LEN, BW_KEY_LEN);
            rec->key.has_mac_key = true;
            rec->key.valid = true;
        }
        rc = 1;
    }
    bw_memzero(buf, sizeof(buf));
    return rc;
}

void bw_keyhold_harden_process(void) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit no_core = { 0, 0 };
    setrlimit(RLIMIT_CORE, &no_core);
}
