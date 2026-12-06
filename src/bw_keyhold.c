#include "bw_keyhold.h"
#include "bw_crypto.h"
#include "bw_session.h"
#include "bw_vault.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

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

bw_keyhold_recv_t bw_keyhold_recv(int fd, bw_keyhold_rec_t *rec, int timeout_ms) {
    bw_keyhold_clear(rec);
    if (fd < 0 || !rec) return BW_KH_RECV_ERR;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int pr;
    do { pr = poll(&p, 1, timeout_ms); } while (pr < 0 && errno == EINTR);
    if (pr == 0) return BW_KH_RECV_TIMEOUT;
    if (pr < 0 || (p.revents & (POLLERR | POLLNVAL))) return BW_KH_RECV_ERR;
    if (!(p.revents & POLLIN)) return (p.revents & POLLHUP) ? BW_KH_RECV_ERR : BW_KH_RECV_TIMEOUT;

    uint8_t buf[KH_LEN + 1];
    ssize_t r;
    do { r = recv(fd, buf, sizeof(buf), 0); } while (r < 0 && errno == EINTR);
    bw_keyhold_recv_t rc = BW_KH_RECV_ERR;
    if (r == (ssize_t)KH_LEN && memcmp(buf, KH_MAGIC, 4) == 0 && buf[4] <= 1) {
        rec->has_key = buf[4] == 1;
        rec->timeout_min = (int)get32(buf + 5);
        if (rec->has_key) {
            memcpy(rec->key.enc_key, buf + 9, BW_KEY_LEN);
            memcpy(rec->key.mac_key, buf + 9 + BW_KEY_LEN, BW_KEY_LEN);
            rec->key.has_mac_key = true;
            rec->key.valid = true;
        }
        rc = BW_KH_RECV_OK;
    }
    bw_memzero(buf, sizeof(buf));
    return rc;
}

void bw_keyhold_harden_process(void) {
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit no_core = { 0, 0 };
    setrlimit(RLIMIT_CORE, &no_core);
}

void bw_keyhold_holder_init(bw_keyhold_holder_t *h, time_t now) {
    if (!h) return;
    memset(h, 0, sizeof(*h));
    h->sock_fd = -1;
    h->idle_since = now;
}

void bw_keyhold_holder_attach_child(bw_keyhold_holder_t *h, int parent_fd) {
    if (!h) return;
    if (h->sock_fd >= 0) close(h->sock_fd);
    h->sock_fd = parent_fd;
    /* Always answer, so the instance never waits: the key or "none". */
    if (h->sock_fd >= 0) bw_keyhold_send(h->sock_fd, &h->held);
}

void bw_keyhold_holder_drain(bw_keyhold_holder_t *h) {
    if (!h || h->sock_fd < 0) return;
    for (;;) {
        bw_keyhold_rec_t rec;
        bw_keyhold_recv_t r = bw_keyhold_recv(h->sock_fd, &rec, 0);
        if (r == BW_KH_RECV_OK) {
            bw_keyhold_clear(&h->held);
            h->held = rec;
            bw_keyhold_clear(&rec);
            continue;
        }
        if (r == BW_KH_RECV_ERR) {
            close(h->sock_fd);
            h->sock_fd = -1;
        }
        break;
    }
}

void bw_keyhold_holder_on_child_exit(bw_keyhold_holder_t *h, time_t now) {
    if (!h) return;
    bw_keyhold_holder_drain(h);
    if (h->sock_fd >= 0) {
        close(h->sock_fd);
        h->sock_fd = -1;
    }
    h->idle_since = now;
}

void bw_keyhold_holder_tick_expiry(bw_keyhold_holder_t *h, bool child_running, time_t now) {
    if (!h || child_running || !h->held.has_key || h->held.timeout_min <= 0) return;
    if (now - h->idle_since >= (time_t)h->held.timeout_min * 60) {
        bw_keyhold_clear(&h->held);
    }
}

void bw_keyhold_holder_free(bw_keyhold_holder_t *h) {
    if (!h) return;
    if (h->sock_fd >= 0) {
        close(h->sock_fd);
        h->sock_fd = -1;
    }
    bw_keyhold_clear(&h->held);
}

bool bw_keyhold_adopt(int fd, bw_vault_t *vault, const char *db_path) {
    if (fd < 0 || !vault) return false;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    bw_keyhold_rec_t rec;
    bool unlocked = false;
    if (bw_keyhold_recv(fd, &rec, 2000) == BW_KH_RECV_OK && rec.has_key) {
        char kerr[128] = {0};
        if (bw_session_unlock_with_key(vault, db_path, &rec.key, kerr, sizeof(kerr))) {
            unlocked = true;
        } else {
            bw_vault_lock(vault);
            rec.has_key = false;
            bw_keyhold_send(fd, &rec); /* stale key: tell the daemon to drop it */
        }
    }
    bw_keyhold_clear(&rec);
    return unlocked;
}

void bw_keyhold_reporter_init(bw_keyhold_reporter_t *r, bool enabled, int fd, const bw_vault_t *vault) {
    if (!r) return;
    memset(r, 0, sizeof(*r));
    r->enabled = enabled;
    r->fd = fd;
    if (vault) {
        r->known = vault->unlocked;
        r->unlocked = vault->unlocked;
        r->timeout_min = vault->settings.vault_timeout_min;
        if (vault->unlocked) r->key = vault->user_key;
    }
}

void bw_keyhold_reporter_sync(bw_keyhold_reporter_t *r, const bw_vault_t *vault) {
    if (!r || !r->enabled || !vault) return;
    if (r->known && r->unlocked == vault->unlocked &&
        r->timeout_min == vault->settings.vault_timeout_min &&
        (!vault->unlocked || memcmp(&r->key, &vault->user_key, sizeof(r->key)) == 0)) {
        return;
    }
    bw_keyhold_rec_t rec = {
        .has_key = vault->unlocked,
        .timeout_min = vault->settings.vault_timeout_min
    };
    if (vault->unlocked) rec.key = vault->user_key;
    bw_keyhold_send(r->fd, &rec);
    bw_keyhold_clear(&rec);
    r->known = true;
    r->unlocked = vault->unlocked;
    r->timeout_min = vault->settings.vault_timeout_min;
    bw_memzero(&r->key, sizeof(r->key));
    if (vault->unlocked) r->key = vault->user_key;
}

void bw_keyhold_reporter_clear(bw_keyhold_reporter_t *r) {
    if (r) bw_memzero(&r->key, sizeof(r->key));
}
