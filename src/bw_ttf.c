#include "bw_ttf.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 100% Pure C23 TrueType (.ttf) Parser & 4x4 Anti-Aliased Scanline Rasterizer.
   Zero external font libraries — compiled directly with Fil-C (filcc -std=c23). */

#define TTF_CACHE_SIZE 1024
#define TTF_SUPERSAMPLE 4

typedef struct {
    uint32_t cp;
    int px_size;
    int w;
    int h;
    int bearing_x;
    int bearing_y;
    float advance_f;
    uint8_t *alpha;
    bool valid;
} ttf_glyph_cache_t;

struct bw_ttf_font {
    uint8_t *data;
    size_t size;

    uint32_t off_head;
    uint32_t off_hhea;
    uint32_t off_maxp;
    uint32_t off_hmtx;
    uint32_t off_loca;
    uint32_t off_glyf;
    uint32_t off_cmap;

    uint16_t units_per_em;
    int16_t ascent;
    int16_t descent;
    int16_t line_gap;
    uint16_t num_glyphs;
    uint16_t num_hmetrics;
    int16_t index_to_loc_format;

    uint32_t cmap_subtable_off;
    uint16_t cmap_format;

    ttf_glyph_cache_t cache[TTF_CACHE_SIZE];
};

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int16_t be16s(const uint8_t *p) {
    return (int16_t)be16(p);
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static uint32_t find_table(const uint8_t *data, size_t size, const char tag[4]) {
    if (size < 12) return 0;
    uint16_t num_tables = be16(data + 4);
    for (uint16_t i = 0; i < num_tables; i++) {
        size_t off = 12 + (size_t)i * 16;
        if (off + 16 > size) break;
        if (memcmp(data + off, tag, 4) == 0) {
            uint32_t tbl_off = be32(data + off + 8);
            uint32_t tbl_len = be32(data + off + 12);
            if ((size_t)tbl_off + tbl_len <= size) return tbl_off;
        }
    }
    return 0;
}

static bool init_cmap(bw_ttf_font_t *f) {
    if (f->off_cmap == 0 || f->off_cmap + 4 > f->size) return false;
    uint16_t ntables = be16(f->data + f->off_cmap + 2);
    uint32_t best4 = 0, best12 = 0;
    for (uint16_t i = 0; i < ntables; i++) {
        size_t rec = f->off_cmap + 4 + (size_t)i * 8;
        if (rec + 8 > f->size) break;
        uint16_t plat = be16(f->data + rec);
        uint16_t enc = be16(f->data + rec + 2);
        uint32_t sub = f->off_cmap + be32(f->data + rec + 4);
        if (sub + 4 > f->size) continue;
        uint16_t fmt = be16(f->data + sub);
        bool unicode = (plat == 0) || (plat == 3 && (enc == 1 || enc == 10));
        if (!unicode) continue;
        if (fmt == 12 && !best12) best12 = sub;
        if (fmt == 4 && !best4) best4 = sub;
    }
    if (best12) {
        f->cmap_subtable_off = best12;
        f->cmap_format = 12;
        return true;
    }
    if (best4) {
        f->cmap_subtable_off = best4;
        f->cmap_format = 4;
        return true;
    }
    return false;
}

bw_ttf_font_t *bw_ttf_load(const char *path) {
    if (!path) return NULL;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz <= 64 || sz > 32 * 1024 * 1024) { fclose(fp); return NULL; }
    rewind(fp);
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) { fclose(fp); return NULL; }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf); fclose(fp); return NULL;
    }
    fclose(fp);

    bw_ttf_font_t *f = calloc(1, sizeof(*f));
    if (!f) { free(buf); return NULL; }
    f->data = buf;
    f->size = (size_t)sz;

    f->off_head = find_table(buf, f->size, "head");
    f->off_hhea = find_table(buf, f->size, "hhea");
    f->off_maxp = find_table(buf, f->size, "maxp");
    f->off_hmtx = find_table(buf, f->size, "hmtx");
    f->off_loca = find_table(buf, f->size, "loca");
    f->off_glyf = find_table(buf, f->size, "glyf");
    f->off_cmap = find_table(buf, f->size, "cmap");

    if (!f->off_head || !f->off_hhea || !f->off_maxp || !f->off_hmtx ||
        !f->off_loca || !f->off_glyf || !f->off_cmap ||
        f->off_head + 54 > f->size || f->off_hhea + 36 > f->size || f->off_maxp + 6 > f->size) {
        bw_ttf_free(f);
        return NULL;
    }

    f->units_per_em = be16(buf + f->off_head + 18);
    f->index_to_loc_format = be16s(buf + f->off_head + 50);
    f->ascent = be16s(buf + f->off_hhea + 4);
    f->descent = be16s(buf + f->off_hhea + 6);
    f->line_gap = be16s(buf + f->off_hhea + 8);
    f->num_hmetrics = be16(buf + f->off_hhea + 34);
    f->num_glyphs = be16(buf + f->off_maxp + 4);

    if (f->units_per_em == 0 || f->num_glyphs == 0 || !init_cmap(f)) {
        bw_ttf_free(f);
        return NULL;
    }
    return f;
}

void bw_ttf_free(bw_ttf_font_t *font) {
    if (!font) return;
    for (size_t i = 0; i < TTF_CACHE_SIZE; i++) {
        free(font->cache[i].alpha);
    }
    free(font->data);
    free(font);
}

static uint16_t cmap_lookup(const bw_ttf_font_t *f, uint32_t cp) {
    if (f->cmap_format == 12) {
        size_t off = f->cmap_subtable_off;
        if (off + 16 > f->size) return 0;
        uint32_t ngroups = be32(f->data + off + 12);
        for (uint32_t i = 0; i < ngroups; i++) {
            size_t g = off + 16 + (size_t)i * 12;
            if (g + 12 > f->size) break;
            uint32_t start = be32(f->data + g);
            uint32_t end = be32(f->data + g + 4);
            uint32_t gid = be32(f->data + g + 8);
            if (cp >= start && cp <= end) return (uint16_t)(gid + (cp - start));
            if (cp < start) break;
        }
        return 0;
    }
    if (f->cmap_format == 4 && cp <= 0xFFFF) {
        size_t off = f->cmap_subtable_off;
        if (off + 14 > f->size) return 0;
        uint16_t seg_count_x2 = be16(f->data + off + 6);
        uint16_t seg_count = seg_count_x2 / 2;
        size_t end_off = off + 14;
        size_t start_off = end_off + seg_count_x2 + 2;
        size_t delta_off = start_off + seg_count_x2;
        size_t range_off = delta_off + seg_count_x2;
        if (range_off + seg_count_x2 > f->size) return 0;

        for (uint16_t i = 0; i < seg_count; i++) {
            uint16_t end_c = be16(f->data + end_off + i * 2);
            if (cp <= end_c) {
                uint16_t start_c = be16(f->data + start_off + i * 2);
                if (cp < start_c) return 0;
                int16_t delta = be16s(f->data + delta_off + i * 2);
                uint16_t ro = be16(f->data + range_off + i * 2);
                if (ro == 0) {
                    return (uint16_t)((cp + (uint32_t)delta) & 0xFFFF);
                }
                size_t gptr = range_off + i * 2 + ro + (cp - start_c) * 2;
                if (gptr + 2 > f->size) return 0;
                uint16_t gid = be16(f->data + gptr);
                if (gid == 0) return 0;
                return (uint16_t)((gid + (uint32_t)delta) & 0xFFFF);
            }
        }
    }
    return 0;
}

static void get_hmetrics(const bw_ttf_font_t *f, uint16_t gid, int *out_adv, int *out_lsb) {
    uint16_t idx = gid < f->num_hmetrics ? gid : (uint16_t)(f->num_hmetrics - 1);
    size_t off = f->off_hmtx + (size_t)idx * 4;
    if (off + 4 <= f->size) {
        *out_adv = (int)be16(f->data + off);
        *out_lsb = (int)be16s(f->data + off + 2);
    } else {
        *out_adv = f->units_per_em / 2;
        *out_lsb = 0;
    }
}

static bool get_glyph_range(const bw_ttf_font_t *f, uint16_t gid, uint32_t *out_off, uint32_t *out_len) {
    if (gid >= f->num_glyphs) return false;
    uint32_t g0 = 0, g1 = 0;
    if (f->index_to_loc_format == 0) {
        size_t o = f->off_loca + (size_t)gid * 2;
        if (o + 4 > f->size) return false;
        g0 = (uint32_t)be16(f->data + o) * 2u;
        g1 = (uint32_t)be16(f->data + o + 2) * 2u;
    } else {
        size_t o = f->off_loca + (size_t)gid * 4;
        if (o + 8 > f->size) return false;
        g0 = be32(f->data + o);
        g1 = be32(f->data + o + 4);
    }
    if (g1 < g0 || f->off_glyf + g1 > f->size) return false;
    *out_off = f->off_glyf + g0;
    *out_len = g1 - g0;
    return true;
}

typedef struct {
    float x0, y0, x1, y1;
    int dir; /* +1 downward, -1 upward */
} edge_t;

typedef struct {
    edge_t *items;
    size_t count;
    size_t cap;
} edge_list_t;

static void add_edge(edge_list_t *el, float x0, float y0, float x1, float y1) {
    if (fabsf(y1 - y0) < 1e-5f) return; /* Ignore horizontal edges */
    if (el->count == el->cap) {
        size_t ncap = el->cap ? el->cap * 2 : 128;
        edge_t *ni = realloc(el->items, ncap * sizeof(*ni));
        if (!ni) return;
        el->items = ni;
        el->cap = ncap;
    }
    edge_t *e = &el->items[el->count++];
    if (y0 < y1) {
        e->x0 = x0; e->y0 = y0; e->x1 = x1; e->y1 = y1; e->dir = 1;
    } else {
        e->x0 = x1; e->y0 = y1; e->x1 = x0; e->y1 = y0; e->dir = -1;
    }
}

static void add_quad_bezier(edge_list_t *el, float x0, float y0, float cx, float cy, float x1, float y1) {
    /* Flatness-adaptive subdivision via fixed 6 segments (smooth at UI sizes 10..28px) */
    const int steps = 6;
    float px = x0, py = y0;
    for (int i = 1; i <= steps; i++) {
        float t = (float)i / (float)steps;
        float mt = 1.0f - t;
        float nx = mt * mt * x0 + 2.0f * mt * t * cx + t * t * x1;
        float ny = mt * mt * y0 + 2.0f * mt * t * cy + t * t * y1;
        add_edge(el, px, py, nx, ny);
        px = nx; py = ny;
    }
}

typedef struct {
    float x, y;
    bool on_curve;
} pt_t;

static void collect_glyph_edges(const bw_ttf_font_t *f, uint16_t gid,
                                float m00, float m01, float m10, float m11,
                                float tx, float ty, int depth,
                                edge_list_t *el) {
    if (depth > 4) return;
    uint32_t goff = 0, glen = 0;
    if (!get_glyph_range(f, gid, &goff, &glen) || glen < 10) return;
    const uint8_t *g = f->data + goff;
    int16_t ncontours = be16s(g);

    if (ncontours > 0) {
        size_t pos = 10;
        if (pos + (size_t)ncontours * 2 + 2 > glen) return;
        uint16_t *end_pts = malloc((size_t)ncontours * sizeof(uint16_t));
        if (!end_pts) return;
        for (int i = 0; i < ncontours; i++) {
            end_pts[i] = be16(g + pos);
            pos += 2;
        }
        uint16_t npts = (uint16_t)(end_pts[ncontours - 1] + 1);
        uint16_t ins_len = be16(g + pos);
        pos += 2 + ins_len;
        if (pos > glen) { free(end_pts); return; }

        uint8_t *flags = malloc(npts);
        pt_t *pts = calloc(npts, sizeof(*pts));
        if (!flags || !pts) { free(end_pts); free(flags); free(pts); return; }

        for (uint16_t i = 0; i < npts; ) {
            if (pos >= glen) { free(end_pts); free(flags); free(pts); return; }
            uint8_t fl = g[pos++];
            flags[i++] = fl;
            if (fl & 8) { /* Repeat */
                if (pos >= glen) { free(end_pts); free(flags); free(pts); return; }
                uint8_t rep = g[pos++];
                while (rep-- && i < npts) flags[i++] = fl;
            }
        }

        int32_t cur_x = 0;
        float *raw_x = calloc(npts, sizeof(float));
        float *raw_y = calloc(npts, sizeof(float));
        if (!raw_x || !raw_y) { free(raw_x); free(raw_y); free(end_pts); free(flags); free(pts); return; }

        for (uint16_t i = 0; i < npts; i++) {
            uint8_t fl = flags[i];
            if (fl & 2) {
                if (pos >= glen) break;
                int32_t dx = g[pos++];
                cur_x += (fl & 16) ? dx : -dx;
            } else if (!(fl & 16)) {
                if (pos + 2 > glen) break;
                cur_x += be16s(g + pos);
                pos += 2;
            }
            raw_x[i] = (float)cur_x;
            pts[i].on_curve = (fl & 1) != 0;
        }

        int32_t cur_y = 0;
        for (uint16_t i = 0; i < npts; i++) {
            uint8_t fl = flags[i];
            if (fl & 4) {
                if (pos >= glen) break;
                int32_t dy = g[pos++];
                cur_y += (fl & 32) ? dy : -dy;
            } else if (!(fl & 32)) {
                if (pos + 2 > glen) break;
                cur_y += be16s(g + pos);
                pos += 2;
            }
            raw_y[i] = (float)cur_y;
        }

        for (uint16_t i = 0; i < npts; i++) {
            float fx = raw_x[i];
            float fy = raw_y[i];
            pts[i].x = m00 * fx + m01 * fy + tx;
            /* Flip Y so +Y goes downward in framebuffer coordinates */
            pts[i].y = -(m10 * fx + m11 * fy) + ty;
        }
        free(raw_x);
        free(raw_y);

        /* Expand each contour's TrueType quadratic splines into edges */
        uint16_t start = 0;
        for (int c = 0; c < ncontours; c++) {
            uint16_t end = end_pts[c];
            if (end >= npts || end < start) break;
            uint16_t cnt = (uint16_t)(end - start + 1);
            if (cnt < 2) { start = (uint16_t)(end + 1); continue; }

            /* Find starting on-curve point (or implicit midpoint between last & first) */
            pt_t cur;
            uint16_t first_idx = 0;
            if (pts[start].on_curve) {
                cur = pts[start];
                first_idx = 1;
            } else if (pts[end].on_curve) {
                cur = pts[end];
                first_idx = 0;
            } else {
                cur.x = 0.5f * (pts[end].x + pts[start].x);
                cur.y = 0.5f * (pts[end].y + pts[start].y);
                cur.on_curve = true;
                first_idx = 0;
            }
            pt_t start_pt = cur;

            uint16_t i = first_idx;
            while (i < cnt) {
                pt_t p = pts[start + i];
                if (p.on_curve) {
                    add_edge(el, cur.x, cur.y, p.x, p.y);
                    cur = p;
                    i++;
                } else {
                    pt_t next = (i + 1 < cnt) ? pts[start + i + 1] : start_pt;
                    if (next.on_curve) {
                        add_quad_bezier(el, cur.x, cur.y, p.x, p.y, next.x, next.y);
                        cur = next;
                        i += 2;
                    } else {
                        float mx = 0.5f * (p.x + next.x);
                        float my = 0.5f * (p.y + next.y);
                        add_quad_bezier(el, cur.x, cur.y, p.x, p.y, mx, my);
                        cur.x = mx; cur.y = my; cur.on_curve = true;
                        i++;
                    }
                }
            }
            if (fabsf(cur.x - start_pt.x) > 1e-4f || fabsf(cur.y - start_pt.y) > 1e-4f) {
                add_edge(el, cur.x, cur.y, start_pt.x, start_pt.y);
            }
            start = (uint16_t)(end + 1);
        }

        free(end_pts);
        free(flags);
        free(pts);
    } else if (ncontours < 0) {
        /* Compound glyph */
        size_t pos = 10;
        for (;;) {
            if (pos + 4 > glen) break;
            uint16_t cflags = be16(g + pos);
            uint16_t cgid = be16(g + pos + 2);
            pos += 4;
            int32_t dx = 0, dy = 0;
            if (cflags & 1) { /* ARG_1_AND_2_ARE_WORDS */
                if (pos + 4 > glen) break;
                dx = be16s(g + pos);
                dy = be16s(g + pos + 2);
                pos += 4;
            } else {
                if (pos + 2 > glen) break;
                dx = (int8_t)g[pos];
                dy = (int8_t)g[pos + 1];
                pos += 2;
            }
            float a = 1.0f, b = 0.0f, c = 0.0f, d = 1.0f;
            if (cflags & 8) { /* WE_HAVE_A_SCALE */
                if (pos + 2 > glen) break;
                a = d = (float)be16s(g + pos) / 16384.0f;
                pos += 2;
            } else if (cflags & 64) { /* WE_HAVE_AN_X_AND_Y_SCALE */
                if (pos + 4 > glen) break;
                a = (float)be16s(g + pos) / 16384.0f;
                d = (float)be16s(g + pos + 2) / 16384.0f;
                pos += 4;
            } else if (cflags & 128) { /* WE_HAVE_A_TWO_BY_TWO */
                if (pos + 8 > glen) break;
                a = (float)be16s(g + pos) / 16384.0f;
                b = (float)be16s(g + pos + 2) / 16384.0f;
                c = (float)be16s(g + pos + 4) / 16384.0f;
                d = (float)be16s(g + pos + 6) / 16384.0f;
                pos += 8;
            }

            if (cflags & 2) { /* ARGS_ARE_XY_VALUES */
                float nm00 = m00 * a + m01 * c;
                float nm01 = m00 * b + m01 * d;
                float nm10 = m10 * a + m11 * c;
                float nm11 = m10 * b + m11 * d;
                float ntx = tx + m00 * (float)dx + m01 * (float)dy;
                float nty = ty - (m10 * (float)dx + m11 * (float)dy);
                collect_glyph_edges(f, cgid, nm00, nm01, nm10, nm11, ntx, nty, depth + 1, el);
            }
            if (!(cflags & 32)) break; /* MORE_COMPONENTS */
        }
    }
}

typedef struct {
    float x;
    int dir;
} hit_t;

static int cmp_hit(const void *a, const void *b) {
    float xa = ((const hit_t *)a)->x;
    float xb = ((const hit_t *)b)->x;
    return (xa < xb) ? -1 : (xa > xb ? 1 : 0);
}

static ttf_glyph_cache_t *get_glyph(bw_ttf_font_t *f, int px_size, uint32_t cp) {
    uint32_t h = (cp * 2654435761u ^ (uint32_t)px_size * 40503u) & (TTF_CACHE_SIZE - 1);
    ttf_glyph_cache_t *slot = NULL;
    for (uint32_t probe = 0; probe < 16; probe++) {
        ttf_glyph_cache_t *cand = &f->cache[(h + probe) & (TTF_CACHE_SIZE - 1)];
        if (cand->valid && cand->cp == cp && cand->px_size == px_size) {
            return cand;
        }
        if (!cand->valid) {
            slot = cand;
            break;
        }
    }
    if (!slot) slot = &f->cache[h];

    free(slot->alpha);
    memset(slot, 0, sizeof(*slot));
    slot->cp = cp;
    slot->px_size = px_size;
    slot->valid = true;

    uint16_t gid = cmap_lookup(f, cp);
    int adv_u = 0, lsb_u = 0;
    get_hmetrics(f, gid, &adv_u, &lsb_u);
    float scale = (float)px_size / (float)f->units_per_em;
    slot->advance_f = (float)adv_u * scale;

    edge_list_t el = {0};
    collect_glyph_edges(f, gid, scale, 0.0f, 0.0f, scale, 0.0f, 0.0f, 0, &el);
    if (el.count == 0) {
        free(el.items);
        return slot;
    }

    float minx = 1e9f, maxx = -1e9f, miny = 1e9f, maxy = -1e9f;
    for (size_t i = 0; i < el.count; i++) {
        if (el.items[i].x0 < minx) minx = el.items[i].x0;
        if (el.items[i].x1 < minx) minx = el.items[i].x1;
        if (el.items[i].x0 > maxx) maxx = el.items[i].x0;
        if (el.items[i].x1 > maxx) maxx = el.items[i].x1;
        if (el.items[i].y0 < miny) miny = el.items[i].y0;
        if (el.items[i].y1 < miny) miny = el.items[i].y1;
        if (el.items[i].y0 > maxy) maxy = el.items[i].y0;
        if (el.items[i].y1 > maxy) maxy = el.items[i].y1;
    }

    int ix0 = (int)floorf(minx) - 1;
    int iy0 = (int)floorf(miny) - 1;
    int ix1 = (int)ceilf(maxx) + 1;
    int iy1 = (int)ceilf(maxy) + 1;
    int gw = ix1 - ix0;
    int gh = iy1 - iy0;
    if (gw <= 0 || gh <= 0 || gw > 256 || gh > 256) {
        free(el.items);
        return slot;
    }

    uint8_t *alpha = calloc((size_t)gw * (size_t)gh, 1);
    if (!alpha) {
        free(el.items);
        return slot;
    }

    hit_t hits[256];
    const int SS = TTF_SUPERSAMPLE;

    for (int py = 0; py < gh; py++) {
        uint8_t *row_acc = calloc((size_t)gw, 1);
        if (!row_acc) break;

        for (int sy = 0; sy < SS; sy++) {
            float sample_y = (float)(iy0 + py) + ((float)sy + 0.5f) / (float)SS;
            size_t nhits = 0;
            for (size_t e = 0; e < el.count && nhits < 256; e++) {
                const edge_t *ed = &el.items[e];
                if (sample_y >= ed->y0 && sample_y < ed->y1) {
                    float t = (sample_y - ed->y0) / (ed->y1 - ed->y0);
                    hits[nhits].x = ed->x0 + t * (ed->x1 - ed->x0);
                    hits[nhits].dir = ed->dir;
                    nhits++;
                }
            }
            if (nhits < 2) continue;
            qsort(hits, nhits, sizeof(hit_t), cmp_hit);

            int winding = 0;
            size_t hi = 0;
            for (int px = 0; px < gw; px++) {
                for (int sx = 0; sx < SS; sx++) {
                    float sample_x = (float)(ix0 + px) + ((float)sx + 0.5f) / (float)SS;
                    while (hi < nhits && hits[hi].x <= sample_x) {
                        winding += hits[hi].dir;
                        hi++;
                    }
                    if (winding != 0) row_acc[px]++;
                }
            }
        }
        for (int px = 0; px < gw; px++) {
            alpha[(size_t)py * (size_t)gw + (size_t)px] = (uint8_t)((row_acc[px] * 255) / (SS * SS));
        }
        free(row_acc);
    }

    free(el.items);
    slot->w = gw;
    slot->h = gh;
    slot->bearing_x = ix0;
    slot->bearing_y = iy0;
    slot->alpha = alpha;
    return slot;
}

static uint32_t next_utf8(const char **p) {
    const unsigned char *s = (const unsigned char *)*p;
    if (*s == 0) return 0;
    if (*s < 0x80) {
        *p += 1;
        return *s;
    }
    if ((*s & 0xE0) == 0xC0 && s[1]) {
        uint32_t cp = ((uint32_t)(s[0] & 0x1F) << 6) | (uint32_t)(s[1] & 0x3F);
        *p += 2;
        return cp;
    }
    if ((*s & 0xF0) == 0xE0 && s[1] && s[2]) {
        uint32_t cp = ((uint32_t)(s[0] & 0x0F) << 12) |
                      ((uint32_t)(s[1] & 0x3F) << 6) |
                      (uint32_t)(s[2] & 0x3F);
        *p += 3;
        return cp;
    }
    if ((*s & 0xF8) == 0xF0 && s[1] && s[2] && s[3]) {
        uint32_t cp = ((uint32_t)(s[0] & 0x07) << 18) |
                      ((uint32_t)(s[1] & 0x3F) << 12) |
                      ((uint32_t)(s[2] & 0x3F) << 6) |
                      (uint32_t)(s[3] & 0x3F);
        *p += 4;
        return cp;
    }
    *p += 1;
    return '?';
}

int bw_ttf_measure_width(bw_ttf_font_t *font, int pixel_size, const char *utf8) {
    if (!font || !utf8) return 0;
    float w = 0.0f;
    const char *p = utf8;
    uint32_t cp;
    while ((cp = next_utf8(&p)) != 0) {
        ttf_glyph_cache_t *g = get_glyph(font, pixel_size, cp);
        w += g->advance_f;
    }
    return (int)lroundf(w);
}

static inline uint32_t blend_pixel(uint32_t dst, uint32_t src, uint8_t a) {
    if (a == 0) return dst;
    if (a == 255) return src;
    uint32_t inv = 255u - a;
    uint32_t r = (((src >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255u;
    uint32_t g = (((src >> 8)  & 0xFF) * a + ((dst >> 8)  & 0xFF) * inv) / 255u;
    uint32_t b = ((src         & 0xFF) * a + (dst         & 0xFF) * inv) / 255u;
    return (r << 16) | (g << 8) | b;
}

void bw_ttf_draw_text(bw_ttf_font_t *font,
                      int pixel_size,
                      uint32_t *pixels,
                      int fb_w, int fb_h,
                      int x, int y,
                      const char *utf8,
                      uint32_t rgb,
                      int max_w) {
    if (!font || !pixels || !utf8) return;
    float scale = (float)pixel_size / (float)font->units_per_em;
    int baseline = y + (int)lroundf((float)font->ascent * scale);
    int limit_x = (max_w > 0) ? (x + max_w) : fb_w;
    if (limit_x > fb_w) limit_x = fb_w;

    float pen_xf = (float)x;
    const char *p = utf8;
    uint32_t cp;
    while ((cp = next_utf8(&p)) != 0) {
        ttf_glyph_cache_t *g = get_glyph(font, pixel_size, cp);
        int pen_x = (int)lroundf(pen_xf);
        if (max_w > 0 && (int)lroundf(pen_xf + g->advance_f) > limit_x) {
            if (*p != '\0') {
                ttf_glyph_cache_t *dot = get_glyph(font, pixel_size, '.');
                for (int d = 0; d < 3 && (int)lroundf(pen_xf + dot->advance_f) <= limit_x; d++) {
                    int dpx = (int)lroundf(pen_xf);
                    if (dot->alpha) {
                        for (int gy = 0; gy < dot->h; gy++) {
                            int dy = baseline + dot->bearing_y + gy;
                            if (dy < 0 || dy >= fb_h) continue;
                            for (int gx = 0; gx < dot->w; gx++) {
                                int dx = dpx + dot->bearing_x + gx;
                                if (dx < 0 || dx >= limit_x) continue;
                                uint8_t a = dot->alpha[(size_t)gy * (size_t)dot->w + (size_t)gx];
                                if (a) pixels[(size_t)dy * (size_t)fb_w + (size_t)dx] =
                                    blend_pixel(pixels[(size_t)dy * (size_t)fb_w + (size_t)dx], rgb, a);
                            }
                        }
                    }
                    pen_xf += dot->advance_f;
                }
            }
            break;
        }
        if (g->alpha) {
            for (int gy = 0; gy < g->h; gy++) {
                int dy = baseline + g->bearing_y + gy;
                if (dy < 0 || dy >= fb_h) continue;
                uint32_t *row = pixels + (size_t)dy * (size_t)fb_w;
                const uint8_t *arow = g->alpha + (size_t)gy * (size_t)g->w;
                for (int gx = 0; gx < g->w; gx++) {
                    uint8_t a = arow[gx];
                    if (!a) continue;
                    int dx = pen_x + g->bearing_x + gx;
                    if (dx >= 0 && dx < limit_x) {
                        row[dx] = blend_pixel(row[dx], rgb, a);
                    }
                }
            }
        }
        pen_xf += g->advance_f;
    }
}
