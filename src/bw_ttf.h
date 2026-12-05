#ifndef BW_TTF_H
#define BW_TTF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct bw_ttf_font bw_ttf_font_t;

/* Load a TrueType (.ttf) font file from disk. Returns NULL on failure. */
bw_ttf_font_t *bw_ttf_load(const char *path);
void bw_ttf_free(bw_ttf_font_t *font);

/* Measure pixel width of a UTF-8 string at pixel_size. */
int bw_ttf_measure_width(bw_ttf_font_t *font, int pixel_size, const char *utf8);

/* Render anti-aliased UTF-8 text onto a 32-bit 0x00RRGGBB pixel buffer.
   (x, y) is the top-left of the text box; max_w <= 0 disables clipping. */
void bw_ttf_draw_text(bw_ttf_font_t *font,
                      int pixel_size,
                      uint32_t *pixels,
                      int fb_w, int fb_h,
                      int x, int y,
                      const char *utf8,
                      uint32_t rgb,
                      int max_w);

#endif
