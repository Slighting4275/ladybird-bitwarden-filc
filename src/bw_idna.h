#ifndef BW_IDNA_H
#define BW_IDNA_H

/* Hostnames in one comparable form: the ASCII ("punycode") spelling browsers put on the
   wire. A login saved as "测试.com" and a tab at "xn--0zwm56d.com" are the same site, as
   in the official Bitwarden clients. ASCII letters are lowercased; non-ASCII labels are
   encoded per RFC 3492 as "xn--...". Full Unicode case folding is not done. */

#include <stdbool.h>
#include <stddef.h>

/* Writes the ASCII form of host into out. False if host is not valid UTF-8, a label is
   empty, or out is too small. */
bool bw_idna_host_to_ascii(const char *host, char *out, size_t cap);

#endif
