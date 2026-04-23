/* Copyright (c) 2019-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

#ifndef TOR_PROTO_HAPROXY_H
#define TOR_PROTO_HAPROXY_H

#include "lib/cc/torint.h"

struct tor_addr_port_t;

/** PROXY Protocol v1 (text format): Format a header line for the given
 * address and port. Returns a newly allocated string, or NULL on error.
 * Caller must free the returned string. */
char *haproxy_format_proxy_header_line(
                                    const struct tor_addr_port_t *addr_port);

/* PROXY Protocol v2 constants */
#define PROXY_V2_SIGNATURE_LEN 12
#define PROXY_V2_HEADER_LEN 16      /* signature + ver/cmd + fam + len */
#define PROXY_V2_ADDR_LEN_IPV6 36   /* 16 + 16 + 2 + 2 */

/** Version 2, PROXY command */
#define PROXY_V2_VER_CMD_PROXY 0x21
/** Address family: IPv6, Transport: TCP stream */
#define PROXY_V2_AF_INET6_STREAM 0x21

/** TLV type for Tor circuit ID. Range 0xE0-0xEF is reserved for
 * application-specific data per the PROXY Protocol specification. */
#define PP2_TYPE_TOR_CIRCUIT_ID 0xE0

/** PROXY Protocol v2 (binary format): Format a header for hidden service
 * circuit ID export. The header includes:
 * - Standard v2 signature and header fields
 * - Fabricated source IPv6 address encoding the circuit ID
 * - TLV containing the circuit ID for v2-aware backends
 *
 * Returns a newly allocated buffer containing the binary header, or NULL
 * on error. Sets *out_len to the length of the returned buffer.
 * Caller must free the returned buffer with tor_free(). */
char *haproxy_format_proxy_header_v2(uint32_t circuit_id,
                                     uint16_t src_port,
                                     uint16_t dst_port,
                                     size_t *out_len);

#endif /* !defined(TOR_PROTO_HAPROXY_H) */
