/* Copyright (c) 2019-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

#define PROTO_HAPROXY_PRIVATE
#include "lib/malloc/malloc.h"
#include "lib/net/address.h"
#include "lib/string/printf.h"
#include "lib/arch/bytes.h"
#include "core/proto/proto_haproxy.h"

#include <string.h>

/** PROXY Protocol v2 signature (12 bytes). */
static const uint8_t proxy_v2_signature[PROXY_V2_SIGNATURE_LEN] = {
  0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
  0x55, 0x49, 0x54, 0x0A
};

/** Return a newly allocated PROXY header null-terminated string. Returns NULL
 * if addr_port->addr is incompatible with the proxy protocol.
 */
char *
haproxy_format_proxy_header_line(const tor_addr_port_t *addr_port)
{
  tor_assert(addr_port);

  sa_family_t family = tor_addr_family(&addr_port->addr);
  const char *family_string = NULL;
  const char *src_addr_string = NULL;

  switch (family) {
    case AF_INET:
      family_string = "TCP4";
      src_addr_string = "0.0.0.0";
      break;
    case AF_INET6:
      family_string = "TCP6";
      src_addr_string = "::";
      break;
    default:
      /* Unknown family. */
      return NULL;
  }

  char *buf;
  char addrbuf[TOR_ADDR_BUF_LEN];

  tor_addr_to_str(addrbuf, &addr_port->addr, sizeof(addrbuf), 0);

  tor_asprintf(&buf, "PROXY %s %s %s 0 %d\r\n", family_string, src_addr_string,
                                                addrbuf, addr_port->port);

  return buf;
}

/** Format a PROXY Protocol v2 binary header for hidden service circuit ID
 * export.
 *
 * The header contains:
 * - Standard v2 signature (12 bytes)
 * - Version/command byte: 0x21 (v2, PROXY command)
 * - Address family/protocol byte: 0x21 (IPv6, TCP)
 * - Address length (2 bytes, network order)
 * - Source IPv6 address (16 bytes): fc00:dead:beef:4dad::AABB:CCDD
 *   where AABBCCDD encodes the 32-bit circuit_id
 * - Destination IPv6 address (16 bytes): ::1
 * - Source port (2 bytes): lower 16 bits of circuit_id
 * - Destination port (2 bytes): the original virtual port
 * - TLV with circuit_id (7 bytes): type(1) + length(2) + value(4)
 *
 * Total: 12 + 4 + 36 + 7 = 59 bytes
 */
char *
haproxy_format_proxy_header_v2(uint32_t circuit_id,
                               uint16_t src_port,
                               uint16_t dst_port,
                               size_t *out_len)
{
  tor_assert(out_len);

  /* Calculate sizes:
   * - TLV: type(1) + length(2) + value(4) = 7 bytes
   * - Address block: 36 (IPv6 addrs + ports) + 7 (TLV) = 43 bytes
   * - Total: 16 (header) + 43 (addr block) = 59 bytes */
  const size_t tlv_value_len = 4;
  const size_t tlv_total_len = 3 + tlv_value_len;
  const size_t addr_block_len = PROXY_V2_ADDR_LEN_IPV6 + tlv_total_len;
  const size_t total_len = PROXY_V2_HEADER_LEN + addr_block_len;

  char *buf = tor_malloc_zero(total_len);
  uint8_t *ptr = (uint8_t *)buf;

  /* 1. Signature (12 bytes) */
  memcpy(ptr, proxy_v2_signature, PROXY_V2_SIGNATURE_LEN);
  ptr += PROXY_V2_SIGNATURE_LEN;

  /* 2. Version and command (1 byte): version 2, PROXY command */
  *ptr++ = PROXY_V2_VER_CMD_PROXY;

  /* 3. Address family and protocol (1 byte): IPv6, TCP */
  *ptr++ = PROXY_V2_AF_INET6_STREAM;

  /* 4. Address block length (2 bytes, network order) */
  set_uint16(ptr, tor_htons((uint16_t)addr_block_len));
  ptr += 2;

  /* 5. Source address (16 bytes): fc00:dead:beef:4dad::AABB:CCDD
   * This encodes the circuit ID in the last 32 bits for backward
   * compatibility with systems that parse v1-style addresses.
   * Using RFC 4193 ULA prefix fc00::/7 with a distinctive pattern. */
  uint8_t src_addr[16] = {
    0xfc, 0x00,  /* fc00: */
    0xde, 0xad,  /* dead: */
    0xbe, 0xef,  /* beef: */
    0x4d, 0xad,  /* 4dad: */
    0x00, 0x00,  /* :: (zeros) */
    0x00, 0x00,
    0x00, 0x00,  /* Will be filled with circuit ID */
    0x00, 0x00
  };
  /* Encode circuit ID in last 4 bytes (network order) */
  set_uint32(&src_addr[12], tor_htonl(circuit_id));
  memcpy(ptr, src_addr, 16);
  ptr += 16;

  /* 6. Destination address (16 bytes): ::1 */
  uint8_t dst_addr[16] = {0};
  dst_addr[15] = 1;  /* ::1 */
  memcpy(ptr, dst_addr, 16);
  ptr += 16;

  /* 7. Source port (2 bytes, network order) */
  set_uint16(ptr, tor_htons(src_port));
  ptr += 2;

  /* 8. Destination port (2 bytes, network order) */
  set_uint16(ptr, tor_htons(dst_port));
  ptr += 2;

  /* 9. TLV: Tor Circuit ID (7 bytes total)
   * Type: 0xE0 (application-specific)
   * Length: 4 (uint32_t)
   * Value: circuit_id in network order */
  *ptr++ = PP2_TYPE_TOR_CIRCUIT_ID;
  set_uint16(ptr, tor_htons((uint16_t)tlv_value_len));
  ptr += 2;
  set_uint32(ptr, tor_htonl(circuit_id));
  ptr += 4;

  tor_assert((size_t)(ptr - (uint8_t *)buf) == total_len);

  *out_len = total_len;
  return buf;
}
