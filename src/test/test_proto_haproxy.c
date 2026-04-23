/* Copyright (c) 2019-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

/**
 * \file test_proto_haproxy.c
 * \brief Tests for our PROXY Protocol code
 */

#define PROTO_HAPROXY_PRIVATE

#include "test/test.h"
#include "core/proto/proto_haproxy.h"
#include "lib/malloc/malloc.h"
#include "test/log_test_helpers.h"

#include <string.h>

static void
test_format_proxy_header_line(void *arg)
{
  tor_addr_t addr;
  tor_addr_port_t *addr_port = NULL;
  char *output = NULL;

  (void) arg;

  /* IPv4 address. */
  tor_addr_parse(&addr, "192.168.1.2");
  addr_port = tor_addr_port_new(&addr, 8000);
  output = haproxy_format_proxy_header_line(addr_port);

  tt_str_op(output, OP_EQ, "PROXY TCP4 0.0.0.0 192.168.1.2 0 8000\r\n");

  tor_free(addr_port);
  tor_free(output);

  /* IPv6 address. */
  tor_addr_parse(&addr, "123:45:6789::5005:11");
  addr_port = tor_addr_port_new(&addr, 8000);
  output = haproxy_format_proxy_header_line(addr_port);

  tt_str_op(output, OP_EQ, "PROXY TCP6 :: 123:45:6789::5005:11 0 8000\r\n");

  tor_free(addr_port);
  tor_free(output);

  /* UNIX socket address. */
  memset(&addr, 0, sizeof(addr));
  addr.family = AF_UNIX;
  addr_port = tor_addr_port_new(&addr, 8000);
  output = haproxy_format_proxy_header_line(addr_port);

  /* If it's not an IPv4 or IPv6 address, haproxy_format_proxy_header_line
   * must return NULL. */
  tt_ptr_op(output, OP_EQ, NULL);

  tor_free(addr_port);
  tor_free(output);

 done:
  tor_free(addr_port);
  tor_free(output);
}

static void
test_format_proxy_header_v2(void *arg)
{
  char *output = NULL;
  size_t output_len = 0;

  (void) arg;

  /* Test with circuit_id = 666, src_port = 666, dst_port = 443 */
  output = haproxy_format_proxy_header_v2(666, 666, 443, &output_len);

  /* v2 header should be 59 bytes */
  tt_int_op(output_len, OP_EQ, 59);
  tt_ptr_op(output, OP_NE, NULL);

  /* Check signature (12 bytes) */
  const uint8_t expected_sig[] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51,
    0x55, 0x49, 0x54, 0x0A
  };
  tt_mem_op(output, OP_EQ, expected_sig, 12);

  /* Check version/command (0x21 = v2, PROXY) */
  tt_int_op((uint8_t)output[12], OP_EQ, 0x21);

  /* Check family (0x21 = IPv6, TCP) */
  tt_int_op((uint8_t)output[13], OP_EQ, 0x21);

  /* Check address length: 36 + 7 = 43 (0x002B) */
  tt_int_op((uint8_t)output[14], OP_EQ, 0x00);
  tt_int_op((uint8_t)output[15], OP_EQ, 0x2B);

  /* Check source IPv6 prefix: fc00:dead:beef:4dad */
  tt_int_op((uint8_t)output[16], OP_EQ, 0xfc);
  tt_int_op((uint8_t)output[17], OP_EQ, 0x00);
  tt_int_op((uint8_t)output[18], OP_EQ, 0xde);
  tt_int_op((uint8_t)output[19], OP_EQ, 0xad);
  tt_int_op((uint8_t)output[20], OP_EQ, 0xbe);
  tt_int_op((uint8_t)output[21], OP_EQ, 0xef);
  tt_int_op((uint8_t)output[22], OP_EQ, 0x4d);
  tt_int_op((uint8_t)output[23], OP_EQ, 0xad);

  /* Check circuit_id embedded in IPv6 (bytes 28-31): 666 = 0x0000029a */
  uint32_t embedded_cid = ((uint8_t)output[28] << 24) |
                          ((uint8_t)output[29] << 16) |
                          ((uint8_t)output[30] << 8) |
                          (uint8_t)output[31];
  tt_int_op(embedded_cid, OP_EQ, 666);

  /* Check destination ::1 */
  for (int i = 32; i < 47; i++) {
    tt_int_op((uint8_t)output[i], OP_EQ, 0);
  }
  tt_int_op((uint8_t)output[47], OP_EQ, 1);

  /* Check source port (666 = 0x029a) at offset 48-49 */
  tt_int_op((uint8_t)output[48], OP_EQ, 0x02);
  tt_int_op((uint8_t)output[49], OP_EQ, 0x9a);

  /* Check dest port (443 = 0x01bb) at offset 50-51 */
  tt_int_op((uint8_t)output[50], OP_EQ, 0x01);
  tt_int_op((uint8_t)output[51], OP_EQ, 0xbb);

  /* Check TLV type (0xE0) at offset 52 */
  tt_int_op((uint8_t)output[52], OP_EQ, 0xE0);

  /* Check TLV length (4) at offset 53-54 */
  tt_int_op((uint8_t)output[53], OP_EQ, 0x00);
  tt_int_op((uint8_t)output[54], OP_EQ, 0x04);

  /* Check TLV value (circuit_id = 666) at offset 55-58 */
  uint32_t tlv_cid = ((uint8_t)output[55] << 24) |
                     ((uint8_t)output[56] << 16) |
                     ((uint8_t)output[57] << 8) |
                     (uint8_t)output[58];
  tt_int_op(tlv_cid, OP_EQ, 666);

  tor_free(output);

  /* Test with UINT32_MAX */
  output = haproxy_format_proxy_header_v2(UINT32_MAX, 65535, 80, &output_len);
  tt_int_op(output_len, OP_EQ, 59);

  /* Check circuit_id in TLV */
  uint32_t max_cid = ((uint8_t)output[55] << 24) |
                     ((uint8_t)output[56] << 16) |
                     ((uint8_t)output[57] << 8) |
                     (uint8_t)output[58];
  tt_int_op(max_cid, OP_EQ, UINT32_MAX);

 done:
  tor_free(output);
}

struct testcase_t proto_haproxy_tests[] = {
  { "format_proxy_header_line", test_format_proxy_header_line, 0, NULL, NULL },
  { "format_proxy_header_v2", test_format_proxy_header_v2, 0, NULL, NULL },

  END_OF_TESTCASES
};
