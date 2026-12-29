/*
 * lwIP PPP-over-serial input fuzzer (pppos_input -> ppp_input -> LCP/PAP/CHAP/EAP/IPCP/...).
 * Covers netif/ppp/eap.c, whose EAP buffer overflow was fixed upstream in 87970e63c5.
 *
 * Input: byte 0 selects the role (bit0: we are the authenticating server, else the client);
 * the rest is a list of records [len:1][PPP protocol(2) + information]. Each record is wrapped
 * in an HDLC frame with a valid FCS, as a serial peer would send it, and fed to pppos_input().
 * The pcb is brought to LCP-opened / authenticate phase first, because ppp_input() drops every
 * non-LCP packet before that (ppp.c: "Discarded non-LCP packet when LCP not open").
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "netif/ppp/ppp_impl.h"
#include "netif/ppp/pppos.h"
#include "netif/ppp/eap.h"

extern u32_t fuzz_now_ms;

static struct netif ppp_netif;
static int inited;

static u32_t pppos_out(ppp_pcb *pcb, u8_t *data, u32_t len, void *ctx) {
  (void)pcb; (void)data; (void)ctx;
  return len;
}
static void link_status(ppp_pcb *pcb, int err_code, void *ctx) {
  (void)pcb; (void)err_code; (void)ctx;
}

static uint16_t fcs16(const uint8_t *p, size_t n) {
  uint16_t fcs = 0xffff;
  while (n--) {
    fcs ^= *p++;
    for (int i = 0; i < 8; i++) fcs = (fcs & 1) ? (fcs >> 1) ^ 0x8408 : fcs >> 1;
  }
  return fcs ^ 0xffff;
}

static size_t put_escaped(uint8_t *o, size_t n, uint8_t c) {
  if (c < 0x20 || c == 0x7d || c == 0x7e) { o[n++] = 0x7d; o[n++] = c ^ 0x20; }
  else o[n++] = c;
  return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  if (!inited) { lwip_init(); inited = 1; }
  int server = data[0] & 1;
  fuzz_now_ms = 0; /* per-input clock, so timer behaviour depends only on the input */
  data++; size--;

  ppp_pcb *pcb = pppos_create(&ppp_netif, pppos_out, link_status, NULL);
  if (!pcb) return 0;
  ppp_set_auth(pcb, PPPAUTHTYPE_EAP, "user", "secret");
  if (ppp_connect(pcb, 0) != ERR_OK) { ppp_free(pcb); return 0; }
  sys_check_timeouts();
  /* Stand in for a completed LCP negotiation: the peer's options are what the fuzzer controls next. */
  pcb->lcp_fsm.state = PPP_FSM_OPENED;
  new_phase(pcb, PPP_PHASE_AUTHENTICATE);
  if (server) {
    eap_authpeer(pcb, "server");
    /* eap_init() draws the request id from magic(), whose pool persists across inputs. A real peer
     * echoes the id it saw in our Request; fix it so a Response can match without guessing. */
    pcb->eap.es_server.ea_id = 1;
  } else {
    eap_authwithpeer(pcb, "user");
  }

  static uint8_t frame[2 * 1024];
  uint8_t body[300];
  while (size >= 1) {
    size_t len = data[0];
    data++; size--;
    if (len > size) len = size;
    if (len == 0) continue;
    body[0] = 0xff; body[1] = 0x03;
    memcpy(body + 2, data, len);
    uint16_t fcs = fcs16(body, len + 2);
    size_t n = 0;
    frame[n++] = 0x7e;
    for (size_t i = 0; i < len + 2; i++) n = put_escaped(frame, n, body[i]);
    n = put_escaped(frame, n, fcs & 0xff);
    n = put_escaped(frame, n, fcs >> 8);
    frame[n++] = 0x7e;
    pppos_input(pcb, frame, (int)n);
    data += len; size -= len;
    fuzz_now_ms += 1000;
    sys_check_timeouts();
  }

  ppp_close(pcb, 1);
  for (int i = 0; i < 20 && pcb->phase != PPP_PHASE_DEAD; i++) {
    fuzz_now_ms += 10000;
    sys_check_timeouts();
  }
  ppp_free(pcb);
  return 0;
}
