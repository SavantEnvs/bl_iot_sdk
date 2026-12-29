/* Known-answer self-test for the lwIP build (normal flags). Prints PASS/FAIL lines for test.sh. */
#include <stdio.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/inet_chksum.h"
#include "lwip/ip4_addr.h"
#include "lwip/icmp.h"
#include "lwip/ip.h"
#include "netif/etharp.h"

static u8_t last_tx[1600];
static int last_len;
static int ntx;
static struct netif nif;

static int fails;
#define CHECK(name, cond) do { if (cond) printf("PASS %s\n", name); else { printf("FAIL %s\n", name); fails++; } } while (0)

static err_t tx(struct netif *n, struct pbuf *p) {
  (void)n;
  last_len = pbuf_copy_partial(p, last_tx, sizeof(last_tx), 0);
  ntx++;
  return ERR_OK;
}
static err_t nif_init(struct netif *n) {
  n->name[0] = 't'; n->name[1] = 't';
  n->output = etharp_output; n->linkoutput = tx; n->mtu = 1500; n->hwaddr_len = 6;
  n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP;
  memcpy(n->hwaddr, "\x00\x23\xc1\xde\xd0\x0d", 6);
  return ERR_OK;
}
static void inject(const u8_t *d, int len) {
  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
  memcpy(p->payload, d, len);
  if (nif.input(p, &nif) != ERR_OK) pbuf_free(p);
}

int main(void) {
  ip4_addr_t a, nm, gw;
  lwip_init();
  IP4_ADDR(&a, 10, 0, 0, 2); IP4_ADDR(&nm, 255, 255, 255, 0); IP4_ADDR(&gw, 10, 0, 0, 1);
  netif_add(&nif, &a, &nm, &gw, NULL, nif_init, ethernet_input);
  netif_set_up(&nif); netif_set_link_up(&nif);

  ip4_addr_t t;
  CHECK("aton", ip4addr_aton("192.168.1.10", &t) && ip4_addr_get_u32(&t) == PP_HTONL(0xc0a8010aUL));
  CHECK("ntoa", strcmp(ip4addr_ntoa(&t), "192.168.1.10") == 0);
  {
    u8_t b[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}; /* RFC 1071 example: sum 0xddf2 */
    u16_t c = inet_chksum(b, 8);
    CHECK("inet_chksum", lwip_ntohs(c) == 0x220d || c == 0x220d);
  }
  {
    /* ARP who-has 10.0.0.2 from 10.0.0.9 -> expect an ARP reply to the asker */
    u8_t req[42] = {0xff,0xff,0xff,0xff,0xff,0xff, 0x02,0x00,0x00,0x00,0x00,0x09, 0x08,0x06,
      0,1, 8,0, 6,4, 0,1, 0x02,0x00,0x00,0x00,0x00,0x09, 10,0,0,9, 0,0,0,0,0,0, 10,0,0,2};
    ntx = 0; inject(req, sizeof(req));
    CHECK("arp-reply-sent", ntx == 1 && last_len >= 42);
    CHECK("arp-reply-eth", last_len >= 42 && memcmp(last_tx, "\x02\x00\x00\x00\x00\x09", 6) == 0 &&
                           memcmp(last_tx + 6, nif.hwaddr, 6) == 0 && last_tx[12] == 0x08 && last_tx[13] == 0x06);
    CHECK("arp-reply-op", last_len >= 42 && last_tx[20] == 0 && last_tx[21] == 2 &&
                          memcmp(last_tx + 22, nif.hwaddr, 6) == 0 && memcmp(last_tx + 28, "\x0a\x00\x00\x02", 4) == 0);
  }
  {
    /* ICMP echo request (ARP entry for the sender now cached) -> echo reply with same payload */
    u8_t pk[14 + 20 + 12] = {0};
    u8_t *ip = pk + 14, *ic = pk + 34;
    memcpy(pk, nif.hwaddr, 6); memcpy(pk + 6, "\x02\x00\x00\x00\x00\x09", 6); pk[12] = 8; pk[13] = 0;
    ip[0] = 0x45; ip[3] = 32; ip[8] = 64; ip[9] = 1;
    memcpy(ip + 12, "\x0a\x00\x00\x09", 4); memcpy(ip + 16, "\x0a\x00\x00\x02", 4);
    { u16_t s = inet_chksum(ip, 20); memcpy(ip + 10, &s, 2); }
    ic[0] = 8; ic[4] = 0x12; ic[5] = 0x34; ic[6] = 0; ic[7] = 1; memcpy(ic + 8, "ping", 4);
    { u16_t s = inet_chksum(ic, 12); memcpy(ic + 2, &s, 2); }
    ntx = 0; inject(pk, sizeof(pk));
    CHECK("icmp-echo-reply", ntx == 1 && last_len >= 46 && last_tx[12] == 8 && last_tx[34] == 0 &&
                             memcmp(last_tx + 42, "ping", 4) == 0 && memcmp(last_tx + 26, "\x0a\x00\x00\x02", 4) == 0);
  }
  printf("DONE fails=%d\n", fails);
  return fails ? 1 : 0;
}
