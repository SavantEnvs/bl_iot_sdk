/*
 * lwIP Ethernet input fuzzer (AFL, file input): one raw frame handed to netif->input
 * (ethernet_input), reaching ARP, IPv4/IPv6, ICMP, UDP, TCP, reassembly, DHCP, DNS, MLD/ND6, mDNS,
 * SNMP, httpd. Ported from components/network/lwip/test/fuzz/fuzz.c, upstream's AFL driver
 * (its Makefile needs the absent lwip-contrib). The stack is stateful (ARP/ND6 caches, reassembly,
 * TCP pcbs), so each input must run in a fresh process: AFL's forkserver gives that.
 */
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/dns.h"
#include "lwip/timeouts.h"
#include "netif/etharp.h"
#include "lwip/ethip6.h"
#include "lwip/nd6.h"
#include "lwip/apps/httpd.h"
#include "lwip/apps/snmp.h"
#include "lwip/apps/lwiperf.h"
#include "lwip/apps/mdns.h"

extern u32_t fuzz_now_ms;
static struct netif net_test;

static err_t lwip_tx_func(struct netif *netif, struct pbuf *p) { (void)netif; (void)p; return ERR_OK; }

static err_t testif_init(struct netif *netif) {
  netif->name[0] = 'f'; netif->name[1] = 'z';
  netif->output = etharp_output;
  netif->linkoutput = lwip_tx_func;
  netif->mtu = 1500;
  netif->hwaddr_len = 6;
  netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_IGMP;
  netif->hwaddr[0] = 0x00; netif->hwaddr[1] = 0x23; netif->hwaddr[2] = 0xC1;
  netif->hwaddr[3] = 0xDE; netif->hwaddr[4] = 0xD0; netif->hwaddr[5] = 0x0D;
  netif->output_ip6 = ethip6_output;
  netif->ip6_autoconfig_enabled = 1;
  netif_create_ip6_linklocal_address(netif, 1);
  netif->flags |= NETIF_FLAG_MLD6;
  return ERR_OK;
}

int main(int argc, char **argv) {
  static uint8_t pktbuf[2000];
  ip4_addr_t addr, netmask, gw;
  size_t len;
  struct pbuf *p, *q;
  const uint8_t *data = pktbuf;
  FILE *f;
  if (argc < 2) return 1;
  lwip_init();
  IP4_ADDR(&addr, 172, 30, 115, 84);
  IP4_ADDR(&netmask, 255, 255, 255, 0);
  IP4_ADDR(&gw, 172, 30, 115, 1);
  netif_add(&net_test, &addr, &netmask, &gw, &net_test, testif_init, ethernet_input);
  netif_set_up(&net_test);
  netif_set_link_up(&net_test);
  nd6_tmr();
  dns_setserver(0, &net_test.gw);
  httpd_init();
  lwiperf_start_tcp_server_default(NULL, NULL);
  mdns_resp_init();
  mdns_resp_add_netif(&net_test, "hostname", 255);
  snmp_init();

  f = fopen(argv[1], "rb");
  if (!f) return 1;
  len = fread(pktbuf, 1, sizeof(pktbuf), f);
  fclose(f);
  if (len == 0 || len > 1514) return 0; /* an Ethernet frame is at most 1514 bytes (no FCS) */
  p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
  if (!p) return 0;
  for (q = p; q != NULL; q = q->next) { MEMCPY(q->payload, data, q->len); data += q->len; }
  if (net_test.input(p, &net_test) != ERR_OK) pbuf_free(p);
  fuzz_now_ms += 100;
  sys_check_timeouts();
  return 0;
}
