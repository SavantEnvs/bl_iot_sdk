/* lwIP options for the host fuzz build: NO_SYS=1, IPv4+IPv6, PPP (PAP/CHAP/EAP), common apps. */
#ifndef FUZZ_LWIPOPTS_H
#define FUZZ_LWIPOPTS_H
#define NO_SYS                          1
#define MEM_ALIGNMENT                   8
#define LWIP_NETCONN                    0
#define LWIP_SOCKET                     0
#define SYS_LIGHTWEIGHT_PROT            0
#define LWIP_IPV6                       1
#define IPV6_FRAG_COPYHEADER            1
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS   0
#define LWIP_DHCP                       1
#define LWIP_AUTOIP                     1
#define LWIP_IGMP                       1
#define LWIP_DNS                        1
#define LWIP_ALTCP                      1
#define CHECKSUM_CHECK_IP               0
#define CHECKSUM_CHECK_UDP              0
#define CHECKSUM_CHECK_TCP              0
#define CHECKSUM_CHECK_ICMP             0
#define CHECKSUM_CHECK_ICMP6            0
#define MEM_SIZE                        16000
#define TCP_SND_QUEUELEN                40
#define MEMP_NUM_TCP_SEG                TCP_SND_QUEUELEN
#define TCP_OVERSIZE                    1
#define TCP_SND_BUF                     (12 * TCP_MSS)
#define TCP_WND                         (10 * TCP_MSS)
#define LWIP_WND_SCALE                  1
#define TCP_RCV_SCALE                   2
#define PBUF_POOL_SIZE                  400
#define ETHARP_SUPPORT_STATIC_ENTRIES   1
#define LWIP_NUM_NETIF_CLIENT_DATA      1
#define LWIP_SNMP                       1
#define MIB2_STATS                      1
#define LWIP_MDNS_RESPONDER             1

/* PPP over serial with every auth protocol; ppp_opts.h defaults are all 0. */
#define PPP_SUPPORT                     1
#define PPPOS_SUPPORT                   1
#define PAP_SUPPORT                     1
#define CHAP_SUPPORT                    1
#define MSCHAP_SUPPORT                  1
#define EAP_SUPPORT                     1
#define PPP_IPV4_SUPPORT                1
#define PPP_IPV6_SUPPORT                1
#define PPP_SERVER                      1
#define PRINTPKT_SUPPORT                0   /* lwIP default; packet pretty-printing is debug-only */
#define PPP_DEBUG                       LWIP_DBG_OFF
#include <stdlib.h>
#define LWIP_RAND() ((u32_t)rand())
#define LOCK_TCPIP_CORE()
#define UNLOCK_TCPIP_CORE()
#endif
