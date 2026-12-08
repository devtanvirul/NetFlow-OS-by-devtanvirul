#ifndef NF_LISTENER_POLICY_H
#define NF_LISTENER_POLICY_H
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
/* Fixed fresh-install IPv4 candidate. Remote management requires a separate
 * explicitly verified listener policy; do not trust forwarded headers. */
#ifndef NF_ADMIN_ADDR
#define NF_ADMIN_ADDR "192.168.1.1"
#endif
#ifndef NF_PORTAL_ADDR
#define NF_PORTAL_ADDR "10.77.30.1"
#endif
static inline int nf_listener_peer(const char *local,const char *peer,const char *expected){
 struct in_addr a,b;
 if(!local||!peer||!expected||strcmp(local,expected)||inet_pton(AF_INET,expected,&a)!=1||inet_pton(AF_INET,peer,&b)!=1)return 0;
 uint32_t gateway=ntohl(a.s_addr),client=ntohl(b.s_addr);
 return (gateway&UINT32_C(0xffffff00))==(client&UINT32_C(0xffffff00))&&client!=gateway&&(client&255)!=0&&(client&255)!=255;
}
#endif
