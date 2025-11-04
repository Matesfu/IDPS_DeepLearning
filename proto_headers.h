#pragma once

#include <stdint.h>

#ifdef _WIN32
#include <winsock2.h>
#else // Linux
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

#define MAX_IP_PKT_SIZE 65536

#define IP_PROTO_TCP 0x06
#define IP_PROTO_UDP 0x11


struct ether_header {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t type;
};

struct ip_header {
    uint8_t version_ihl; // version:4 ihl:4
#define IP_IHL(X) ((uint32_t)((X)->version_ihl & 0x0F) << 2)
#define IP_VERSION(X) ((uint32_t)((X)->version_ihl) >> 4) // header len
    uint8_t tos;
    uint16_t len; // header + payload len
    uint16_t id;
    uint16_t flags_fragoff; // flags:3 fragoff:13
#define IP_FLAGS(X) ((uint32_t)((X)->flags_fragoff) >> 13)
#define IP_DF(X) ((IP_FLAGS(X) >> 1) & 1)
#define IP_MF(X) (IP_FLAGS(X) & 1)
#define IP_FRAGOFF(X) (((uint32_t)((X)->flags_fragoff) & ~(0x7 << 13)) << 3)
    uint8_t ttl;
    uint8_t proto;
    uint16_t sum;
    uint32_t src;
    uint32_t dst;
};

// Generic ntoh function (handles all the conversions)
uint16_t my_ntohs(uint16_t x) {
#ifdef _WIN32
    return ntohs(x);
#else
    return ntohs(x);
#endif
}

uint32_t my_ntohl(uint32_t x) {
#ifdef _WIN32
    return ntohl(x);
#else
    return ntohl(x);
#endif
}


struct ip_header ip_ntoh(const struct ip_header *hdr) {
    struct ip_header new_hdr = *hdr;

    new_hdr.len = my_ntohs(hdr->len);
    new_hdr.id = my_ntohs(hdr->id);
    new_hdr.flags_fragoff = my_ntohs(hdr->flags_fragoff);
    new_hdr.sum = my_ntohs(hdr->sum);
    new_hdr.src = my_ntohl(hdr->src);
    new_hdr.dst = my_ntohl(hdr->dst);

    return new_hdr;
}

struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint16_t dataoff_flags; // dataoff:4, reserved:6, flags:6
                            // (URG, ACK, PSH, RST, SYN, FIN)
                            // dataoff = header size
#define TCP_FLAGS(X) ((X)->dataoff_flags & 0x1F)
#define TCP_DATAOFF(X) (((X)->dataoff_flags >> 12) << 2)
    uint16_t window;
    uint16_t sum;
    uint16_t urg_ptr;
    uint32_t options;
};

struct tcp_header tcp_ntoh(const struct tcp_header *hdr) {
    struct tcp_header new_hdr = *hdr;

    new_hdr.src_port = my_ntohs(hdr->src_port);
    new_hdr.dst_port = my_ntohs(hdr->dst_port);
    new_hdr.seq = my_ntohl(hdr->seq);
    new_hdr.ack = my_ntohl(hdr->ack);
    new_hdr.dataoff_flags = my_ntohs(hdr->dataoff_flags);
    new_hdr.window = my_ntohs(hdr->window);
    new_hdr.sum = my_ntohs(hdr->sum);
    new_hdr.urg_ptr = my_ntohs(hdr->urg_ptr);

    return new_hdr;
}

struct udp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t len; // header + data
    uint16_t sum;
};

struct udp_header udp_ntoh(const struct udp_header *hdr) {
    struct udp_header new_hdr = *hdr;

    new_hdr.src_port = my_ntohs(hdr->src_port);
    new_hdr.dst_port = my_ntohs(hdr->dst_port);
    new_hdr.len = my_ntohs(hdr->len);
    new_hdr.sum = my_ntohs(hdr->sum);

    return new_hdr;
}