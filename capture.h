//#include <pcap/pcap.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h> // For malloc and free
#include <pcap.h> 
#ifdef _WIN32
#include <winsock2.h> // For ntohs on Windows
#include <iphlpapi.h> // For IP Helper API (if needed for device lookup)
#pragma comment(lib, "wpcap.lib") // Link with WinPcap library
#pragma comment(lib, "ws2_32.lib") // Link with Winsock library
#include <ws2tcpip.h> // For inet_ntop on Windows
#else // Linux

#include <netinet/in.h> // For ntohs on Linux
#include <net/ethernet.h> // For ether_header on Linux
#include <arpa/inet.h> // For inet_ntoa on Linux (if needed)
#endif

#include "proto_headers.h" // Assuming this contains your IP header definitions
#include "assemble1.h"   // Assuming this contains your IP assembly functions


void on_packet_arrive(u_char *args, const struct pcap_pkthdr* pkthdr, const u_char* packet);
int start_pkt_capture(void);

void on_packet_arrive(u_char *args, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    uint8_t *new_packet = (uint8_t *)malloc(pkthdr->caplen);
    if (new_packet == NULL) {
        perror("malloc failed"); // Handle allocation errors
        return;
    }
    memcpy(new_packet, packet, pkthdr->caplen);

    struct ether_header *eth_hdr = (struct ether_header *)new_packet;
    struct ip_header *ip_hdr = (struct ip_header *)(new_packet + sizeof(struct ether_header));

	*ip_hdr = ip_ntoh(ip_hdr);

    char *ip_pload = (char *)ip_hdr + IP_IHL(ip_hdr) * 4; // IHL is in 4-byte words
    int pload_len = (int)ip_hdr->len - IP_IHL(ip_hdr) * 4;
    
	// Print IP header details
	
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = ntohl(ip_hdr->src); // Convert to host byte order
    dst_addr.s_addr = ntohl(ip_hdr->dst); // Convert to host byte order

    printf("===== IP Header Information =====\n");
	printf("Source IP      : %s\n", inet_ntoa(src_addr));
    printf("Destination IP : %s\n", inet_ntoa(dst_addr));
    printf("Version        : %u\n", IP_VERSION(ip_hdr));
    printf("IHL            : %u bytes\n", IP_IHL(ip_hdr));
    printf("Type of Service: %u\n", ip_hdr->tos);
    printf("Total Length   : %u\n", ip_hdr->len);
    printf("Identification : %u\n", ip_hdr->id);
    printf("Flags          : DF=%u, MF=%u\n", IP_DF(ip_hdr), IP_MF(ip_hdr));
    printf("Fragment Offset: %u\n", IP_FRAGOFF(ip_hdr));
    printf("Time to Live   : %u\n", ip_hdr->ttl);
    printf("Protocol       : %u\n", ip_hdr->proto);
    printf("Header Checksum: %u\n", ip_hdr->sum);
	main_assembly(ip_hdr, ip_pload, pload_len);
    free(new_packet);
}

int start_pkt_capture(void) {
    pcap_t *handle;
    char *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "ip";
    bpf_u_int32 mask;
    bpf_u_int32 net;

#ifdef _WIN32
    // Find all available devices
    pcap_if_t *alldevs, *d;
    int dev_num = 0, i = 0;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return -1;
    }

    // Print all available devices
    printf("Available devices:\n");
    for (d = alldevs; d != NULL; d = d->next) {
        printf("%d. %s - %s\n", ++i, d->name, d->description ? d->description : "No description available");
    }

    printf("Enter the device number to use: ");
    scanf("%d", &dev_num);

    // Select the corresponding device
    d = alldevs;
    for (i = 1; i < dev_num && d != NULL; i++) {
        d = d->next;
    }

    if (d == NULL) {
        fprintf(stderr, "Invalid device selection\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    dev = d->name;  // Assign selected device
    printf("Using device: %s\n", dev);
#else
    dev = pcap_lookupdev(errbuf);
    if (dev == NULL) {
        fprintf(stderr, "Couldn't find default device: %s\n", errbuf);
        return -1;
    }
    printf("Using device: %s\n", dev);
#endif

    // Get network and mask
    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "Couldn't get netmask for device %s: %s\n", dev, errbuf);
        net = 0;
        mask = 0;
    }

    // Open the selected device for live capture
    handle = pcap_open_live(dev, MAX_IP_PKT_SIZE, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
#ifdef _WIN32
        pcap_freealldevs(alldevs);
#endif
        return -1;
    }
	

    printf("Device opened successfully: %s\n", dev);

    // Compile the filter
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        pcap_close(handle);
#ifdef _WIN32
        pcap_freealldevs(alldevs);
#endif
        return -1;
    }

    // Apply the filter
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        pcap_close(handle);
#ifdef _WIN32
        pcap_freealldevs(alldevs);
#endif
        return -1;
    }

    printf("Filter applied successfully: %s\n", filter_exp);
    printf("Listening for packets...\n");

    // Start capturing packets
    if (pcap_loop(handle, -1, on_packet_arrive, NULL) == -1) {
        fprintf(stderr, "Error starting packet capture: %s\n", pcap_geterr(handle));
        pcap_close(handle);
#ifdef _WIN32
        pcap_freealldevs(alldevs);
#endif
        return -1;
    }

    // Cleanup
    pcap_close(handle);
#ifdef _WIN32
    pcap_freealldevs(alldevs);
#endif

    return 0;
}
