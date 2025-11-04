#include "pcap_library1.h"
static char last_error[256];
volatile int stop_capture_flag=0;
volatile int packet_count_var=0;
EXPORT const char* get_last_error(){
    return last_error;
}
//declare a function pointer for python callback function
void (*py_callback)(const char *, int)=NULL;

EXPORT const char* list_interfaces() {
    static char interface_list[8192]; // Buffer to store the list of interfaces
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs, *device;

    interface_list[0] = '\0'; // Ensure the string is empty initially

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        snprintf(last_error, sizeof(last_error), "Error finding devices: %s", errbuf);
        return NULL;
    }

    device = alldevs;
    while (device != NULL) {
        const char *desc = (device->description) ? device->description : "No description available";
        strncat(interface_list, device->name, sizeof(interface_list) - strlen(interface_list) - 1);
        strncat(interface_list, "\n", sizeof(interface_list) - strlen(interface_list) - 1);
        device = device->next;
    }
    pcap_freealldevs(alldevs); // Free the device list
    return interface_list;
}
EXPORT void free_dynamic_memory(char* ptr){
    if(ptr){
        free(ptr);
    }
}
EXPORT void stop_capture(){
    stop_capture_flag=1;
}
EXPORT int packet_count(){
    return packet_count_var;
}
void on_packet_arrive(u_char *args, const struct pcap_pkthdr* pkthdr, const u_char* packet);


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
	/*printf("Source IP      : %s\n", inet_ntoa(src_addr));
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
    printf("Header Checksum: %u\n", ip_hdr->sum);*/
	//main_assembly(ip_hdr, ip_pload, pload_len);
    if(py_callback){
        py_callback(packet, pkthdr->caplen);
    }
    else {
        printf("no callback function set!\n");
    }
    free(new_packet);
}


EXPORT int start_pkt_capture(const char* interface_name, const char* pkt_filter, void (*callback)(const char *, int)) {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    bpf_u_int32 mask;
    bpf_u_int32 net;
    struct pcap_pkthdr *header;
    const u_char *packet;
    int result=0;
    py_callback=callback;
    // Get network and mask for the device
    if (pcap_lookupnet(interface_name, &net, &mask, errbuf) == -1) {
        snprintf(last_error, sizeof(last_error), "Error getting network info: %s", errbuf);
        net = 0;
        mask = 0;
    }

    // Open the device for packet capture
    handle = pcap_open_live(interface_name, MAX_IP_PKT_SIZE, 1, 1000, errbuf);
    if (handle == NULL) {
        snprintf(last_error, sizeof(last_error), "Error opening device: %s", errbuf);
        return -1;
    }
    
    printf("Device opened successfully: %s\n", interface_name);

    // Compile the provided filter
    if (pcap_compile(handle, &fp, pkt_filter, 0, net) == -1) {
        snprintf(last_error, sizeof(last_error), "Error compiling filter: %s", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }

    // Apply the compiled filter
    if (pcap_setfilter(handle, &fp) == -1) {
        snprintf(last_error, sizeof(last_error), "Error setting filter: %s", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return -1;
    }

    printf("Filter applied successfully: %s\n", pkt_filter);
    printf("Listening for packets...\n");

    // Start packet capture loop
    /*if (pcap_loop(handle, -1, on_packet_arrive, NULL) == -1) {
        snprintf(last_error,sizeof(last_error), "Error starting packet capture: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }*/
   stop_capture_flag=0;
   while (!stop_capture_flag) {
    result = pcap_next_ex(handle, &header, &packet);
    if (result == 1) {  // Packet received
        on_packet_arrive(NULL, header, packet);
        packet_count_var++;
    } else if (result == 0) {
        continue;  // Timeout, no packet received
    } else if (result == PCAP_ERROR_BREAK) {
        break;  // Stopping due to break condition
    } else {
        snprintf(last_error, sizeof(last_error), "Error during packet capture: %s", pcap_geterr(handle));
        break;
    }
}


    // Cleanup
    pcap_freecode(&fp);
    pcap_close(handle);

    return 0;
}