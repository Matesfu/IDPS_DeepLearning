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
#include <stdio.h>
#include <string.h>
#include <stdlib.h> // For malloc and free
#include <pcap.h> 

#include "proto_headers.h" // Assuming this contains your IP header definitions
//#include "assemble1.h"   // Assuming this contains your IP assembly functions

/* Function declarations */
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif
#define MAX_ANALYSIS_SIZE 1024
#define MAX_IP_PKT_SIZE 65536

EXPORT int start_pkt_capture(const char* interface_name, const char* pkt_filter, void (*callback)(const char *, int));
EXPORT const char* list_interfaces();
EXPORT const char* get_last_error();
EXPORT void free_dynamic_memory(char* ptr);
EXPORT void stop_capture();
EXPORT int packet_count();