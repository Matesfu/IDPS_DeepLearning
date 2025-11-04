#include <stdio.h>
#include <string.h>
#include <stdlib.h>
//#include "assemble1.h"
#include "capture.h"
//#include "proto_headers.h"
int main(){
	 printf("Starting Packet Capture...\n");

    // Call the function to start capturing packets
    if (start_pkt_capture() == -1) {
        fprintf(stderr, "Error starting packet capture.\n");
        return 1;
    }

    return 0;
}