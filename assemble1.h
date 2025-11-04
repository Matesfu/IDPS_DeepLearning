#ifndef ASSEMBLE1_H
#define ASSEMBLE1_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "proto_headers.h"

struct frag_point {
    uint32_t src;
    uint32_t dst;
    uint16_t id;
    struct frag_assemble *assemble;
    struct frag_point *nxt;
};

struct frag_assemble {
    struct ip_header *hdr;
    uint16_t frag_offset;        // Fragment offset (in bytes)
    uint8_t mf_flag;             // More Fragments flag (1 if more fragments, 0 otherwise)
    char *pload;
    int pload_len;
    struct frag_assemble *nxt;
};

struct frag_point *global_frag_point = NULL; // Global frag_point structure

/*int is_fragmented(const struct ip_header *hdr) {
    uint16_t frag_offset = IP_FRAGOFF(hdr->flags_fragoff);
    uint8_t mf_flag = IP_MF(hdr->flags_fragoff);
    return (mf_flag || frag_offset > 0); // Fragmented if MF flag is set or offset > 0
}*/
int is_fragmented(const struct ip_header *hdr) {
    uint16_t frag_offset = IP_FRAGOFF(hdr); // Pass the entire hdr structure
    uint8_t mf_flag = IP_MF(hdr);          // Pass the entire hdr structure
    return (mf_flag || frag_offset > 0);   // Fragmented if MF flag is set or offset > 0
}

struct frag_point* find_or_create_frag_point(struct frag_point **head, uint32_t src, uint32_t dst, uint16_t id) {
    struct frag_point *current = *head;
    while (current) {
        if (current->src == src && current->dst == dst && current->id == id) {
            return current;
        }
        current = current->nxt;
    }

    struct frag_point *new_frag_point = (struct frag_point *)malloc(sizeof(struct frag_point));
    if (!new_frag_point) {
        perror("Failed to allocate memory for frag_point");
        return NULL;
    }
    new_frag_point->src = src;
    new_frag_point->dst = dst;
    new_frag_point->id = id;
    new_frag_point->assemble = NULL;
    new_frag_point->nxt = *head;
    *head = new_frag_point;
	printf("Source IP: %u\n", src);
    return new_frag_point;
}

struct frag_assemble* assembler(struct frag_point* point, struct ip_header *hdr, char* pload, int pload_len) {
    struct frag_assemble* new_fragment = (struct frag_assemble*)malloc(sizeof(struct frag_assemble));
    if (!new_fragment) {
        perror("Failed to allocate memory for frag_assemble");
        return NULL;
    }
    new_fragment->hdr = (struct ip_header*)malloc(sizeof(struct ip_header));
    if (!new_fragment->hdr) {
        perror("Failed to allocate memory for new_fragment->hdr");
        free(new_fragment);
        return NULL;
    }
    memcpy(new_fragment->hdr, hdr, sizeof(struct ip_header));
    //new_fragment->frag_offset = IP_FRAGOFF(hdr->flags_fragoff);
    //new_fragment->mf_flag = IP_MF(hdr->flags_fragoff);
	new_fragment->frag_offset = IP_FRAGOFF(hdr);
    new_fragment->mf_flag = IP_MF(hdr);

    new_fragment->pload = (char *)malloc(pload_len);
    if (!new_fragment->pload) {
        perror("Failed to allocate memory for new_fragment->pload");
        free(new_fragment->hdr);
        free(new_fragment);
        return NULL;
    }
    memcpy(new_fragment->pload, pload, pload_len);
    new_fragment->pload_len = pload_len;
    new_fragment->nxt = NULL;

    struct frag_assemble **current = &(point->assemble);
    while (*current && (*current)->frag_offset < new_fragment->frag_offset) {
        current = &((*current)->nxt);
    }
    new_fragment->nxt = *current;
    *current = new_fragment;

    return new_fragment;
}

char* reassemble_packet(struct frag_point* point, int *total_len) {
    struct frag_assemble *current = point->assemble;
    if (!current) {
        return NULL;
    }
    *total_len = 0;
    while (current) {
        *total_len += current->pload_len;
        current = current->nxt;
    }
    *total_len += sizeof(struct ip_header); // Add space for the IP header

    char *reassembled_packet = (char *)malloc(*total_len);
    if (!reassembled_packet) {
        perror("Failed to allocate memory for reassembled packet");
        return NULL;
    }

    int offset = 0;
    current = point->assemble;
    memcpy(reassembled_packet, current->hdr, sizeof(struct ip_header));
    offset = sizeof(struct ip_header);
    while (current) {
        memcpy(reassembled_packet + offset, current->pload, current->pload_len);
        offset += current->pload_len;
        current = current->nxt;
    }

    return reassembled_packet;
}

void main_assembly(const struct ip_header *hdr, const char* pload, int pload_len) {
    // Check if the packet is fragmented
    if (!is_fragmented(hdr)) {
        printf("Packet is not fragmented. Processing normally.\n");
		printf("%s\n", pload);
        return; // No need for reassembly
    }

    // Find or create a fragment tracking point
	printf("Packet is fragmented.\n");
    struct frag_point* point = find_or_create_frag_point(&global_frag_point, hdr->src, hdr->dst, hdr->id);
    if (!point) {
        perror("Failed to find or create frag_point");
        return;
    }

    // Store the fragment in the structure
	printf("fragmented is going to store in structure!\n");
    struct frag_assemble* new_fragment = assembler(point, (struct ip_header*)hdr, (char*)pload, pload_len);
    if (!new_fragment) {
        perror("Failed to store fragment");
        return;
    }

    // If this is the last fragment (MF flag is 0), attempt reassembly
    if (new_fragment->mf_flag == 0) {
        int total_len;
        char* reassembled_packet = reassemble_packet(point, &total_len);
        if (reassembled_packet) {
            printf("Reassembled packet of length %d bytes.\n", total_len);
			printf("%s\n", *reassembled_packet);
            free(reassembled_packet); // Free memory after processing
        }

        // Free fragment structures after reassembly
        struct frag_assemble *current = point->assemble;
        while (current) {
            struct frag_assemble *next = current->nxt;
            free(current->hdr);
            free(current->pload);
            free(current);
            current = next;
        }
        point->assemble = NULL;
    }
}
#endif