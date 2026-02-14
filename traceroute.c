/*
 * Traceroute Implementation
 * -------------------------
 * This program maps the path to a destination IP by exploiting the "Time To Live" (TTL) 
 * field in the IP header. Each router (hop) that handles the packet decrements TTL. 
 * If TTL reaches 0, the router discards the packet and sends an ICMP "Time Exceeded" 
 * message back to the sender.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>    // For inet_pton and inet_ntop (IP string conversion)
#include <netinet/ip_icmp.h> // For struct icmp and ICMP macros
#include <netinet/in.h>   // For sockaddr_in
#include <sys/socket.h>   // For socket, setsockopt, etc.
#include <sys/time.h>     // For struct timeval

#define MAX_HOPS 30       // Limit the search to 30 routers away
#define TIMEOUT_SEC 1     // Wait 1 second for a response before printing '*'

/**
 * Standard Internet Checksum Algorithm (RFC 1071)
 * Calculates a 16-bit one's complement sum of the data.
 * Required for the ICMP header to be considered valid by routers.
 */
unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    for (; len > 1; len -= 2) sum += *buf++;
    if (len == 1) sum += *(unsigned char*)buf;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return ~sum;
}

int main(int argc, char *argv[]) {
    // 1. Argument Validation
    if (argc != 2) {
        printf("Usage: %s <IP address>\n", argv[0]);
        return 1;
    }

    int sock;
    struct sockaddr_in dest;
    struct timeval timeout = {TIMEOUT_SEC, 0};

    /**
     * 2. Raw Socket Creation
     * AF_INET: IPv4
     * SOCK_RAW: Direct access to network protocols (bypasses TCP/UDP)
     * IPPROTO_ICMP: We want to send and receive ICMP packets
     * NOTE: Requires ROOT/sudo privileges.
     */
    sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) { 
        perror("Socket (Are you root?)"); 
        return 1; 
    }

    // 3. Set Receive Timeout
    // Prevents the program from hanging forever if a router doesn't respond.
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    // 4. Destination Address Setup
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    // Converts IP string (e.g., "8.8.8.8") to binary format
    inet_pton(AF_INET, argv[1], &dest.sin_addr);

    /**
     * 5. The Traceroute Loop
     * We start with a TTL of 1 (reaches the first router).
     * Then TTL 2 (reaches the second router), and so on.
     */
    for (int ttl = 1; ttl <= MAX_HOPS; ttl++) {
        
        // Update the Socket's TTL for this specific iteration
        // This tells the kernel to put this TTL value in the outgoing IP header.
        setsockopt(sock, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));

        // 6. Build ICMP Echo Request Packet
        struct icmp icmp_packet;
        memset(&icmp_packet, 0, sizeof(icmp_packet));

        icmp_packet.icmp_type = ICMP_ECHO; // We are technically sending a "Ping"
        icmp_packet.icmp_code = 0;
        icmp_packet.icmp_id   = htons(ttl); // Use TTL as ID for tracking
        icmp_packet.icmp_seq  = htons(ttl); // Use TTL as Sequence
        icmp_packet.icmp_cksum = 0;         // Must be 0 before calculation
        icmp_packet.icmp_cksum = checksum(&icmp_packet, sizeof(icmp_packet));

        // 7. Send the Packet
        sendto(sock, &icmp_packet, sizeof(icmp_packet), 0,
               (struct sockaddr*)&dest, sizeof(dest));

        struct sockaddr_in reply;
        socklen_t len = sizeof(reply);
        char buf[512];

        /**
         * 8. Wait for Response
         * We expect either:
         * a) ICMP Type 11 (Time Exceeded) from an intermediate router.
         * b) ICMP Type 0 (Echo Reply) from the final destination.
         */
        if (recvfrom(sock, buf, sizeof(buf), 0,
                     (struct sockaddr*)&reply, &len) > 0) {
            
            char ip[INET_ADDRSTRLEN];
            // Convert the binary source address of the responder back to a string
            inet_ntop(AF_INET, &reply.sin_addr, ip, sizeof(ip));
            
            printf("%2d  %s\n", ttl, ip);

            // 9. Check if we reached the final goal
            if (strcmp(ip, argv[1]) == 0) {
                printf("Trace complete.\n");
                break; 
            }
        } else {
            // No response within TIMEOUT_SEC
            printf("%2d  *\n", ttl);
        }
    }

    close(sock);
    return 0;
}

