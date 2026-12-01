#ifndef LAB_H
#define LAB_H

/* Public interfaces for the in-memory pcap reader, byte parsers, and report.
 * All byte parsers accept a captured length and validate it before reading. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    PCAP_READ_RECORD,
    PCAP_READ_END,
    PCAP_READ_ERROR
} PcapReadResult;

typedef enum {
    PCAP_ERROR_NONE,
    PCAP_ERROR_SHORT_HEADER,
    PCAP_ERROR_PCAPNG,
    PCAP_ERROR_MAGIC,
    PCAP_ERROR_VERSION,
    PCAP_ERROR_LINK_TYPE,
    PCAP_ERROR_SHORT_RECORD_HEADER,
    PCAP_ERROR_SHORT_RECORD_DATA,
    PCAP_ERROR_CAPTURED_GT_ORIGINAL
} PcapError;

typedef struct {
    const uint8_t *bytes;
    size_t length;
    size_t offset;
    bool little_endian;
    PcapError error;
    size_t error_frame;
    size_t records_read;
} PcapReader;

typedef struct {
    uint32_t seconds;
    uint32_t microseconds;
    uint32_t captured_length;
    uint32_t original_length;
    const uint8_t *frame;
    size_t number;
} PcapRecord;

bool pcap_reader_init(PcapReader *reader, const uint8_t *bytes, size_t length);
PcapReadResult pcap_reader_next(PcapReader *reader, PcapRecord *record);
const char *pcap_error_message(PcapError error);

/* Link, network, and transport headers copied into aligned host-side values. */
typedef struct {
    uint8_t destination[6];
    uint8_t source[6];
    uint16_t type;
} EthernetHeader;

typedef struct {
    uint16_t operation;
    uint8_t sender_mac[6];
    uint8_t sender_ip[4];
    uint8_t target_mac[6];
    uint8_t target_ip[4];
} ArpHeader;

typedef struct {
    uint8_t header_length;
    uint16_t total_length;
    uint16_t identification;
    uint16_t fragment_field;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint8_t source[4];
    uint8_t destination[4];
} IPv4Header;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgement;
    uint8_t header_length;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
} TCPHeader;

typedef struct {
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
} UDPHeader;

bool parse_ethernet(const uint8_t *bytes, size_t length, EthernetHeader *header);
bool parse_arp(const uint8_t *bytes, size_t length, ArpHeader *header);
bool parse_ipv4(const uint8_t *bytes, size_t length, bool snaplen_truncated,
                IPv4Header *header);
bool parse_tcp(const uint8_t *bytes, size_t captured_length,
               size_t ip_payload_length, TCPHeader *header);
bool parse_udp(const uint8_t *bytes, size_t captured_length,
               size_t ip_payload_length, UDPHeader *header);
/* Returns zero for a valid checksum when called over a header/segment. */
uint16_t internet_checksum(const uint8_t *bytes, size_t length);
void format_mac(const uint8_t address[6], char output[18]);
void format_ipv4(const uint8_t address[4], char output[16]);
void format_tcp_flags(uint8_t flags, char output[9]);

typedef enum {
    FLOW_TCP,
    FLOW_UDP
} FlowProtocol;

typedef struct {
    FlowProtocol protocol;
    uint8_t address_a[4];
    uint8_t address_b[4];
    uint16_t port_a;
    uint16_t port_b;
    uint64_t packets;
    uint64_t bytes;
} Flow;

typedef struct {
    Flow *items;
    size_t count;
    size_t capacity;
} FlowTable;

/* Flow side A is the first source endpoint observed; reverse packets coalesce. */
bool flow_table_add(FlowTable *table, FlowProtocol protocol,
                    const uint8_t source[4], uint16_t source_port,
                    const uint8_t destination[4], uint16_t destination_port,
                    uint32_t original_frame_length);
void flow_table_print(const FlowTable *table, FILE *output);
void flow_table_free(FlowTable *table);

/* Decode a complete in-memory capture and write its report to the streams. */
bool report_capture(const uint8_t *bytes, size_t length, bool summary_only,
                    FILE *output, FILE *errors);

/* CLI worker is separate from main so its branches can be exercised by Unity. */
int run_program(int argc, char **argv);

#endif
