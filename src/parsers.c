#include "lab.h"

#include <stdio.h>
#include <string.h>

static uint16_t be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static uint32_t be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

/* Each parser validates the full fixed/variable header before copying fields. */
bool parse_ethernet(const uint8_t *bytes, size_t length, EthernetHeader *header)
{
    if (bytes == NULL || header == NULL || length < 14U) {
        return false;
    }
    memcpy(header->destination, bytes, 6U);
    memcpy(header->source, bytes + 6U, 6U);
    header->type = be16(bytes + 12U);
    return true;
}

bool parse_arp(const uint8_t *bytes, size_t length, ArpHeader *header)
{
    if (bytes == NULL || header == NULL || length < 28U) {
        return false;
    }
    if (be16(bytes) != 1U || be16(bytes + 2U) != UINT16_C(0x0800) ||
        bytes[4] != 6U || bytes[5] != 4U) {
        return false;
    }
    header->operation = be16(bytes + 6U);
    memcpy(header->sender_mac, bytes + 8U, 6U);
    memcpy(header->sender_ip, bytes + 14U, 4U);
    memcpy(header->target_mac, bytes + 18U, 6U);
    memcpy(header->target_ip, bytes + 24U, 4U);
    return true;
}

bool parse_ipv4(const uint8_t *bytes, size_t length, bool snaplen_truncated,
                IPv4Header *header)
{
    uint8_t version;
    uint8_t ihl;
    uint16_t total_length;
    size_t header_length;
    if (bytes == NULL || header == NULL || length < 20U) {
        return false;
    }
    version = (uint8_t)(bytes[0] >> 4);
    ihl = (uint8_t)(bytes[0] & 0x0fU);
    if (version != 4U || ihl < 5U) {
        return false;
    }
    header_length = (size_t)ihl * 4U;
    if (header_length > length) {
        return false;
    }
    total_length = be16(bytes + 2U);
    /* A short capture is legal only when pcap says snaplen cut the frame. */
    if ((size_t)total_length < header_length ||
        ((size_t)total_length > length && !snaplen_truncated)) {
        return false;
    }
    header->header_length = (uint8_t)header_length;
    header->total_length = total_length;
    header->identification = be16(bytes + 4U);
    header->fragment_field = be16(bytes + 6U);
    header->ttl = bytes[8];
    header->protocol = bytes[9];
    header->checksum = be16(bytes + 10U);
    memcpy(header->source, bytes + 12U, 4U);
    memcpy(header->destination, bytes + 16U, 4U);
    return true;
}

bool parse_tcp(const uint8_t *bytes, size_t captured_length,
               size_t ip_payload_length, TCPHeader *header)
{
    size_t header_length;
    if (bytes == NULL || header == NULL || captured_length < 20U) {
        return false;
    }
    header_length = (size_t)(bytes[12] >> 4) * 4U;
    if (header_length < 20U || header_length > captured_length ||
        header_length > ip_payload_length) {
        return false;
    }
    header->source_port = be16(bytes);
    header->destination_port = be16(bytes + 2U);
    header->sequence = be32(bytes + 4U);
    header->acknowledgement = be32(bytes + 8U);
    header->header_length = (uint8_t)header_length;
    header->flags = bytes[13];
    header->window = be16(bytes + 14U);
    header->checksum = be16(bytes + 16U);
    return true;
}

bool parse_udp(const uint8_t *bytes, size_t captured_length,
               size_t ip_payload_length, UDPHeader *header)
{
    uint16_t udp_length;
    if (bytes == NULL || header == NULL || captured_length < 8U) {
        return false;
    }
    udp_length = be16(bytes + 4U);
    if (udp_length < 8U || (size_t)udp_length > ip_payload_length) {
        return false;
    }
    header->source_port = be16(bytes);
    header->destination_port = be16(bytes + 2U);
    header->length = udp_length;
    header->checksum = be16(bytes + 6U);
    return true;
}

uint16_t internet_checksum(const uint8_t *bytes, size_t length)
{
    uint32_t sum = 0U;
    size_t offset = 0U;
    if (bytes == NULL) {
        return 0U;
    }
    /* Network-order pairs; an odd trailing byte occupies the high half-word. */
    while (offset + 1U < length) {
        sum += ((uint32_t)bytes[offset] << 8) | (uint32_t)bytes[offset + 1U];
        offset += 2U;
    }
    if (offset < length) {
        sum += (uint32_t)bytes[offset] << 8;
    }
    /* Fold carries until none remain; a long input can produce multiple carries. */
    while ((sum >> 16) != 0U) {
        sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

void format_mac(const uint8_t address[6], char output[18])
{
    if (output == NULL) {
        return;
    }
    if (address == NULL) {
        output[0] = '\0';
        return;
    }
    (void)snprintf(output, 18U, "%02x:%02x:%02x:%02x:%02x:%02x",
                   (unsigned)address[0], (unsigned)address[1],
                   (unsigned)address[2], (unsigned)address[3],
                   (unsigned)address[4], (unsigned)address[5]);
}

void format_ipv4(const uint8_t address[4], char output[16])
{
    if (output == NULL) {
        return;
    }
    if (address == NULL) {
        output[0] = '\0';
        return;
    }
    (void)snprintf(output, 16U, "%u.%u.%u.%u", (unsigned)address[0],
                   (unsigned)address[1], (unsigned)address[2],
                   (unsigned)address[3]);
}

void format_tcp_flags(uint8_t flags, char output[9])
{
    static const struct {
        uint8_t mask;
        char letter;
    } flag_order[] = {{0x01U, 'F'}, {0x02U, 'S'}, {0x04U, 'R'},
                      {0x08U, 'P'}, {0x20U, 'U'}, {0x40U, 'E'},
                      {0x80U, 'W'}};
    size_t used = 0U;
    size_t i;
    if (output == NULL) {
        return;
    }
    if (flags == 0U) {
        output[0] = '\0';
        return;
    }
    for (i = 0U; i < sizeof(flag_order) / sizeof(flag_order[0]); i++) {
        if ((flags & flag_order[i].mask) != 0U) {
            output[used++] = flag_order[i].letter;
        }
    }
    if ((flags & 0x10U) != 0U) {
        output[used++] = '.';
    }
    output[used] = '\0';
}
