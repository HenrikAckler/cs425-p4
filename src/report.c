#include "lab.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static bool same_endpoint(const uint8_t address_a[4], uint16_t port_a,
                          const uint8_t address_b[4], uint16_t port_b,
                          const uint8_t address[4], uint16_t port,
                          const uint8_t other_address[4], uint16_t other_port)
{
    return memcmp(address_a, address, 4U) == 0 && port_a == port &&
           memcmp(address_b, other_address, 4U) == 0 &&
           port_b == other_port;
}

bool flow_table_add(FlowTable *table, FlowProtocol protocol,
                    const uint8_t source[4], uint16_t source_port,
                    const uint8_t destination[4], uint16_t destination_port,
                    uint32_t original_frame_length)
{
    size_t i;
    Flow *flow = NULL;
    if (table == NULL || source == NULL || destination == NULL ||
        (protocol != FLOW_TCP && protocol != FLOW_UDP)) {
        return false;
    }
    for (i = 0U; i < table->count; i++) {
        Flow *candidate = &table->items[i];
        if (candidate->protocol == protocol &&
            (same_endpoint(candidate->address_a, candidate->port_a,
                           candidate->address_b, candidate->port_b,
                           source, source_port, destination,
                           destination_port) ||
             same_endpoint(candidate->address_a, candidate->port_a,
                           candidate->address_b, candidate->port_b,
                           destination, destination_port, source,
                           source_port))) {
            flow = candidate;
            break;
        }
    }
    if (flow == NULL) {
        if (table->count == table->capacity) {
            size_t new_capacity = table->capacity == 0U ? 4U : table->capacity * 2U;
            Flow *new_items;
            if (new_capacity < table->capacity || // GCOVR_EXCL_BR_LINE
                new_capacity > SIZE_MAX / sizeof(*table->items)) { // GCOVR_EXCL_BR_LINE
                return false; // GCOVR_EXCL_LINE: impossible for a valid allocated table.
            }
            new_items = realloc(table->items, new_capacity * sizeof(*table->items));
            if (new_items == NULL) { // GCOVR_EXCL_BR_LINE
                return false; // GCOVR_EXCL_LINE: allocation failure.
            }
            table->items = new_items;
            table->capacity = new_capacity;
        }
        flow = &table->items[table->count++];
        memset(flow, 0, sizeof(*flow));
        flow->protocol = protocol;
        memcpy(flow->address_a, source, 4U);
        memcpy(flow->address_b, destination, 4U);
        flow->port_a = source_port;
        flow->port_b = destination_port;
    }
    flow->packets++;
    flow->bytes += (uint64_t)original_frame_length;
    return true;
}

void flow_table_print(const FlowTable *table, FILE *output)
{
    size_t i;
    if (table == NULL || output == NULL) {
        return;
    }
    for (i = 0U; i < table->count; i++) {
        char address_a[16];
        char address_b[16];
        const Flow *flow = &table->items[i];
        format_ipv4(flow->address_a, address_a);
        format_ipv4(flow->address_b, address_b);
        (void)fprintf(output, "%s %s:%u <> %s:%u packets=%" PRIu64
                      " bytes=%" PRIu64 "\n",
                      flow->protocol == FLOW_TCP ? "TCP" : "UDP",
                      address_a, (unsigned)flow->port_a, address_b,
                      (unsigned)flow->port_b, flow->packets, flow->bytes);
    }
}

void flow_table_free(FlowTable *table)
{
    if (table != NULL) {
        free(table->items);
        table->items = NULL;
        table->count = 0U;
        table->capacity = 0U;
    }
}

/* Add an even number of network-order bytes to a checksum accumulator. */
static uint32_t checksum_add(uint32_t sum, const uint8_t *bytes, size_t length)
{
    size_t i;
    for (i = 0U; i + 1U < length; i += 2U) {
        sum += ((uint32_t)bytes[i] << 8) | (uint32_t)bytes[i + 1U];
    }
    if ((length & 1U) != 0U) {
        sum += (uint32_t)bytes[length - 1U] << 8;
    }
    return sum;
}

static uint16_t transport_checksum(const IPv4Header *ip, const uint8_t *segment,
                                  size_t length, uint8_t protocol)
{
    uint8_t pseudo_header[12];
    uint32_t sum = 0U;
    pseudo_header[0] = ip->source[0];
    pseudo_header[1] = ip->source[1];
    pseudo_header[2] = ip->source[2];
    pseudo_header[3] = ip->source[3];
    pseudo_header[4] = ip->destination[0];
    pseudo_header[5] = ip->destination[1];
    pseudo_header[6] = ip->destination[2];
    pseudo_header[7] = ip->destination[3];
    pseudo_header[8] = 0U;
    pseudo_header[9] = protocol;
    pseudo_header[10] = (uint8_t)(length >> 8);
    pseudo_header[11] = (uint8_t)length;
    /* TCP/UDP checksums include the IPv4 pseudo-header plus the full segment. */
    sum = checksum_add(sum, pseudo_header, sizeof(pseudo_header));
    sum = checksum_add(sum, segment, length);
    while ((sum >> 16) != 0U) {
        sum = (sum & UINT32_C(0xffff)) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static void print_ipv4_line(FILE *output, size_t number, double elapsed,
                            const IPv4Header *ip, const char *suffix)
{
    char source[16];
    char destination[16];
    format_ipv4(ip->source, source);
    format_ipv4(ip->destination, destination);
    (void)fprintf(output, "%zu %.6f IPv4 %s > %s proto=%u%s\n", number,
                  elapsed, source, destination, (unsigned)ip->protocol, suffix);
}

static void print_frame(FILE *output, size_t number, double elapsed,
                        const char *description)
{
    (void)fprintf(output, "%zu %.6f %s\n", number, elapsed, description);
}

static void decode_frame(const PcapRecord *record, double elapsed,
                         FlowTable *flows, FILE *output, bool print_lines)
{
    EthernetHeader ethernet;
    char description[256];
    /* Dispatch in stack order; each malformed layer stops only this frame. */
    if (record->captured_length == 0U ||
        !parse_ethernet(record->frame, record->captured_length, &ethernet)) {
        if (print_lines) print_frame(output, record->number, elapsed, "malformed Ethernet");
        return;
    }
    if (ethernet.type == UINT16_C(0x0806)) {
        ArpHeader arp;
        if (!parse_arp(record->frame + 14U, (size_t)record->captured_length - 14U,
                       &arp)) {
            if (print_lines) print_frame(output, record->number, elapsed, "malformed ARP");
        } else if (arp.operation == 1U) {
            char target[16];
            char sender[16];
            format_ipv4(arp.target_ip, target);
            format_ipv4(arp.sender_ip, sender);
            (void)snprintf(description, sizeof(description),
                           "ARP request who-has %s tell %s", target, sender);
            if (print_lines) print_frame(output, record->number, elapsed, description);
        } else if (arp.operation == 2U) {
            char sender[16];
            char mac[18];
            format_ipv4(arp.sender_ip, sender);
            format_mac(arp.sender_mac, mac);
            (void)snprintf(description, sizeof(description), "ARP reply %s is-at %s",
                           sender, mac);
            if (print_lines) print_frame(output, record->number, elapsed, description);
        } else {
            (void)snprintf(description, sizeof(description), "ARP op=%u",
                           (unsigned)arp.operation);
            if (print_lines) print_frame(output, record->number, elapsed, description);
        }
        return;
    }
    if (ethernet.type != UINT16_C(0x0800)) {
        (void)snprintf(description, sizeof(description), "Ethernet type=0x%04x",
                       (unsigned)ethernet.type);
        if (print_lines) print_frame(output, record->number, elapsed, description);
        return;
    }
    {
        const uint8_t *ip_bytes = record->frame + 14U;
        size_t captured_ip_length = (size_t)record->captured_length - 14U;
        bool snaplen_truncated = record->captured_length < record->original_length;
        IPv4Header ip;
        size_t ip_payload_length;
        size_t captured_payload_length;
        const uint8_t *transport;
        if (!parse_ipv4(ip_bytes, captured_ip_length, snaplen_truncated, &ip)) {
            if (print_lines) print_frame(output, record->number, elapsed, "malformed IPv4");
            return;
        }
        if (internet_checksum(ip_bytes, ip.header_length) != 0U) {
            print_ipv4_line(output, record->number, elapsed, &ip, " bad-header-cksum");
            return;
        }
        if ((ip.fragment_field & UINT16_C(0x3fff)) != 0U) {
            print_ipv4_line(output, record->number, elapsed, &ip, " fragment");
            return;
        }
        if (ip.protocol != 6U && ip.protocol != 17U) {
            print_ipv4_line(output, record->number, elapsed, &ip, "");
            return;
        }
        ip_payload_length = (size_t)ip.total_length - (size_t)ip.header_length;
        captured_payload_length = captured_ip_length - (size_t)ip.header_length;
        if (captured_payload_length > ip_payload_length) {
            captured_payload_length = ip_payload_length; /* Drop Ethernet padding. */
        }
        transport = ip_bytes + ip.header_length;
        if (ip.protocol == 6U) {
            TCPHeader tcp;
            char source[16];
            char destination[16];
            char flags[9];
            const char *status;
            size_t payload_length;
            if (!parse_tcp(transport, captured_payload_length, ip_payload_length, &tcp)) {
                if (print_lines) print_frame(output, record->number, elapsed, "malformed TCP");
                return;
            }
            status = captured_payload_length < ip_payload_length ? "partial" :
                     (transport_checksum(&ip, transport, ip_payload_length, 6U) == 0U
                          ? "ok" : "bad");
            payload_length = ip_payload_length - (size_t)tcp.header_length;
            format_ipv4(ip.source, source);
            format_ipv4(ip.destination, destination);
            format_tcp_flags(tcp.flags, flags);
            (void)snprintf(description, sizeof(description),
                           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32
                           " ack=%" PRIu32 " win=%u len=%zu cksum=%s",
                           source, (unsigned)tcp.source_port, destination,
                           (unsigned)tcp.destination_port, flags, tcp.sequence,
                           tcp.acknowledgement, (unsigned)tcp.window,
                           payload_length, status);
            if (print_lines) print_frame(output, record->number, elapsed, description);
            (void)flow_table_add(flows, FLOW_TCP, ip.source, tcp.source_port,
                                 ip.destination, tcp.destination_port,
                                 record->original_length);
        } else {
            UDPHeader udp;
            char source[16];
            char destination[16];
            const char *status;
            size_t checksum_length;
            if (!parse_udp(transport, captured_payload_length, ip_payload_length, &udp)) {
                if (print_lines) print_frame(output, record->number, elapsed, "malformed UDP");
                return;
            }
            checksum_length = (size_t)udp.length;
            if (udp.checksum == 0U) {
                status = "none";
            } else if (captured_payload_length < checksum_length) {
                status = "partial";
            } else {
                status = transport_checksum(&ip, transport, checksum_length, 17U) == 0U
                             ? "ok" : "bad";
            }
            format_ipv4(ip.source, source);
            format_ipv4(ip.destination, destination);
            (void)snprintf(description, sizeof(description),
                           "UDP %s:%u > %s:%u len=%u cksum=%s", source,
                           (unsigned)udp.source_port, destination,
                           (unsigned)udp.destination_port,
                           (unsigned)(udp.length - 8U), status);
            if (print_lines) print_frame(output, record->number, elapsed, description);
            (void)flow_table_add(flows, FLOW_UDP, ip.source, udp.source_port,
                                 ip.destination, udp.destination_port,
                                 record->original_length);
        }
    }
}

bool report_capture(const uint8_t *bytes, size_t length, bool summary_only,
                    FILE *output, FILE *errors)
{
    PcapReader reader;
    PcapRecord record;
    PcapReadResult result;
    FlowTable flows = {0};
    uint32_t first_seconds = 0U;
    uint32_t first_microseconds = 0U;
    bool have_first = false;
    if (output == NULL || errors == NULL) {
        return false;
    }
    /* Emit as we read, so a damaged record preserves all earlier frame output. */
    if (!pcap_reader_init(&reader, bytes, length)) {
        (void)fprintf(errors, "error: %s\n", pcap_error_message(reader.error));
        return false;
    }
    for (;;) {
        double elapsed;
        result = pcap_reader_next(&reader, &record);
        if (result == PCAP_READ_END) {
            break;
        }
        if (result == PCAP_READ_ERROR) {
            (void)fprintf(errors, "error: %s at frame %zu\n",
                          pcap_error_message(reader.error), reader.error_frame);
            flow_table_free(&flows);
            return false;
        }
        if (!have_first) {
            first_seconds = record.seconds;
            first_microseconds = record.microseconds;
            have_first = true;
        }
        elapsed = (double)((int64_t)record.seconds - (int64_t)first_seconds) +
                  (double)((int64_t)record.microseconds -
                           (int64_t)first_microseconds) / 1000000.0;
        decode_frame(&record, elapsed, &flows, output, !summary_only);
    }
    if (!summary_only) {
        (void)fputc('\n', output);
    }
    flow_table_print(&flows, output);
    flow_table_free(&flows);
    return true;
}
