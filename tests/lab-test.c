#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness/unity.h"
#include "../src/lab.h"

#define TEST_CAPACITY 4096U

void setUp(void) {}
void tearDown(void) {}
int main_exclude(int argc, char **argv);

static void put_be16(uint8_t *at, uint16_t value)
{
    at[0] = (uint8_t)(value >> 8);
    at[1] = (uint8_t)value;
}

static void put_be32(uint8_t *at, uint32_t value)
{
    at[0] = (uint8_t)(value >> 24);
    at[1] = (uint8_t)(value >> 16);
    at[2] = (uint8_t)(value >> 8);
    at[3] = (uint8_t)value;
}

static void put_order16(uint8_t *at, uint16_t value, bool little)
{
    at[little ? 0 : 1] = (uint8_t)value;
    at[little ? 1 : 0] = (uint8_t)(value >> 8);
}

static void put_order32(uint8_t *at, uint32_t value, bool little)
{
    unsigned i;
    for (i = 0U; i < 4U; i++) {
        unsigned shift = little ? i * 8U : (3U - i) * 8U;
        at[i] = (uint8_t)(value >> shift);
    }
}

static size_t make_pcap(uint8_t *file, bool little)
{
    memset(file, 0, 24U);
    put_order32(file, UINT32_C(0xa1b2c3d4), little);
    put_order16(file + 4U, 2U, little);
    put_order16(file + 6U, 4U, little);
    put_order32(file + 16U, 65535U, little);
    put_order32(file + 20U, 1U, little);
    return 24U;
}

static size_t append_record(uint8_t *file, size_t offset, bool little,
                            const uint8_t *frame, size_t captured,
                            size_t original, uint32_t seconds,
                            uint32_t microseconds)
{
    put_order32(file + offset, seconds, little);
    put_order32(file + offset + 4U, microseconds, little);
    put_order32(file + offset + 8U, (uint32_t)captured, little);
    put_order32(file + offset + 12U, (uint32_t)original, little);
    if (captured != 0U) memcpy(file + offset + 16U, frame, captured);
    return offset + 16U + captured;
}

static size_t make_ipv4_frame(uint8_t *frame, uint8_t protocol,
                              const uint8_t *transport, size_t transport_length,
                              uint8_t options_words, uint16_t fragment_field,
                              bool valid_checksum)
{
    size_t ip_header = 20U + (size_t)options_words * 4U;
    size_t frame_length = 14U + ip_header + transport_length;
    uint8_t *ip = frame + 14U;
    memset(frame, 0, frame_length);
    frame[0] = 0x10U;
    frame[6] = 0x20U;
    put_be16(frame + 12U, UINT16_C(0x0800));
    ip[0] = (uint8_t)(0x40U | (uint8_t)(ip_header / 4U));
    put_be16(ip + 2U, (uint16_t)(ip_header + transport_length));
    put_be16(ip + 4U, 42U);
    put_be16(ip + 6U, fragment_field);
    ip[8] = 64U;
    ip[9] = protocol;
    ip[12] = 10U;
    ip[15] = 1U;
    ip[16] = 10U;
    ip[19] = 2U;
    if (options_words != 0U) memset(ip + 20U, 1, (size_t)options_words * 4U);
    if (transport_length != 0U) memcpy(ip + ip_header, transport, transport_length);
    if (valid_checksum) {
        put_be16(ip + 10U, internet_checksum(ip, ip_header));
    } else {
        ip[10] = 0U;
        ip[11] = 0U;
    }
    return frame_length;
}

static size_t make_tcp_segment(uint8_t *tcp, uint8_t flags, size_t payload_length)
{
    size_t length = 20U + payload_length;
    memset(tcp, 0, length);
    put_be16(tcp, 5000U);
    put_be16(tcp + 2U, 80U);
    put_be32(tcp + 4U, 123U);
    put_be32(tcp + 8U, 456U);
    tcp[12] = 0x50U;
    tcp[13] = flags;
    put_be16(tcp + 14U, 4096U);
    if (payload_length != 0U) memset(tcp + 20U, 'x', payload_length);
    return length;
}

static size_t make_udp_segment(uint8_t *udp, uint16_t udp_length,
                               uint16_t checksum)
{
    memset(udp, 0, udp_length < 8U ? 8U : udp_length);
    put_be16(udp, 5000U);
    put_be16(udp + 2U, 6000U);
    put_be16(udp + 4U, udp_length);
    put_be16(udp + 6U, checksum);
    if (udp_length > 8U) memset(udp + 8U, 'u', (size_t)udp_length - 8U);
    return udp_length;
}

static void set_transport_checksum(uint8_t *frame, size_t segment_length,
                                  uint8_t protocol)
{
    uint8_t bytes[12U + 128U] = {0};
    uint8_t *ip = frame + 14U;
    uint8_t *segment = ip + (size_t)(ip[0] & 0x0fU) * 4U;
    uint16_t checksum;
    memcpy(bytes, ip + 12U, 8U);
    bytes[9] = protocol;
    put_be16(bytes + 10U, (uint16_t)segment_length);
    memcpy(bytes + 12U, segment, segment_length);
    checksum = internet_checksum(bytes, 12U + segment_length);
    if (checksum == 0U) checksum = UINT16_MAX;
    put_be16(segment + (protocol == 6U ? 16U : 6U), checksum);
}

static void make_arp_payload(uint8_t *arp, uint16_t operation)
{
    memset(arp, 0, 28U);
    put_be16(arp, 1U);
    put_be16(arp + 2U, UINT16_C(0x0800));
    arp[4] = 6U;
    arp[5] = 4U;
    put_be16(arp + 6U, operation);
    arp[8] = 0xaaU;
    arp[13] = 0xbbU;
    arp[14] = 10U;
    arp[17] = 1U;
    arp[24] = 10U;
    arp[27] = 2U;
}

static char *read_stream(FILE *stream)
{
    long length;
    char *text;
    (void)fflush(stream);
    (void)fseek(stream, 0L, SEEK_END);
    length = ftell(stream);
    (void)fseek(stream, 0L, SEEK_SET);
    if (length < 0L) return NULL;
    text = malloc((size_t)length + 1U);
    if (text == NULL) return NULL;
    if (fread(text, 1U, (size_t)length, stream) != (size_t)length) {
        free(text);
        return NULL;
    }
    text[length] = '\0';
    return text;
}

static void test_pcap_reader_orders_and_errors(void)
{
    uint8_t file[128] = {0};
    uint8_t frame[14] = {0};
    PcapReader reader;
    PcapRecord record;
    size_t length;
    size_t i;
    for (i = 0U; i < 2U; i++) {
        bool little = i == 0U;
        length = make_pcap(file, little);
        length = append_record(file, length, little, frame, sizeof(frame),
                               sizeof(frame), 12U, 34U);
        TEST_ASSERT_TRUE(pcap_reader_init(&reader, file, length));
        TEST_ASSERT_EQUAL_INT(little ? 1 : 0, reader.little_endian ? 1 : 0);
        TEST_ASSERT_EQUAL_INT(PCAP_READ_RECORD, pcap_reader_next(&reader, &record));
        TEST_ASSERT_EQUAL_UINT32(12U, record.seconds);
        TEST_ASSERT_EQUAL_UINT32(34U, record.microseconds);
        TEST_ASSERT_EQUAL_UINT32(14U, record.captured_length);
        TEST_ASSERT_EQUAL_UINT32(14U, record.original_length);
        TEST_ASSERT_EQUAL_UINT(1U, record.number);
        TEST_ASSERT_EQUAL_INT(PCAP_READ_END, pcap_reader_next(&reader, &record));
        TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(NULL, &record));
        TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, NULL));
        reader.offset = reader.length + 1U;
        TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, &record));
        TEST_ASSERT_EQUAL_INT(PCAP_ERROR_SHORT_RECORD_HEADER, reader.error);
    }

    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, 7U));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_SHORT_HEADER, reader.error);
    TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, &record));
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, NULL, 24U));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_SHORT_HEADER, reader.error);
    length = make_pcap(file, true);
    file[0] = 0x0aU; file[1] = 0x0dU; file[2] = 0x0dU; file[3] = 0x0aU;
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_PCAPNG, reader.error);
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, 4U));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_PCAPNG, reader.error);
    file[1] = 0U;
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_MAGIC, reader.error);
    file[1] = 0x0dU; file[2] = 0U;
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_MAGIC, reader.error);
    file[2] = 0x0dU; file[3] = 0U;
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_MAGIC, reader.error);
    length = make_pcap(file, true); file[0] = 0U;
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_MAGIC, reader.error);
    length = make_pcap(file, true); put_order16(file + 4U, 3U, true);
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_VERSION, reader.error);
    length = make_pcap(file, true); put_order32(file + 20U, 101U, true);
    TEST_ASSERT_FALSE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_LINK_TYPE, reader.error);
    TEST_ASSERT_FALSE(pcap_reader_init(NULL, file, 24U));

    length = make_pcap(file, true); file[length++] = 1U;
    TEST_ASSERT_TRUE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_SHORT_RECORD_HEADER, reader.error);
    length = make_pcap(file, true);
    memset(file + length, 0, 16U); put_order32(file + length + 8U, 4U, true);
    put_order32(file + length + 12U, 4U, true); length += 16U;
    TEST_ASSERT_TRUE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_SHORT_RECORD_DATA, reader.error);
    length = make_pcap(file, true);
    memset(file + length, 0, 16U); put_order32(file + length + 8U, 5U, true);
    put_order32(file + length + 12U, 4U, true); length += 16U;
    TEST_ASSERT_TRUE(pcap_reader_init(&reader, file, length));
    TEST_ASSERT_EQUAL_INT(PCAP_READ_ERROR, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_INT(PCAP_ERROR_CAPTURED_GT_ORIGINAL, reader.error);
    TEST_ASSERT_EQUAL_STRING("no pcap error", pcap_error_message(PCAP_ERROR_NONE));
    TEST_ASSERT_EQUAL_STRING("pcap file header is shorter than 24 bytes",
                             pcap_error_message(PCAP_ERROR_SHORT_HEADER));
    TEST_ASSERT_EQUAL_STRING("input is pcapng, not pcap",
                             pcap_error_message(PCAP_ERROR_PCAPNG));
    TEST_ASSERT_EQUAL_STRING("invalid pcap magic number",
                             pcap_error_message(PCAP_ERROR_MAGIC));
    TEST_ASSERT_EQUAL_STRING("unsupported pcap version",
                             pcap_error_message(PCAP_ERROR_VERSION));
    TEST_ASSERT_EQUAL_STRING("pcap link type is not Ethernet",
                             pcap_error_message(PCAP_ERROR_LINK_TYPE));
    TEST_ASSERT_EQUAL_STRING("record header runs past end of file",
                             pcap_error_message(PCAP_ERROR_SHORT_RECORD_HEADER));
    TEST_ASSERT_EQUAL_STRING("record data runs past end of file",
                             pcap_error_message(PCAP_ERROR_SHORT_RECORD_DATA));
    TEST_ASSERT_EQUAL_STRING("captured length exceeds original length",
                             pcap_error_message(PCAP_ERROR_CAPTURED_GT_ORIGINAL));
    TEST_ASSERT_EQUAL_STRING("unknown pcap error", pcap_error_message((PcapError)99));
}

static void test_header_parsers_and_formatters(void)
{
    uint8_t bytes[128] = {0};
    EthernetHeader ethernet;
    ArpHeader arp;
    IPv4Header ip;
    TCPHeader tcp;
    UDPHeader udp;
    char text[32];
    TEST_ASSERT_FALSE(parse_ethernet(NULL, 14U, &ethernet));
    TEST_ASSERT_FALSE(parse_ethernet(bytes, 14U, NULL));
    TEST_ASSERT_FALSE(parse_ethernet(bytes, 13U, &ethernet));
    bytes[0] = 1U; bytes[6] = 2U; put_be16(bytes + 12U, UINT16_C(0x0800));
    TEST_ASSERT_TRUE(parse_ethernet(bytes, 14U, &ethernet));
    TEST_ASSERT_EQUAL_UINT8(1U, ethernet.destination[0]);
    TEST_ASSERT_EQUAL_UINT8(2U, ethernet.source[0]);
    TEST_ASSERT_EQUAL_UINT16(UINT16_C(0x0800), ethernet.type);

    memset(bytes, 0, sizeof(bytes));
    TEST_ASSERT_FALSE(parse_arp(NULL, 28U, &arp));
    TEST_ASSERT_FALSE(parse_arp(bytes, 28U, NULL));
    TEST_ASSERT_FALSE(parse_arp(bytes, 27U, &arp));
    put_be16(bytes, 2U); TEST_ASSERT_FALSE(parse_arp(bytes, 28U, &arp));
    put_be16(bytes, 1U); put_be16(bytes + 2U, 0x86ddU);
    TEST_ASSERT_FALSE(parse_arp(bytes, 28U, &arp));
    put_be16(bytes + 2U, UINT16_C(0x0800)); bytes[4] = 5U;
    TEST_ASSERT_FALSE(parse_arp(bytes, 28U, &arp));
    bytes[4] = 6U; bytes[5] = 16U;
    TEST_ASSERT_FALSE(parse_arp(bytes, 28U, &arp));
    bytes[5] = 4U; put_be16(bytes + 6U, 2U);
    TEST_ASSERT_TRUE(parse_arp(bytes, 28U, &arp));
    TEST_ASSERT_EQUAL_UINT16(2U, arp.operation);

    memset(bytes, 0, sizeof(bytes));
    TEST_ASSERT_FALSE(parse_ipv4(NULL, 20U, false, &ip));
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 20U, false, NULL));
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 19U, false, &ip));
    bytes[0] = 0x65U; TEST_ASSERT_FALSE(parse_ipv4(bytes, 20U, false, &ip));
    bytes[0] = 0x44U; TEST_ASSERT_FALSE(parse_ipv4(bytes, 20U, false, &ip));
    bytes[0] = 0x46U; put_be16(bytes + 2U, 24U);
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 23U, false, &ip));
    put_be16(bytes + 2U, 23U);
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 24U, false, &ip));
    put_be16(bytes + 2U, 20U);
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 24U, false, &ip));
    put_be16(bytes + 2U, 60U);
    TEST_ASSERT_FALSE(parse_ipv4(bytes, 24U, false, &ip));
    TEST_ASSERT_TRUE(parse_ipv4(bytes, 24U, true, &ip));
    TEST_ASSERT_EQUAL_UINT8(24U, ip.header_length);

    memset(bytes, 0, sizeof(bytes));
    TEST_ASSERT_FALSE(parse_tcp(NULL, 20U, 20U, &tcp));
    TEST_ASSERT_FALSE(parse_tcp(bytes, 20U, 20U, NULL));
    TEST_ASSERT_FALSE(parse_tcp(bytes, 19U, 20U, &tcp));
    bytes[12] = 0x40U; TEST_ASSERT_FALSE(parse_tcp(bytes, 20U, 20U, &tcp));
    bytes[12] = 0x60U; TEST_ASSERT_FALSE(parse_tcp(bytes, 20U, 24U, &tcp));
    TEST_ASSERT_FALSE(parse_tcp(bytes, 24U, 20U, &tcp));
    bytes[12] = 0x50U; bytes[13] = 0x12U; put_be16(bytes, 1U);
    TEST_ASSERT_TRUE(parse_tcp(bytes, 20U, 20U, &tcp));
    TEST_ASSERT_EQUAL_UINT16(1U, tcp.source_port);
    TEST_ASSERT_EQUAL_UINT8(0x12U, tcp.flags);

    memset(bytes, 0, sizeof(bytes));
    TEST_ASSERT_FALSE(parse_udp(NULL, 8U, 8U, &udp));
    TEST_ASSERT_FALSE(parse_udp(bytes, 8U, 8U, NULL));
    TEST_ASSERT_FALSE(parse_udp(bytes, 7U, 8U, &udp));
    put_be16(bytes + 4U, 7U); TEST_ASSERT_FALSE(parse_udp(bytes, 8U, 8U, &udp));
    put_be16(bytes + 4U, 9U); TEST_ASSERT_FALSE(parse_udp(bytes, 8U, 8U, &udp));
    put_be16(bytes + 4U, 8U); TEST_ASSERT_TRUE(parse_udp(bytes, 8U, 8U, &udp));
    TEST_ASSERT_EQUAL_UINT16(8U, udp.length);

    TEST_ASSERT_EQUAL_UINT16(0U, internet_checksum(NULL, 3U));
    bytes[0] = 0x12U; bytes[1] = 0x34U; bytes[2] = 0x56U;
    TEST_ASSERT_EQUAL_UINT16(0x97cbU, internet_checksum(bytes, 3U));
    memset(bytes, 0xff, sizeof(bytes));
    TEST_ASSERT_EQUAL_UINT16(0U, internet_checksum(bytes, sizeof(bytes)));
    TEST_ASSERT_EQUAL_UINT16(0xffffU, internet_checksum(bytes, 0U));
    TEST_ASSERT_EQUAL_UINT16(0U, internet_checksum(NULL, 0U));

    format_mac(NULL, text); TEST_ASSERT_EQUAL_STRING("", text);
    format_mac((const uint8_t[6]){0}, NULL);
    format_mac((const uint8_t[6]){0, 1, 10, 11, 254, 255}, text);
    TEST_ASSERT_EQUAL_STRING("00:01:0a:0b:fe:ff", text);
    format_ipv4(NULL, text); TEST_ASSERT_EQUAL_STRING("", text);
    format_ipv4((const uint8_t[4]){0}, NULL);
    format_ipv4((const uint8_t[4]){192, 168, 1, 2}, text);
    TEST_ASSERT_EQUAL_STRING("192.168.1.2", text);
    format_tcp_flags(0U, text); TEST_ASSERT_EQUAL_STRING("", text);
    format_tcp_flags(0U, NULL);
    format_tcp_flags(0xffU, text); TEST_ASSERT_EQUAL_STRING("FSRPUEW.", text);
    format_tcp_flags(0xdfU, text); TEST_ASSERT_EQUAL_STRING("FSRPEW.", text);
}

static void test_flow_table(void)
{
    uint8_t a[4] = {10U, 0U, 0U, 1U};
    uint8_t b[4] = {10U, 0U, 0U, 2U};
    FlowTable table = {0};
    FILE *output = tmpfile();
    char *text;
    TEST_ASSERT_FALSE(flow_table_add(NULL, FLOW_TCP, a, 1U, b, 2U, 10U));
    TEST_ASSERT_FALSE(flow_table_add(&table, FLOW_TCP, NULL, 1U, b, 2U, 10U));
    TEST_ASSERT_FALSE(flow_table_add(&table, FLOW_TCP, a, 1U, NULL, 2U, 10U));
    TEST_ASSERT_FALSE(flow_table_add(&table, (FlowProtocol)7, a, 1U, b, 2U, 10U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_TCP, a, 5000U, b, 80U, 54U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_TCP, a, 5000U, b, 80U, 55U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_TCP, b, 80U, a, 5000U, 60U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_UDP, a, 5000U, b, 6000U, 47U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_UDP, a, 5001U, b, 6000U, 48U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_TCP, a, 5000U,
                                    (const uint8_t[4]){10U, 0U, 0U, 3U}, 80U, 49U));
    TEST_ASSERT_TRUE(flow_table_add(&table, FLOW_TCP, a, 5000U, b, 81U, 50U));
    TEST_ASSERT_EQUAL_UINT(5U, table.count);
    TEST_ASSERT_EQUAL_UINT64(3U, table.items[0].packets);
    TEST_ASSERT_EQUAL_UINT64(169U, table.items[0].bytes);
    flow_table_print(NULL, output);
    flow_table_print(&table, NULL);
    flow_table_print(&table, output);
    text = read_stream(output);
    TEST_ASSERT_NOT_NULL(text);
    TEST_ASSERT_NOT_NULL(strstr(text, "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=3 bytes=169"));
    TEST_ASSERT_NOT_NULL(strstr(text, "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47"));
    free(text);
    (void)fclose(output);
    flow_table_free(&table);
    TEST_ASSERT_EQUAL_UINT(0U, table.count);
    flow_table_free(NULL);
}

static void test_report_capture_and_failures(void)
{
    uint8_t file[TEST_CAPACITY] = {0};
    uint8_t frame[256] = {0};
    uint8_t segment[128] = {0};
    uint8_t short_frame[8] = {0};
    size_t length = make_pcap(file, true);
    size_t frame_length;
    FILE *output = tmpfile();
    FILE *errors = tmpfile();
    char *text;
    char *error_text;

    length = append_record(file, length, true, short_frame, sizeof(short_frame),
                           sizeof(short_frame), 100U, 200U);
    memset(frame, 0, 14U); put_be16(frame + 12U, 0x1234U);
    length = append_record(file, length, true, frame, 14U, 14U, 100U, 1200U);
    memset(frame, 0, 14U); put_be16(frame + 12U, UINT16_C(0x0806));
    length = append_record(file, length, true, frame, 14U, 14U, 100U, 2200U);
    memset(frame, 0, 42U); put_be16(frame + 12U, UINT16_C(0x0806));
    make_arp_payload(frame + 14U, 1U);
    length = append_record(file, length, true, frame, 42U, 60U, 100U, 3200U);
    make_arp_payload(frame + 14U, 2U);
    length = append_record(file, length, true, frame, 42U, 42U, 100U, 4200U);
    make_arp_payload(frame + 14U, 3U);
    length = append_record(file, length, true, frame, 42U, 42U, 100U, 5200U);

    frame_length = make_ipv4_frame(frame, 47U, NULL, 0U, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 6200U);
    frame_length = make_ipv4_frame(frame, 17U, NULL, 0U, 0U, 0U, false);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 7200U);
    frame_length = make_ipv4_frame(frame, 17U, NULL, 0U, 0U, 0x2000U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 8200U);
    frame_length = make_tcp_segment(segment, 0x12U, 2U);
    frame_length = make_ipv4_frame(frame, 6U, segment, frame_length, 1U, 0U, true);
    set_transport_checksum(frame, 22U, 6U);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 9200U);
    frame_length = make_tcp_segment(segment, 0x02U, 0U);
    frame_length = make_ipv4_frame(frame, 6U, segment, frame_length, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 10200U);
    frame_length = make_udp_segment(segment, 10U, 0U);
    frame_length = make_ipv4_frame(frame, 17U, segment, frame_length, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 11200U);

    /* Bad version verifies the frame-level malformed IPv4 report path. */
    frame_length = make_ipv4_frame(frame, 17U, NULL, 0U, 0U, 0U, true);
    frame[14] = 0x65U;
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 12200U);
    /* A short TCP segment and short UDP segment each fail their own parser. */
    memset(segment, 0, sizeof(segment));
    frame_length = make_ipv4_frame(frame, 6U, segment, 10U, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 13200U);
    frame_length = make_udp_segment(segment, 7U, 1U);
    frame_length = make_ipv4_frame(frame, 17U, segment, 7U, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 14200U);
    /* Captured TCP header fits, but snaplen removed payload bytes for checksum. */
    frame_length = make_tcp_segment(segment, 0x10U, 10U);
    frame_length = make_ipv4_frame(frame, 6U, segment, frame_length, 0U, 0U, true);
    length = append_record(file, length, true, frame, 54U, frame_length, 100U, 15200U);
    /* A nonzero UDP checksum is partial when snaplen omits the rest of the datagram. */
    frame_length = make_udp_segment(segment, 20U, 1U);
    frame_length = make_ipv4_frame(frame, 17U, segment, frame_length, 0U, 0U, true);
    length = append_record(file, length, true, frame, 46U, frame_length, 100U, 16200U);
    /* Extra captured bytes after the IP total length are Ethernet padding. */
    frame_length = make_udp_segment(segment, 8U, 0U);
    frame_length = make_ipv4_frame(frame, 17U, segment, frame_length, 0U, 0U, true);
    memset(frame + frame_length, 0, 18U);
    length = append_record(file, length, true, frame, 60U, 60U, 100U, 17200U);
    /* Odd-length UDP checksum data exercises one's-complement odd-byte handling. */
    frame_length = make_udp_segment(segment, 9U, 1U);
    frame_length = make_ipv4_frame(frame, 17U, segment, frame_length, 0U, 0U, true);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 18200U);
    frame_length = make_udp_segment(segment, 9U, 0U);
    frame_length = make_ipv4_frame(frame, 17U, segment, frame_length, 0U, 0U, true);
    set_transport_checksum(frame, 9U, 17U);
    length = append_record(file, length, true, frame, frame_length, frame_length,
                           100U, 19200U);
    length = append_record(file, length, true, NULL, 0U, 0U, 100U, 20200U);

    TEST_ASSERT_TRUE(report_capture(file, length, false, output, errors));
    text = read_stream(output);
    error_text = read_stream(errors);
    TEST_ASSERT_NOT_NULL(text);
    TEST_ASSERT_NOT_NULL(error_text);
    TEST_ASSERT_EQUAL_STRING("", error_text);
    TEST_ASSERT_NOT_NULL(strstr(text, "1 0.000000 malformed Ethernet"));
    TEST_ASSERT_NOT_NULL(strstr(text, "2 0.001000 Ethernet type=0x1234"));
    TEST_ASSERT_NOT_NULL(strstr(text, "3 0.002000 malformed ARP"));
    TEST_ASSERT_NOT_NULL(strstr(text, "ARP request who-has 10.0.0.2 tell 10.0.0.1"));
    TEST_ASSERT_NOT_NULL(strstr(text, "ARP reply 10.0.0.1 is-at aa:00:00:00:00:bb"));
    TEST_ASSERT_NOT_NULL(strstr(text, "ARP op=3"));
    TEST_ASSERT_NOT_NULL(strstr(text, "proto=17 bad-header-cksum"));
    TEST_ASSERT_NOT_NULL(strstr(text, "proto=17 fragment"));
    TEST_ASSERT_NOT_NULL(strstr(text, "proto=47\n"));
    TEST_ASSERT_NOT_NULL(strstr(text, "TCP 10.0.0.1:5000 > 10.0.0.2:80 [S.]"));
    TEST_ASSERT_NOT_NULL(strstr(text, "len=0 cksum=bad"));
    TEST_ASSERT_NOT_NULL(strstr(text, "[S.] seq=123 ack=456 win=4096 len=2 cksum=ok"));
    TEST_ASSERT_NOT_NULL(strstr(text, "13 0.012000 malformed IPv4"));
    TEST_ASSERT_NOT_NULL(strstr(text, "14 0.013000 malformed TCP"));
    TEST_ASSERT_NOT_NULL(strstr(text, "15 0.014000 malformed UDP"));
    TEST_ASSERT_NOT_NULL(strstr(text, "16 0.015000 TCP 10.0.0.1:5000"));
    TEST_ASSERT_NOT_NULL(strstr(text, "cksum=partial"));
    TEST_ASSERT_NOT_NULL(strstr(text, "17 0.016000 UDP 10.0.0.1:5000"));
    TEST_ASSERT_NOT_NULL(strstr(text, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=2 cksum=none"));
    TEST_ASSERT_NOT_NULL(strstr(text, "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=3 bytes="));
    TEST_ASSERT_NOT_NULL(strstr(text, "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=1 cksum=ok"));
    TEST_ASSERT_NOT_NULL(strstr(text, "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=5 bytes="));
    free(text); free(error_text); (void)fclose(output); (void)fclose(errors);

    output = tmpfile(); errors = tmpfile();
    TEST_ASSERT_TRUE(report_capture(file, length, true, output, errors));
    text = read_stream(output);
    TEST_ASSERT_NOT_NULL(text);
    TEST_ASSERT_NULL(strstr(text, "malformed"));
    TEST_ASSERT_NULL(strstr(text, "\n\n"));
    free(text); (void)fclose(output); (void)fclose(errors);

    output = tmpfile(); errors = tmpfile();
    TEST_ASSERT_FALSE(report_capture(file, 10U, false, output, errors));
    error_text = read_stream(errors);
    TEST_ASSERT_NOT_NULL(strstr(error_text, "shorter than 24 bytes"));
    free(error_text); (void)fclose(output); (void)fclose(errors);
    TEST_ASSERT_FALSE(report_capture(file, length, false, NULL, stderr));
    TEST_ASSERT_FALSE(report_capture(file, length, false, stdout, NULL));

    /* A structurally truncated record follows already reported frames. */
    file[length++] = 1U;
    output = tmpfile(); errors = tmpfile();
    TEST_ASSERT_FALSE(report_capture(file, length, false, output, errors));
    text = read_stream(output); error_text = read_stream(errors);
    TEST_ASSERT_NOT_NULL(strstr(text, "19 0.018000 UDP"));
    TEST_ASSERT_NOT_NULL(strstr(text, "21 0.020000 malformed Ethernet"));
    TEST_ASSERT_NOT_NULL(strstr(error_text, "at frame 22"));
    free(text); free(error_text); (void)fclose(output); (void)fclose(errors);
}

static void test_cli_worker(void)
{
    char *no_args[] = {(char *)"myapp", NULL};
    char *bad_option[] = {(char *)"myapp", (char *)"-z", NULL};
    char *missing_path[] = {(char *)"myapp", (char *)"-s", NULL};
    char *extra_paths[] = {(char *)"myapp", (char *)"a", (char *)"b", NULL};
    char *missing_file[] = {(char *)"myapp", (char *)"./build/tests/no-such-capture", NULL};
    char *empty_file[] = {(char *)"myapp", (char *)"./build/tests/empty-capture.pcap", NULL};
    char *valid_file[] = {(char *)"myapp", (char *)"-s", (char *)"./build/tests/cli-input.pcap", NULL};
    uint8_t pcap[128] = {0};
    uint8_t frame[14] = {0};
    size_t length = make_pcap(pcap, true);
    FILE *file;
    length = append_record(pcap, length, true, frame, 14U, 14U, 1U, 0U);
    TEST_ASSERT_EQUAL_INT(0, run_program(1, no_args));
    TEST_ASSERT_EQUAL_INT(0, main_exclude(1, no_args));
    TEST_ASSERT_EQUAL_INT(1, run_program(2, bad_option));
    TEST_ASSERT_EQUAL_INT(1, run_program(2, missing_path));
    TEST_ASSERT_EQUAL_INT(1, run_program(3, extra_paths));
    TEST_ASSERT_EQUAL_INT(2, run_program(2, missing_file));
    file = fopen(empty_file[1], "wb");
    TEST_ASSERT_NOT_NULL(file);
    TEST_ASSERT_EQUAL_INT(0, fclose(file));
    TEST_ASSERT_EQUAL_INT(2, run_program(2, empty_file));
    TEST_ASSERT_EQUAL_INT(0, remove(empty_file[1]));
    file = fopen(valid_file[2], "wb");
    TEST_ASSERT_NOT_NULL(file);
    TEST_ASSERT_EQUAL_UINT(length, fwrite(pcap, 1U, length, file));
    TEST_ASSERT_EQUAL_INT(0, fclose(file));
    TEST_ASSERT_EQUAL_INT(0, run_program(3, valid_file));
    TEST_ASSERT_EQUAL_INT(0, remove(valid_file[2]));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_pcap_reader_orders_and_errors);
    RUN_TEST(test_header_parsers_and_formatters);
    RUN_TEST(test_flow_table);
    RUN_TEST(test_report_capture_and_failures);
    RUN_TEST(test_cli_worker);
    return UNITY_END();
}
