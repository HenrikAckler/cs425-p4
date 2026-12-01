#include "lab.h"

#include <string.h>

static uint16_t read_u16(const uint8_t *bytes, bool little_endian)
{
    /* Assemble fields byte-by-byte so neither alignment nor host byte order leaks in. */
    if (little_endian) {
        return (uint16_t)((uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8));
    }
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

static uint32_t read_u32(const uint8_t *bytes, bool little_endian)
{
    if (little_endian) {
        return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
               ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
    }
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

bool pcap_reader_init(PcapReader *reader, const uint8_t *bytes, size_t length)
{
    if (reader == NULL) {
        return false;
    }
    memset(reader, 0, sizeof(*reader));
    reader->bytes = bytes;
    reader->length = length;
    if (bytes == NULL) {
        reader->error = PCAP_ERROR_SHORT_HEADER;
        return false;
    }
    /* pcapng has a distinctive magic value and deserves a useful diagnostic. */
    if (length >= 4U && bytes[0] == 0x0aU && bytes[1] == 0x0dU &&
        bytes[2] == 0x0dU && bytes[3] == 0x0aU) {
        reader->error = PCAP_ERROR_PCAPNG;
        return false;
    }
    if (length < 24U) {
        reader->error = PCAP_ERROR_SHORT_HEADER;
        return false;
    }
    /* The magic is the only pcap header value whose byte order is not known yet. */
    if (read_u32(bytes, true) == UINT32_C(0xa1b2c3d4)) {
        reader->little_endian = true;
    } else if (read_u32(bytes, false) == UINT32_C(0xa1b2c3d4)) {
        reader->little_endian = false;
    } else {
        reader->error = PCAP_ERROR_MAGIC;
        return false;
    }
    if (read_u16(bytes + 4, reader->little_endian) != 2U) {
        reader->error = PCAP_ERROR_VERSION;
        return false;
    }
    if (read_u32(bytes + 20, reader->little_endian) != 1U) {
        reader->error = PCAP_ERROR_LINK_TYPE;
        return false;
    }
    reader->offset = 24U;
    return true;
}

PcapReadResult pcap_reader_next(PcapReader *reader, PcapRecord *record)
{
    size_t remaining;
    uint32_t captured;
    uint32_t original;
    if (reader == NULL || record == NULL || reader->error != PCAP_ERROR_NONE) {
        return PCAP_READ_ERROR;
    }
    if (reader->offset == reader->length) {
        return PCAP_READ_END;
    }
    if (reader->offset > reader->length) {
        reader->error = PCAP_ERROR_SHORT_RECORD_HEADER;
        reader->error_frame = 1U;
        return PCAP_READ_ERROR;
    }
    /* Subtract only after checking offset, then check both record sections. */
    remaining = reader->length - reader->offset;
    reader->error_frame = reader->records_read + 1U;
    if (remaining < 16U) {
        reader->error = PCAP_ERROR_SHORT_RECORD_HEADER;
        return PCAP_READ_ERROR;
    }
    captured = read_u32(reader->bytes + reader->offset + 8U,
                        reader->little_endian);
    original = read_u32(reader->bytes + reader->offset + 12U,
                        reader->little_endian);
    if (captured > original) {
        reader->error = PCAP_ERROR_CAPTURED_GT_ORIGINAL;
        return PCAP_READ_ERROR;
    }
    if ((size_t)captured > remaining - 16U) {
        reader->error = PCAP_ERROR_SHORT_RECORD_DATA;
        return PCAP_READ_ERROR;
    }
    record->seconds = read_u32(reader->bytes + reader->offset,
                               reader->little_endian);
    record->microseconds = read_u32(reader->bytes + reader->offset + 4U,
                                    reader->little_endian);
    record->captured_length = captured;
    record->original_length = original;
    record->frame = reader->bytes + reader->offset + 16U;
    record->number = reader->error_frame;
    reader->offset += 16U + (size_t)captured;
    reader->records_read++;
    return PCAP_READ_RECORD;
}

const char *pcap_error_message(PcapError error)
{
    switch (error) {
    case PCAP_ERROR_SHORT_HEADER: return "pcap file header is shorter than 24 bytes";
    case PCAP_ERROR_PCAPNG: return "input is pcapng, not pcap";
    case PCAP_ERROR_MAGIC: return "invalid pcap magic number";
    case PCAP_ERROR_VERSION: return "unsupported pcap version";
    case PCAP_ERROR_LINK_TYPE: return "pcap link type is not Ethernet";
    case PCAP_ERROR_SHORT_RECORD_HEADER: return "record header runs past end of file";
    case PCAP_ERROR_SHORT_RECORD_DATA: return "record data runs past end of file";
    case PCAP_ERROR_CAPTURED_GT_ORIGINAL: return "captured length exceeds original length";
    case PCAP_ERROR_NONE: return "no pcap error";
    }
    return "unknown pcap error";
}
