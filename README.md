# Project 4: Packet Capture Parser

- Name: Henrik Ackler
- Email: henrikackler@u.boisestate.edu
- Class: CS425-001

## Design

The parser is divided into three layers so packet data can be tested without file I/O:

1. **Pcap reader** ([src/pcap.c](src/pcap.c)) reads an in-memory capture one record at a time. It checks the file and record lengths before accessing bytes and handles either pcap byte order.
2. **Header parsers** ([src/parsers.c](src/parsers.c)) parse Ethernet, ARP, IPv4, TCP, and UDP using a pointer and captured length. They also provide checksum, address, and TCP-flag formatting helpers. These functions do not perform I/O or allocate memory.
3. **Decoder and reporter** ([src/report.c](src/report.c)) walks each frame through those parsers, formats the output, verifies transport checksums, and aggregates flows in first-seen order. Reversed packets update the same flow.

`main.c` handles `getopt`, reads the capture into memory, and calls the report layer.

## Build and tests

Build all configurations and run Unity tests with:

```sh
make clean
make all
make check
```

The test suite uses byte arrays and `tmpfile()` to cover both pcap byte orders, malformed and truncated inputs, IPv4 options, Ethernet padding, snaplen truncation, checksums, bidirectional flows, report output, and command-line behavior.

Coverage uses the project-local Python environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install gcovr
make report
```

The report enforces 100% line and branch coverage. Exclusions are limited to file I/O failures that cannot be injected portably, allocation failure, and an unreachable allocation-capacity overflow guard.

AddressSanitizer checks:

```sh
make leak
make leak-test
```

## Capture output checks

`malformed.pcap` matches the supplied `malformed.txt` exactly. The little-endian and big-endian versions of the main capture produce identical reports. The truncated capture prints frames 1–12, then reports that frame 13's data runs past the end of the file and exits with status 2.

## Wireshark comparison

Parser flow totals from `day-in-the-life.pcap`:

| Flow | Parser packets | Parser bytes | Wireshark packets | Wireshark bytes |
|---|---:|---:|---:|---:|
| UDP `0.0.0.0:68` ↔ `255.255.255.255:67` | 2 | 684 | 2 | 684 B |
| UDP `68.85.2.1:67` ↔ `255.255.255.255:68` | 2 | 684 | 2 | 684 B |
| UDP `68.85.2.101:51334` ↔ `68.87.71.226:53` | 2 | 164 | 2 | 164 B |
| TCP `68.85.2.101:49152` ↔ `64.233.169.105:80` | 13 | 4403 | 13 | 4403 B |
| UDP `68.85.2.101:41337` ↔ `64.233.169.105:33434` | 1 | 82 | 1 | 82 B |

The packet and byte totals match for all five flows. Wireshark rounds the TCP byte total to `4kB` in the Conversations table; its exact value is 4403 bytes, matching the parser. Frame 15 in `snaplen.pcap` is 1514 bytes on wire with 96 bytes captured. Wireshark marks its TCP checksum unverified because the capture is truncated; this agrees with the parser's `len=1460 cksum=partial` result.

### Packet questions

- **Why do the first DHCP messages use `0.0.0.0` and `255.255.255.255`?** Frames 1 and 3 are sent before the laptop has an assigned IP address. The client uses the all-zero source address and broadcasts so a DHCP server on the local network can receive the request.
- **Why is the ARP request 42 bytes and the reply 60 bytes?** Frame 6 is sent by the laptop and captured before the network card pads it. Frame 7 is received by the laptop after Ethernet minimum-frame padding, so the capture includes 60 bytes.
- **Which frame has a bad checksum, and what did TCP do?** Frame 15 has a bad TCP checksum. Frame 17 repeats the acknowledgment for the missing data, and frame 18 retransmits the segment beginning at sequence number 2215467234 with a valid checksum.
- **What is frame 24, and why did the router send it?** It is an IPv4 packet from the gateway with protocol 1 (ICMP). The router sent a time-exceeded response to the traceroute probe in frame 23, whose TTL expired at the router.

## Known issues

None.

## Reflection

I worked pretty closely with AI for this, which was quite useful. Honestly the best part was having it help me navigate wireshark. Some of it I could figure out just intuitively, but it was nice to have a helper that could tell me if I was looking in the right area. I'm going to need to do some more testing at home with Wireshark, I've got a lot of IoT devices I'd like to spy on.