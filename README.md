# jun-packet-lab

Interactive, browser-only network protocol learning lab.

## Features

- TCP three-way handshake, editable initial sequence numbers, and data acknowledgements
- TLS 1.3 handshake, ECDHE, certificate authentication, and key derivation (educational model)
- DNS resolution simulation
- HTTP header inspection from pasted text
- Packet encapsulation and header explorer
- Local classic PCAP decoding: Ethernet, IPv4, basic IPv6, TCP, UDP, ARP and ICMP

## Quick start

No dependencies or API keys required.

```sh
python3 -m http.server 8000 --directory dist
```

Open http://localhost:8000. The UI is mobile-friendly and primarily Japanese.

## Privacy and limitations

The application processes capture files in the browser without uploading them. Only analyze traffic you are authorized to inspect. TCP/TLS/DNS simulations use illustrative values and documentation IP addresses. No live packet capture, PCAPNG, TLS decryption, IPv6 extension parsing, stream reassembly, or checksum verification. HTTP header presence is not a security audit. PCAP input is limited to 25 MB and 10,000 records.

## Integration

The browser-independent parser exports `parsePcap(ArrayBuffer)` and `parseFrame(Uint8Array, linkType)`, a future integration boundary for jun-wifi-lab and jun-security-box.

## Tests

```sh
node --test tests/parser.test.js
```
