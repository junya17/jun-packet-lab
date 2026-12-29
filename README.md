# jun-packet-lab v0.2.1

Interactive, browser-only network protocol learning lab.

## Features
- TCP handshake model, editable initial sequence numbers, data acknowledgements
- TLS 1.3 and DNS simulation, HTTP header inspector, packet anatomy
- Local PCAP and PCAPNG (Ethernet/raw IP) analysis, TCP session grouping, raw SEQ/ACK, observed handshake timing and RTT approximation
- TCP observation candidates: overlapping payload ranges / repeated SYN or FIN, identical captured frame within 1 ms, repeated pure ACK with matching SEQ/ACK/window; per-session counts, filter and comparison packet number.
- Plaintext TLS Client/Server Hello inspection: SNI, ciphers, supported versions, public key shares
- Actual X25519 exchange using Web Crypto API; HKDF-SHA384 and AES-256-GCM encryption, decryption, authentication tag and tamper rejection
- Ten interactive knowledge-check questions

## Quick start
No dependencies or API keys required.
```sh
python3 -m http.server 8000 --directory dist
```
Open http://localhost:8000. Mobile-friendly Japanese UI. Web Crypto requires a secure context (localhost or HTTPS) and browser support for X25519. If unsupported, the app reports an error rather than substituting a simulated result.

## Privacy and limitations
Capture files and the cryptographic experiment stay in the browser. Analyze only authorized traffic. Sample captures and protocol models use illustrative values and documentation addresses. No live capture, TLS decryption, encrypted handshake decoding, complete TCP reassembly, IPv6 extension-header or IP-fragment reassembly, checksum verification. TLS parsing is limited to complete plaintext handshake messages in the first contiguous 128 KiB per direction; out-of-order gaps can prevent detection. Tuple-based TCP grouping and measured timings are approximate. Observation flags are heuristics, not proven retransmissions or loss: duplicate capture, out-of-order traffic, truncation, and incomplete streams can affect results. SEQ overlap is relative to a local 32-bit anchor; very long captures spanning more than 2 GiB of sequence space per direction are not supported by this heuristic. PCAPNG supports common section/interface/enhanced packet and simple packet blocks; simple packets have no timestamp. Input is limited to 25 MB and 10,000 packets. The HKDF/AES experiment is not a complete TLS key schedule. Do not enter real secrets. HTTP header presence is not a security audit.

## Integration
`PacketLab.parseFrame`, `PacketResearch.parseCapture`, and `PacketResearch.flows` are reusable interfaces for future jun-wifi-lab and jun-security-box integration.

## Tests
```sh
node --test tests/*.test.js
```
Node.js with Web Crypto X25519 support is required for crypto tests.
