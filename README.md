# NetPulse Studio 2.0 — Hybrid C11 + C++17 Network Packet Visualizer

Sistem visualisasi paket jaringan berkinerja tinggi yang memadukan **C11** (*low-level binary codec, RFC checksums, PCAP/PCAPNG I/O, dan integrasi langsung Npcap `wpcap.dll`*) dengan **C++17** (*simulasi topologi routing, hop byte-diffing, server HTTP Winsock2 multithreaded*) serta antarmuka web **Cyber-Telemetry Studio 2.0** (Dual-Theme Dark/Light & Layout 3-Panel).

## Arsitektur Hybrid C + C++

### 1. Inti Bahasa C (`core_c/`)
- `core_c/netpulse_c.h` — Antarmuka ABI `extern "C"` antara modul C11 dan C++17.
- `core_c/checksum.c` — Kalkulator checksum RFC 1071 (IPv4, ICMP, pseudo-header TCP/UDP) serta fungsi mutasi hop router (`np_forward_router_hop`).
- `core_c/packet_codec.c` — Dissector & builder paket biner RFC (Ethernet II, 802.1Q, Loopback, ARP, IPv4 + fragmentasi MTU, IPv6, ICMP, TCP, UDP, DNS, HTTP, TLS).
- `core_c/pcap_io.c` — Pembaca & penulis format `.pcap` (LE/BE, us/ns) dan `.pcapng` (SHB, IDB, EPB, SPB, OPB).
- `core_c/npcap_capture.c` — Binding native ke `C:\Windows\System32\Npcap\wpcap.dll` untuk enumerasi interface dan *live packet capture* dengan filter BPF.

### 2. Engine C++17 (`engine_cpp/`)
- `engine_cpp/packet_bridge.hpp/.cpp` — Wrapper RAII C++ untuk modul C, serializer JSON, serta **Hop Byte Diff Engine** (`computeByteDiff`).
- `engine_cpp/simulator.hpp/.cpp` — Simulator topologi graf & routing (`NetworkSimulator`), generator 4 skenario + injeksi paket custom + pembentuk graf otomatis dari file capture.
- `engine_cpp/http_server.hpp/.cpp` — HTTP/1.1 Server multithreaded berbasis Winsock2 (`ws2_32`) dan *background capture thread*.
- `engine_cpp/main.cpp` — CLI runner (`--serve`, `--self-test`, `--inspect <file.pcap>`).

## Kompilasi & Menjalankan

### Build Binary (`netpulse.exe`)
```bat
build.bat
```
Atau menggunakan Make (MinGW-w64):
```bash
mingw32-make -j4
.\netpulse.exe --self-test
```

### Jalankan Aplikasi Lengkap
Klik dua kali **`start-server.bat`** atau jalankan:
```bat
netpulse.exe --serve --port 8765 --open
```
Lalu buka `http://localhost:8765/` di browser. Mode CLI inspeksi PCAP juga tersedia:
```bat
netpulse.exe --inspect file_capture.pcap
```
