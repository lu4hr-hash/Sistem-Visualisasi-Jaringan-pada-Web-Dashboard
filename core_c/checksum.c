/**
 * checksum.c
 * Implementasi algoritma checksum standar internet (RFC 1071 One's Complement)
 * serta simulasi penerusan paket pada router Layer 3 (L2 MAC rewrite, TTL--,
 * dan penghitungan ulang IPv4 Header Checksum).
 */
#include "netpulse_c.h"
#include <string.h>

/* Menjumlahkan word 16-bit big-endian lalu melipat carry bit dan menginversi (1's complement). */
uint16_t np_ones_complement_sum(const uint8_t *data, size_t len, uint32_t initial_sum) {
    uint32_t sum = initial_sum;
    size_t i = 0;

    while (i + 1 < len) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)((~sum) & 0xFFFFU);
}

/* Menghitung checksum header IPv4 (20..60 byte) dengan menganggap field checksum (byte 10..11) = 0. */
uint16_t np_ipv4_checksum(const uint8_t *ip_hdr, size_t ihl_bytes) {
    uint8_t tmp[64];
    if (!ip_hdr || ihl_bytes < 20 || ihl_bytes > sizeof(tmp)) {
        return 0;
    }
    memcpy(tmp, ip_hdr, ihl_bytes);
    tmp[10] = 0;
    tmp[11] = 0;
    return np_ones_complement_sum(tmp, ihl_bytes, 0);
}

/* Menghitung checksum pesan ICMP (RFC 792) atas seluruh header + payload ICMP. */
uint16_t np_icmp_checksum(const uint8_t *icmp_msg, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    if (!icmp_msg || len < 4) return 0;

    while (i + 1 < len) {
        if (i == 2) {
            i += 2; /* skip checksum field bytes 2..3 */
            continue;
        }
        sum += ((uint32_t)icmp_msg[i] << 8) | (uint32_t)icmp_msg[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)icmp_msg[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)((~sum) & 0xFFFFU);
}

/* Menghitung checksum TCP/UDP dengan menyertakan Pseudo-Header IPv4 (Src/Dst IP, Proto, Panjang). */
uint16_t np_ipv4_pseudo_checksum(
    const uint8_t src_ip[4],
    const uint8_t dst_ip[4],
    uint8_t proto,
    const uint8_t *segment,
    size_t seg_len,
    size_t cs_offset
) {
    uint32_t sum = 0;
    size_t i = 0;
    if (!segment || seg_len == 0) return 0;

    sum += ((uint32_t)src_ip[0] << 8) | src_ip[1];
    sum += ((uint32_t)src_ip[2] << 8) | src_ip[3];
    sum += ((uint32_t)dst_ip[0] << 8) | dst_ip[1];
    sum += ((uint32_t)dst_ip[2] << 8) | dst_ip[3];
    sum += (uint32_t)proto;
    sum += (uint32_t)(seg_len & 0xFFFFU);

    while (i + 1 < seg_len) {
        if (i == cs_offset) {
            i += 2;
            continue;
        }
        sum += ((uint32_t)segment[i] << 8) | (uint32_t)segment[i + 1];
        i += 2;
    }
    if (i < seg_len) {
        sum += (uint32_t)segment[i] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)((~sum) & 0xFFFFU);
}

/* Memodifikasi frame Ethernet+IPv4 layaknya proses routing L3 asli dan mengembalikan nilai TTL baru. */
int np_forward_router_hop(
    uint8_t *frame,
    size_t frame_len,
    const uint8_t new_src_mac[6],
    const uint8_t new_dst_mac[6]
) {
    if (!frame || frame_len < 34) return -1;
    uint16_t etype = (uint16_t)(((uint16_t)frame[12] << 8) | frame[13]);
    if (etype != 0x0800U) return -1;

    memcpy(frame, new_dst_mac, 6);
    memcpy(frame + 6, new_src_mac, 6);

    uint8_t ttl = frame[22];
    if (ttl > 0) {
        ttl--;
        frame[22] = ttl;
    }

    size_t ihl = (size_t)(frame[14] & 0x0FU) * 4U;
    if (ihl < 20 || 14U + ihl > frame_len) return -1;

    uint16_t cs = np_ipv4_checksum(frame + 14, ihl);
    frame[24] = (uint8_t)((cs >> 8) & 0xFFU);
    frame[25] = (uint8_t)(cs & 0xFFU);
    return (int)ttl;
}
