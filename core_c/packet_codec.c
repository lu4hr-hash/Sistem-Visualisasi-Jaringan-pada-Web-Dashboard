/**
 * packet_codec.c
 * Decoder & Encoder biner protokol jaringan tingkat bit/byte berbahasa C11.
 * Mendukung diseksi dan perakitan: Ethernet II, 802.1Q VLAN, Loopback/SLL, ARP,
 * IPv4 (beserta fragmentasi MTU), IPv6, ICMP, TCP (termasuk Options & Flags),
 * UDP, DNS (termasuk pointer kompresi label RFC 1035), HTTP/1.x, serta TLS.
 */
#include "netpulse_c.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Pembaca dan penulis integer jaringan (Network Byte Order / Big-Endian) */
static uint16_t rd_u16_be(const uint8_t *b, size_t off) {
    return (uint16_t)(((uint16_t)b[off] << 8) | (uint16_t)b[off + 1]);
}

static uint32_t rd_u32_be(const uint8_t *b, size_t off) {
    return ((uint32_t)b[off] << 24) |
           ((uint32_t)b[off + 1] << 16) |
           ((uint32_t)b[off + 2] << 8) |
           (uint32_t)b[off + 3];
}

static void wr_u16_be(uint8_t *b, size_t off, uint16_t v) {
    b[off] = (uint8_t)((v >> 8) & 0xFFU);
    b[off + 1] = (uint8_t)(v & 0xFFU);
}

static void wr_u32_be(uint8_t *b, size_t off, uint32_t v) {
    b[off] = (uint8_t)((v >> 24) & 0xFFU);
    b[off + 1] = (uint8_t)((v >> 16) & 0xFFU);
    b[off + 2] = (uint8_t)((v >> 8) & 0xFFU);
    b[off + 3] = (uint8_t)(v & 0xFFU);
}

static void safe_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

void np_format_mac(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void np_format_ipv4(const uint8_t ip[4], char out[48]) {
    snprintf(out, 48, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void np_format_ipv6(const uint8_t ip[16], char out[48]) {
    uint16_t grp[8];
    for (int i = 0; i < 8; i++) {
        grp[i] = rd_u16_be(ip, (size_t)i * 2U);
    }
    int best_s = -1, best_len = 0, cur_s = -1, cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (grp[i] == 0) {
            if (cur_s < 0) cur_s = i;
            cur_len++;
            if (cur_len > best_len) {
                best_s = cur_s;
                best_len = cur_len;
            }
        } else {
            cur_s = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) best_s = -1;

    size_t pos = 0;
    out[0] = '\0';
    for (int i = 0; i < 8;) {
        if (i == best_s) {
            pos += (size_t)snprintf(out + pos, 48 - pos, "::");
            i += best_len;
            continue;
        }
        if (pos > 0 && out[pos - 1] != ':') {
            pos += (size_t)snprintf(out + pos, 48 - pos, ":");
        }
        pos += (size_t)snprintf(out + pos, 48 - pos, "%x", grp[i]);
        i++;
    }
}

int np_parse_mac(const char *str, uint8_t out[6]) {
    if (!str || !out) return -1;
    unsigned int vals[6] = {0};
    int n = sscanf(str, "%x:%x:%x:%x:%x:%x",
                   &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]);
    if (n != 6) {
        n = sscanf(str, "%x-%x-%x-%x-%x-%x",
                   &vals[0], &vals[1], &vals[2], &vals[3], &vals[4], &vals[5]);
    }
    if (n != 6) return -1;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)(vals[i] & 0xFFU);
    return 0;
}

int np_parse_ipv4(const char *str, uint8_t out[4]) {
    if (!str || !out) return -1;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (sscanf(str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return -1;
    if (a > 255 || b > 255 || c > 255 || d > 255) return -1;
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
    return 0;
}

static const char *port_label(int32_t port) {
    switch (port) {
        case 21: return "FTP";
        case 22: return "SSH";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 67: return "DHCP-S";
        case 68: return "DHCP-C";
        case 80: return "HTTP";
        case 123: return "NTP";
        case 443: return "HTTPS/TLS";
        case 445: return "SMB";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 5353: return "mDNS";
        case 8000: return "HTTP-Alt";
        case 8080: return "HTTP-Proxy";
        default: return NULL;
    }
}

static const char *ip_proto_name(uint8_t p) {
    switch (p) {
        case 1: return "ICMP";
        case 2: return "IGMP";
        case 6: return "TCP";
        case 17: return "UDP";
        case 47: return "GRE";
        case 50: return "ESP";
        case 58: return "ICMPv6";
        case 89: return "OSPF";
        default: return "IP-Proto";
    }
}

static const char *ethertype_name(uint16_t et) {
    switch (et) {
        case 0x0800U: return "IPv4";
        case 0x0806U: return "ARP";
        case 0x8100U: return "802.1Q VLAN";
        case 0x86DDU: return "IPv6";
        case 0x88CCU: return "LLDP";
        default: return "Unknown";
    }
}

static const char *dns_type_name(uint16_t qtype) {
    switch (qtype) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 65: return "HTTPS";
        default: return "RR";
    }
}

static int add_layer(
    np_dissect_result_t *res,
    uint8_t osi_layer,
    const char *id,
    const char *name,
    const char *summary,
    const char *schema,
    size_t b_start,
    size_t b_end
) {
    if (res->layer_count >= NP_MAX_LAYERS) return -1;
    int idx = (int)res->layer_count++;
    np_layer_info_t *L = &res->layers[idx];
    L->osi_layer = osi_layer;
    safe_copy(L->id, sizeof(L->id), id);
    safe_copy(L->name, sizeof(L->name), name);
    safe_copy(L->summary, sizeof(L->summary), summary);
    safe_copy(L->schema, sizeof(L->schema), schema);
    L->byte_start = (uint32_t)b_start;
    L->byte_end = (uint32_t)b_end;
    return idx;
}

static void add_field(
    np_dissect_result_t *res,
    int layer_idx,
    const char *id,
    const char *name,
    const char *short_name,
    const char *display,
    const char *desc,
    size_t b_start,
    size_t b_end,
    uint32_t bit_off,
    uint32_t bit_len,
    uint8_t status
) {
    if (layer_idx < 0 || res->field_count >= NP_MAX_FIELDS) return;
    np_field_info_t *F = &res->fields[res->field_count++];
    F->layer_idx = layer_idx;
    safe_copy(F->id, sizeof(F->id), id);
    safe_copy(F->name, sizeof(F->name), name);
    safe_copy(F->short_name, sizeof(F->short_name), short_name);
    safe_copy(F->display, sizeof(F->display), display);
    safe_copy(F->description, sizeof(F->description), desc);
    F->byte_start = (uint32_t)b_start;
    F->byte_end = (uint32_t)b_end;
    F->bit_offset = bit_off;
    F->bit_length = bit_len;
    F->status = status;
}

static void ascii_preview(const uint8_t *b, size_t start, size_t end, char *out, size_t cap) {
    size_t pos = 0;
    for (size_t i = start; i < end && pos + 1 < cap; i++) {
        uint8_t c = b[i];
        if (c >= 32 && c <= 126) out[pos++] = (char)c;
        else if (c == '\r' || c == '\n' || c == '\t') out[pos++] = ' ';
        else out[pos++] = '.';
    }
    out[pos] = '\0';
}

/* Pembaca nama domain DNS RFC 1035 beserta dukungan pointer kompresi (0xC0xx) & batas rekursi */
static size_t read_dns_name(
    const uint8_t *b,
    size_t dns_start,
    size_t off,
    size_t max_end,
    char *out,
    size_t cap,
    int depth
) {
    if (depth > 8 || off >= max_end) {
        safe_copy(out, cap, ".");
        return off < max_end ? off + 1 : off;
    }
    size_t cur = off;
    size_t next_after = off;
    int jumped = 0;
    size_t pos = 0;
    out[0] = '\0';

    for (int guard = 0; guard < 64 && cur < max_end; guard++) {
        uint8_t len = b[cur];
        if (len == 0) {
            if (!jumped) next_after = cur + 1;
            break;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (cur + 1 >= max_end) break;
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3FU) << 8) | b[cur + 1]);
            if (!jumped) next_after = cur + 2;
            jumped = 1;
            size_t target = dns_start + ptr;
            if (target >= max_end || target == cur) break;
            char sub[128];
            read_dns_name(b, dns_start, target, max_end, sub, sizeof(sub), depth + 1);
            if (sub[0] && strcmp(sub, ".") != 0) {
                if (pos > 0 && pos + 1 < cap) out[pos++] = '.';
                safe_copy(out + pos, cap - pos, sub);
            }
            break;
        }
        size_t lbl_end = cur + 1 + len;
        if (lbl_end > max_end) lbl_end = max_end;
        if (pos > 0 && pos + 1 < cap) out[pos++] = '.';
        for (size_t k = cur + 1; k < lbl_end && pos + 1 < cap; k++) {
            uint8_t ch = b[k];
            out[pos++] = (ch >= 32 && ch <= 126) ? (char)ch : '.';
        }
        out[pos] = '\0';
        cur = lbl_end;
        if (!jumped) next_after = cur;
    }
    if (out[0] == '\0') safe_copy(out, cap, ".");
    return next_after;
}

static void dissect_dns(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 12) return;
    uint16_t tx_id = rd_u16_be(b, start);
    uint16_t flags = rd_u16_be(b, start + 2);
    int qr = (flags >> 15) & 1;
    int rd = (flags >> 8) & 1;
    int ra = (flags >> 7) & 1;
    int rcode = flags & 0x0F;
    uint16_t qd = rd_u16_be(b, start + 4);
    uint16_t an = rd_u16_be(b, start + 6);
    uint16_t ns = rd_u16_be(b, start + 8);
    uint16_t ar = rd_u16_be(b, start + 10);

    int lidx = add_layer(res, 7, "dns", "Domain Name System (DNS)", "DNS Message", "dns", start, end);
    char tmp[160];

    snprintf(tmp, sizeof(tmp), "0x%04x", tx_id);
    add_field(res, lidx, "dns.id", "Transaction ID", "TxID", tmp,
              "ID transaksi 16-bit untuk mencocokkan query dan response DNS.",
              start, start + 2, 0, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "0x%04x (%s, RD=%d, RA=%d, RCODE=%d)",
             flags, qr ? "Response" : "Query", rd, ra, rcode);
    add_field(res, lidx, "dns.flags", "Flags", "Flags", tmp,
              "Bit kontrol DNS: Query/Response, Recursion, Response Code.",
              start + 2, start + 4, 16, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u", qd);
    add_field(res, lidx, "dns.qdcount", "Questions", "QDCOUNT", tmp,
              "Jumlah pertanyaan domain pada DNS packet.",
              start + 4, start + 6, 32, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u", an);
    add_field(res, lidx, "dns.ancount", "Answer RRs", "ANCOUNT", tmp,
              "Jumlah record jawaban DNS.",
              start + 6, start + 8, 48, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u", ns);
    add_field(res, lidx, "dns.nscount", "Authority RRs", "NSCOUNT", tmp,
              "Jumlah record Authority NS.",
              start + 8, start + 10, 64, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u", ar);
    add_field(res, lidx, "dns.arcount", "Additional RRs", "ARCOUNT", tmp,
              "Jumlah record tambahan DNS.",
              start + 10, start + 12, 80, 16, NP_STATUS_NORMAL);

    size_t cur = start + 12;
    char qname[128] = "";
    char qtype_str[16] = "A";
    char ans_summary[128] = "";

    for (uint16_t i = 0; i < qd && i < 4 && cur < end; i++) {
        size_t qs = cur;
        char dname[128];
        cur = read_dns_name(b, start, cur, end, dname, sizeof(dname), 0);
        if (cur + 4 > end) break;
        uint16_t qt = rd_u16_be(b, cur);
        uint16_t qc = rd_u16_be(b, cur + 2);
        if (i == 0) {
            safe_copy(qname, sizeof(qname), dname);
            safe_copy(qtype_str, sizeof(qtype_str), dns_type_name(qt));
        }
        snprintf(tmp, sizeof(tmp), "%s (%s, Class=%s)", dname, dns_type_name(qt), qc == 1 ? "IN" : "Other");
        char fid[32], fname[48];
        snprintf(fid, sizeof(fid), "dns.q%u", i);
        snprintf(fname, sizeof(fname), "Question #%u", i + 1);
        add_field(res, lidx, fid, fname, "Question", tmp,
                  "Nama domain dan tipe record yang ditanyakan.",
                  qs, cur + 4, (uint32_t)((qs - start) * 8U), (uint32_t)((cur + 4 - qs) * 8U), NP_STATUS_NORMAL);
        cur += 4;
    }

    for (uint16_t a = 0; a < an && a < 4 && cur < end; a++) {
        size_t as = cur;
        char aname[128];
        cur = read_dns_name(b, start, cur, end, aname, sizeof(aname), 0);
        if (cur + 10 > end) break;
        uint16_t rt = rd_u16_be(b, cur);
        uint32_t ttl = rd_u32_be(b, cur + 4);
        uint16_t rdl = rd_u16_be(b, cur + 8);
        size_t rdata = cur + 10;
        size_t rdata_end = rdata + rdl;
        if (rdata_end > end) rdata_end = end;

        char rval[64] = "";
        if (rt == 1 && rdl == 4 && rdata + 4 <= end) {
            np_format_ipv4(b + rdata, rval);
        } else if (rt == 28 && rdl == 16 && rdata + 16 <= end) {
            np_format_ipv6(b + rdata, rval);
        } else if (rt == 5 || rt == 2 || rt == 12) {
            read_dns_name(b, start, rdata, end, rval, sizeof(rval), 0);
        } else {
            snprintf(rval, sizeof(rval), "%u bytes", rdl);
        }
        if (ans_summary[0] == '\0') {
            snprintf(ans_summary, sizeof(ans_summary), "%s %s", dns_type_name(rt), rval);
        }
        snprintf(tmp, sizeof(tmp), "%s -> %s %s (TTL=%us)", aname, dns_type_name(rt), rval, ttl);
        char fid[32], fname[48];
        snprintf(fid, sizeof(fid), "dns.a%u", a);
        snprintf(fname, sizeof(fname), "Answer #%u", a + 1);
        add_field(res, lidx, fid, fname, "Answer", tmp,
                  "Resource Record jawaban DNS.",
                  as, rdata_end, (uint32_t)((as - start) * 8U), (uint32_t)((rdata_end - as) * 8U), NP_STATUS_NORMAL);
        cur = rdata_end;
    }

    safe_copy(res->protocol, sizeof(res->protocol), "DNS");
    if (qr) {
        snprintf(res->summary, sizeof(res->summary),
                 "Standard query response 0x%04x %s %s -> %s",
                 tx_id, qtype_str, qname, ans_summary[0] ? ans_summary : (rcode == 3 ? "NXDOMAIN" : "OK"));
    } else {
        snprintf(res->summary, sizeof(res->summary),
                 "Standard query 0x%04x %s %s", tx_id, qtype_str, qname);
    }
    if (lidx >= 0) safe_copy(res->layers[lidx].summary, sizeof(res->layers[lidx].summary), res->summary);
}

static int dissect_http(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    size_t len = end - start;
    if (len < 10) return 0;
    char head[256];
    size_t copy_len = len < 255 ? len : 255;
    memcpy(head, b + start, copy_len);
    head[copy_len] = '\0';

    int is_req = (strncmp(head, "GET ", 4) == 0 || strncmp(head, "POST ", 5) == 0 ||
                  strncmp(head, "PUT ", 4) == 0 || strncmp(head, "DELETE ", 7) == 0 ||
                  strncmp(head, "HEAD ", 5) == 0 || strncmp(head, "OPTIONS ", 8) == 0);
    int is_resp = (strncmp(head, "HTTP/1.", 7) == 0 || strncmp(head, "HTTP/2", 6) == 0);
    if (!is_req && !is_resp) return 0;

    char first_line[160] = "";
    size_t line_len = 0;
    while (start + line_len < end && b[start + line_len] != '\r' && b[start + line_len] != '\n' && line_len < 159) {
        first_line[line_len] = (char)b[start + line_len];
        line_len++;
    }
    first_line[line_len] = '\0';

    int lidx = add_layer(res, 7, "http", "Hypertext Transfer Protocol (HTTP/1.x)", first_line, "", start, end);
    add_field(res, lidx, "http.start", is_req ? "Request Line" : "Status Line", "Start Line",
              first_line,
              is_req ? "Method, path URI, dan versi HTTP." : "Versi HTTP dan status kode respons.",
              start, start + line_len, 0, (uint32_t)(line_len * 8U), NP_STATUS_NORMAL);

    if (end > start + line_len + 2) {
        char body_prev[128];
        ascii_preview(b, start + line_len + 2, end, body_prev, sizeof(body_prev));
        char disp[160];
        snprintf(disp, sizeof(disp), "%zu bytes — %s", end - (start + line_len), body_prev);
        add_field(res, lidx, "http.headers", "Headers & Body", "Payload", disp,
                  "Header HTTP dan isi pesan aplikasi.",
                  start + line_len, end, (uint32_t)(line_len * 8U), (uint32_t)((end - start - line_len) * 8U), NP_STATUS_NORMAL);
    }

    safe_copy(res->protocol, sizeof(res->protocol), "HTTP");
    safe_copy(res->summary, sizeof(res->summary), first_line);
    return 1;
}

static int dissect_tls(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 5) return 0;
    uint8_t ctype = b[start];
    uint16_t ver = rd_u16_be(b, start + 1);
    uint16_t rec_len = rd_u16_be(b, start + 3);
    if (ctype < 20 || ctype > 23 || ver < 0x0300U || ver > 0x0304U) return 0;

    const char *cname = ctype == 22 ? "Handshake" : ctype == 23 ? "Application Data" : ctype == 21 ? "Alert" : "ChangeCipherSpec";
    const char *vname = ver == 0x0303U ? "TLS 1.2" : ver == 0x0304U ? "TLS 1.3" : ver == 0x0301U ? "TLS 1.0" : "TLS";
    char sum[160];
    snprintf(sum, sizeof(sum), "%s %s (Len=%u)", vname, cname, rec_len);
    int lidx = add_layer(res, 7, "tls", "Transport Layer Security (TLS)", sum, "", start, end);

    char disp[64];
    snprintf(disp, sizeof(disp), "%s (%u)", cname, ctype);
    add_field(res, lidx, "tls.ctype", "Content Type", "Type", disp, "Tipe record TLS.", start, start + 1, 0, 8, NP_STATUS_NORMAL);
    snprintf(disp, sizeof(disp), "%s (0x%04x)", vname, ver);
    add_field(res, lidx, "tls.ver", "Record Version", "Version", disp, "Versi record TLS.", start + 1, start + 3, 8, 16, NP_STATUS_NORMAL);
    snprintf(disp, sizeof(disp), "%u bytes", rec_len);
    add_field(res, lidx, "tls.len", "Length", "Length", disp, "Panjang fragmen record TLS.", start + 3, start + 5, 24, 16, NP_STATUS_NORMAL);

    safe_copy(res->protocol, sizeof(res->protocol), "TLS");
    safe_copy(res->summary, sizeof(res->summary), sum);
    return 1;
}

static void dissect_app_payload(
    const uint8_t *b,
    size_t start,
    size_t end,
    int32_t src_port,
    int32_t dst_port,
    np_dissect_result_t *res
) {
    if (start >= end) return;
    if (src_port == 53 || dst_port == 53 || src_port == 5353 || dst_port == 5353) {
        dissect_dns(b, start, end, res);
        return;
    }
    if (dissect_http(b, start, end, res)) return;
    if (dissect_tls(b, start, end, res)) return;

    char prev[112];
    ascii_preview(b, start, end, prev, sizeof(prev));
    char sum[160];
    snprintf(sum, sizeof(sum), "Payload (%zu bytes): %s", end - start, prev);
    int lidx = add_layer(res, 7, "payload", "Application Data", sum, "", start, end);
    add_field(res, lidx, "app.data", "Payload Bytes", "Data", sum,
              "Data payload aplikasi yang dibawa oleh layer Transport.",
              start, end, 0, (uint32_t)((end - start) * 8U), NP_STATUS_NORMAL);
    const char *wk = port_label(dst_port);
    if (!wk) wk = port_label(src_port);
    if (wk && strcmp(res->protocol, "TCP") == 0) {
        safe_copy(res->protocol, sizeof(res->protocol), wk);
    }
}

/* Membedah header TCP, validasi pseudo-checksum IPv4, parsing Options (MSS/WS/SACK), dan lanjut ke L7 */
static void dissect_tcp(
    const uint8_t *b,
    size_t start,
    size_t end,
    int is_v4,
    const uint8_t *src_ip4,
    const uint8_t *dst_ip4,
    int is_frag,
    np_dissect_result_t *res
) {
    if (end - start < 20) return;
    uint16_t sp = rd_u16_be(b, start);
    uint16_t dp = rd_u16_be(b, start + 2);
    uint32_t seq = rd_u32_be(b, start + 4);
    uint32_t ack = rd_u32_be(b, start + 8);
    uint16_t off_flags = rd_u16_be(b, start + 12);
    uint8_t doff_words = (uint8_t)((off_flags >> 12) & 0x0FU);
    size_t hdr_len = doff_words >= 5 ? (size_t)doff_words * 4U : 20U;
    size_t hdr_end = start + hdr_len;
    if (hdr_end > end) hdr_end = end;
    uint8_t flg = (uint8_t)(off_flags & 0xFFU);
    uint16_t win = rd_u16_be(b, start + 14);
    uint16_t csum = rd_u16_be(b, start + 16);
    uint16_t urgp = rd_u16_be(b, start + 18);

    res->src_port = sp;
    res->dst_port = dp;
    res->tcp_flags = flg;
    res->has_tcp_flags = 1;

    char fstr[64] = "";
    const char *names[8] = {"CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN"};
    for (int bit = 7; bit >= 0; bit--) {
        if (flg & (1U << bit)) {
            if (fstr[0]) strcat(fstr, ",");
            strcat(fstr, names[7 - bit]);
        }
    }
    if (!fstr[0]) strcpy(fstr, "NONE");

    uint8_t cs_status = NP_STATUS_NORMAL;
    char cs_disp[96];
    snprintf(cs_disp, sizeof(cs_disp), "0x%04x", csum);
    if (is_v4 && !is_frag) {
        uint16_t expected = np_ipv4_pseudo_checksum(src_ip4, dst_ip4, 6, b + start, end - start, 16);
        if (csum == expected) {
            cs_status = NP_STATUS_VALID;
            snprintf(cs_disp, sizeof(cs_disp), "0x%04x [Valid]", csum);
        } else {
            cs_status = NP_STATUS_INVALID;
            res->checksum_status = NP_STATUS_INVALID;
            snprintf(cs_disp, sizeof(cs_disp), "0x%04x [Expected 0x%04x]", csum, expected);
        }
    }

    size_t pay_len = end > hdr_end ? end - hdr_end : 0;
    char layer_sum[192];
    snprintf(layer_sum, sizeof(layer_sum), "Src Port: %u, Dst Port: %u, [%s], Seq: %u, Len: %zu",
             sp, dp, fstr, seq, pay_len);

    int lidx = add_layer(res, 4, "tcp", "Transmission Control Protocol (TCP)", layer_sum, "tcp", start, hdr_end);
    char tmp[160];

    const char *sn = port_label(sp);
    snprintf(tmp, sizeof(tmp), sn ? "%u (%s)" : "%u", sp, sn ? sn : "");
    add_field(res, lidx, "tcp.srcport", "Source Port", "Src Port", tmp, "Port pengirim TCP.", start, start + 2, 0, 16, NP_STATUS_NORMAL);

    const char *dn = port_label(dp);
    snprintf(tmp, sizeof(tmp), dn ? "%u (%s)" : "%u", dp, dn ? dn : "");
    add_field(res, lidx, "tcp.dstport", "Destination Port", "Dst Port", tmp, "Port tujuan TCP.", start + 2, start + 4, 16, 16, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u (0x%08x)", seq, seq);
    add_field(res, lidx, "tcp.seq", "Sequence Number", "Seq Num", tmp, "Nomor urut byte data TCP.", start + 4, start + 8, 32, 32, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u (0x%08x)", ack, ack);
    add_field(res, lidx, "tcp.ack", "Acknowledgment Number", "Ack Num", tmp, "Nomor konfirmasi byte berikutnya.", start + 8, start + 12, 64, 32, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u (%zu bytes)", doff_words, hdr_len);
    add_field(res, lidx, "tcp.doff", "Data Offset", "DataOff", tmp, "Panjang header TCP (kelipatan 4 byte).", start + 12, start + 13, 96, 4, NP_STATUS_NORMAL);

    uint8_t reserved_bits = (uint8_t)((off_flags >> 8) & 0x0FU);
    snprintf(tmp, sizeof(tmp), "0x%x", reserved_bits);
    add_field(res, lidx, "tcp.reserved", "Reserved Bits", "Reserved", tmp, "4 bit cadangan TCP (bernilai 0 pada implementasi standar).", start + 12, start + 13, 100, 4, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "0x%02x [%s]", flg, fstr);
    add_field(res, lidx, "tcp.flags", "Control Flags", "Flags", tmp, "Flag kontrol koneksi TCP (SYN, ACK, PSH, FIN, RST).", start + 13, start + 14, 104, 8, NP_STATUS_NORMAL);

    snprintf(tmp, sizeof(tmp), "%u bytes", win);
    add_field(res, lidx, "tcp.window", "Window Size", "Window", tmp, "Ukuran buffer terima untuk Flow Control.", start + 14, start + 16, 112, 16, NP_STATUS_NORMAL);

    add_field(res, lidx, "tcp.checksum", "Checksum", "Checksum", cs_disp,
              "Checksum 16-bit atas pseudo-header IP + header TCP + payload.",
              start + 16, start + 18, 128, 16, cs_status);

    snprintf(tmp, sizeof(tmp), "%u", urgp);
    add_field(res, lidx, "tcp.urg", "Urgent Pointer", "Urgent", tmp, "Offset data prioritas jika flag URG aktif.", start + 18, start + 20, 144, 16, NP_STATUS_NORMAL);

    if (hdr_end > start + 20) {
        char opt_txt[128] = "";
        size_t oc = start + 20;
        while (oc < hdr_end) {
            uint8_t kind = b[oc];
            if (kind == 0) break;
            if (kind == 1) { oc++; continue; }
            if (oc + 1 >= hdr_end) break;
            uint8_t olen = b[oc + 1];
            if (olen < 2) break;
            if (kind == 2 && olen == 4 && oc + 4 <= hdr_end) {
                char m[32];
                snprintf(m, sizeof(m), "MSS=%u ", rd_u16_be(b, oc + 2));
                if (strlen(opt_txt) + strlen(m) < sizeof(opt_txt)) strcat(opt_txt, m);
            } else if (kind == 3 && olen == 3 && oc + 3 <= hdr_end) {
                char m[24];
                snprintf(m, sizeof(m), "WS=%u ", b[oc + 2]);
                if (strlen(opt_txt) + strlen(m) < sizeof(opt_txt)) strcat(opt_txt, m);
            } else if (kind == 4) {
                if (strlen(opt_txt) + 6 < sizeof(opt_txt)) strcat(opt_txt, "SACK ");
            }
            oc += olen;
        }
        if (!opt_txt[0]) snprintf(opt_txt, sizeof(opt_txt), "%zu bytes", hdr_end - (start + 20));
        add_field(res, lidx, "tcp.options", "TCP Options", "Options", opt_txt,
                  "Opsi negosiasi TCP seperti MSS dan Window Scale.",
                  start + 20, hdr_end, 160, (uint32_t)((hdr_end - start - 20) * 8U), NP_STATUS_NORMAL);
    }

    safe_copy(res->protocol, sizeof(res->protocol), "TCP");
    snprintf(res->summary, sizeof(res->summary), "%u -> %u [%s] Seq=%u%s Win=%u Len=%zu",
             sp, dp, fstr, seq, (flg & 0x10U) ? " Ack" : "", win, pay_len);

    if (pay_len > 0) {
        dissect_app_payload(b, hdr_end, end, sp, dp, res);
    }
}

/* Membedah header UDP beserta panjang & verifikasi checksum pseudo-header IPv4 */
static void dissect_udp(
    const uint8_t *b,
    size_t start,
    size_t end,
    int is_v4,
    const uint8_t *src_ip4,
    const uint8_t *dst_ip4,
    int is_frag,
    np_dissect_result_t *res
) {
    if (end - start < 8) return;
    uint16_t sp = rd_u16_be(b, start);
    uint16_t dp = rd_u16_be(b, start + 2);
    uint16_t ulen = rd_u16_be(b, start + 4);
    uint16_t csum = rd_u16_be(b, start + 6);
    size_t hdr_end = start + 8;
    size_t pay_end = start + (ulen >= 8 ? ulen : 8);
    if (pay_end > end) pay_end = end;

    res->src_port = sp;
    res->dst_port = dp;

    uint8_t cs_status = NP_STATUS_NORMAL;
    char cs_disp[96];
    if (csum == 0) {
        snprintf(cs_disp, sizeof(cs_disp), "0x0000 (Optional)");
    } else if (is_v4 && !is_frag) {
        uint16_t exp = np_ipv4_pseudo_checksum(src_ip4, dst_ip4, 17, b + start, pay_end - start, 6);
        if (csum == exp) {
            cs_status = NP_STATUS_VALID;
            snprintf(cs_disp, sizeof(cs_disp), "0x%04x [Valid]", csum);
        } else {
            cs_status = NP_STATUS_INVALID;
            res->checksum_status = NP_STATUS_INVALID;
            snprintf(cs_disp, sizeof(cs_disp), "0x%04x [Expected 0x%04x]", csum, exp);
        }
    } else {
        snprintf(cs_disp, sizeof(cs_disp), "0x%04x", csum);
    }

    char layer_sum[160];
    snprintf(layer_sum, sizeof(layer_sum), "Src Port: %u, Dst Port: %u, Length: %u", sp, dp, ulen);
    int lidx = add_layer(res, 4, "udp", "User Datagram Protocol (UDP)", layer_sum, "udp", start, hdr_end);

    char tmp[96];
    snprintf(tmp, sizeof(tmp), "%u", sp);
    add_field(res, lidx, "udp.srcport", "Source Port", "Src Port", tmp, "Port pengirim UDP.", start, start + 2, 0, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", dp);
    add_field(res, lidx, "udp.dstport", "Destination Port", "Dst Port", tmp, "Port tujuan UDP.", start + 2, start + 4, 16, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u bytes", ulen);
    add_field(res, lidx, "udp.length", "Length", "Length", tmp, "Panjang total datagram UDP.", start + 4, start + 6, 32, 16, NP_STATUS_NORMAL);
    add_field(res, lidx, "udp.checksum", "Checksum", "Checksum", cs_disp, "Checksum integritas datagram UDP.", start + 6, start + 8, 48, 16, cs_status);

    safe_copy(res->protocol, sizeof(res->protocol), "UDP");
    size_t pay_len = pay_end > hdr_end ? pay_end - hdr_end : 0;
    snprintf(res->summary, sizeof(res->summary), "%u -> %u Len=%zu", sp, dp, pay_len);

    if (pay_len > 0) {
        dissect_app_payload(b, hdr_end, pay_end, sp, dp, res);
    }
}

/* Membedah pesan kontrol ICMP serta memeriksa validitas checksum RFC 1071 */
static void dissect_icmp(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 8) return;
    uint8_t type = b[start];
    uint8_t code = b[start + 1];
    uint16_t csum = rd_u16_be(b, start + 2);
    uint16_t ident = rd_u16_be(b, start + 4);
    uint16_t seq = rd_u16_be(b, start + 6);
    uint16_t exp = np_icmp_checksum(b + start, end - start);
    uint8_t cs_status = (csum == exp) ? NP_STATUS_VALID : NP_STATUS_INVALID;
    if (cs_status == NP_STATUS_INVALID) res->checksum_status = NP_STATUS_INVALID;

    const char *tname = type == 0 ? "Echo (ping) Reply" :
                        type == 3 ? "Destination Unreachable" :
                        type == 8 ? "Echo (ping) Request" :
                        type == 11 ? "Time Exceeded (TTL=0)" : "ICMP Message";

    char sum[160];
    if (type == 0 || type == 8) {
        snprintf(sum, sizeof(sum), "%s id=0x%04x, seq=%u", tname, ident, seq);
    } else {
        snprintf(sum, sizeof(sum), "%s (code=%u)", tname, code);
    }

    int lidx = add_layer(res, 3, "icmp", "Internet Control Message Protocol (ICMP)", sum, "icmp", start, end);
    char tmp[96];
    snprintf(tmp, sizeof(tmp), "%u (%s)", type, tname);
    add_field(res, lidx, "icmp.type", "Type", "Type", tmp, "Tipe pesan kontrol ICMP.", start, start + 1, 0, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", code);
    add_field(res, lidx, "icmp.code", "Code", "Code", tmp, "Kode detail pesan ICMP.", start + 1, start + 2, 8, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), cs_status == NP_STATUS_VALID ? "0x%04x [Valid]" : "0x%04x [Expected 0x%04x]", csum, exp);
    add_field(res, lidx, "icmp.checksum", "Checksum", "Checksum", tmp, "Checksum RFC 1071 pesan ICMP.", start + 2, start + 4, 16, 16, cs_status);
    snprintf(tmp, sizeof(tmp), "%u (0x%04x)", ident, ident);
    add_field(res, lidx, "icmp.ident", "Identifier", "Ident", tmp, "ID sesi ping.", start + 4, start + 6, 32, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", seq);
    add_field(res, lidx, "icmp.seq", "Sequence Number", "Seq", tmp, "Nomor urut ping.", start + 6, start + 8, 48, 16, NP_STATUS_NORMAL);

    if (end > start + 8) {
        char prev[64];
        ascii_preview(b, start + 8, end, prev, sizeof(prev));
        add_field(res, lidx, "icmp.data", "ICMP Payload", "Data", prev, "Data penguji atau potongan header IP asal.",
                  start + 8, end, 64, (uint32_t)((end - start - 8) * 8U), NP_STATUS_NORMAL);
    }

    safe_copy(res->protocol, sizeof(res->protocol), "ICMP");
    safe_copy(res->summary, sizeof(res->summary), sum);
}

/* Membedah header IPv4, mengecek checksum & flag fragmentasi (DF/MF/Offset), lalu meneruskan ke L4 */
static void dissect_ipv4(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 20) return;
    uint8_t ver_ihl = b[start];
    uint8_t ver = (ver_ihl >> 4) & 0x0FU;
    uint8_t ihl = ver_ihl & 0x0FU;
    size_t hdr_len = ihl >= 5 ? (size_t)ihl * 4U : 20U;
    size_t hdr_end = start + hdr_len;
    if (hdr_end > end) hdr_end = end;

    uint8_t tos = b[start + 1];
    uint16_t tot_len = rd_u16_be(b, start + 2);
    size_t ip_end = start + (tot_len >= hdr_len ? tot_len : hdr_len);
    if (ip_end > end) ip_end = end;

    uint16_t ip_id = rd_u16_be(b, start + 4);
    uint16_t ff = rd_u16_be(b, start + 6);
    uint8_t flags = (uint8_t)((ff >> 13) & 0x07U);
    uint8_t df = (flags >> 1) & 1U;
    uint8_t mf = flags & 1U;
    uint16_t frag_off = (uint16_t)((ff & 0x1FFFU) * 8U);
    uint8_t ttl = b[start + 8];
    uint8_t proto = b[start + 9];
    uint16_t csum = rd_u16_be(b, start + 10);
    uint16_t exp = np_ipv4_checksum(b + start, hdr_len);
    uint8_t cs_status = (csum == exp) ? NP_STATUS_VALID : NP_STATUS_INVALID;
    if (cs_status == NP_STATUS_INVALID) res->checksum_status = NP_STATUS_INVALID;

    const uint8_t *src4 = b + start + 12;
    const uint8_t *dst4 = b + start + 16;
    np_format_ipv4(src4, res->src_ip);
    np_format_ipv4(dst4, res->dst_ip);
    res->ttl = ttl;
    res->ip_proto = proto;
    res->ip_id = ip_id;
    res->frag_offset = frag_off;
    res->mf_flag = mf;
    res->df_flag = df;

    const char *pname = ip_proto_name(proto);
    char lsum[192];
    snprintf(lsum, sizeof(lsum), "Src: %s, Dst: %s, TTL: %u, Proto: %s, Len: %u",
             res->src_ip, res->dst_ip, ttl, pname, tot_len);
    int lidx = add_layer(res, 3, "ipv4", "Internet Protocol Version 4 (IPv4)", lsum, "ipv4", start, hdr_end);

    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%u (IPv4)", ver);
    add_field(res, lidx, "ip.version", "Version", "Ver", tmp, "Versi IP (4).", start, start + 1, 0, 4, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u (%zu bytes)", ihl, hdr_len);
    add_field(res, lidx, "ip.ihl", "Header Length (IHL)", "IHL", tmp, "Panjang header IPv4.", start, start + 1, 4, 4, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "DSCP=%u, ECN=%u (0x%02x)", tos >> 2, tos & 3, tos);
    add_field(res, lidx, "ip.dscp", "DSCP / ECN", "DSCP/ECN", tmp, "Prioritas QoS dan kongesti jaringan.", start + 1, start + 2, 8, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u bytes", tot_len);
    add_field(res, lidx, "ip.totlen", "Total Length", "Total Len", tmp, "Total ukuran paket IPv4 (header + data).", start + 2, start + 4, 16, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "0x%04x (%u)", ip_id, ip_id);
    add_field(res, lidx, "ip.id", "Identification", "ID", tmp, "ID unik datagram untuk reassembly fragmen.", start + 4, start + 6, 32, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "DF=%u, MF=%u", df, mf);
    add_field(res, lidx, "ip.flags", "Flags", "Flags", tmp, "Flag fragmentasi: Don't Fragment & More Fragments.", start + 6, start + 7, 48, 3, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u bytes", frag_off);
    add_field(res, lidx, "ip.fragoff", "Fragment Offset", "Frag Off", tmp, "Posisi byte fragmen (kelipatan 8).", start + 6, start + 8, 51, 13, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u hops", ttl);
    add_field(res, lidx, "ip.ttl", "Time To Live (TTL)", "TTL", tmp, "Batas hop router; dikurangi 1 di tiap router.", start + 8, start + 9, 64, 8, ttl <= 2 ? NP_STATUS_WARN : NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%s (%u)", pname, proto);
    add_field(res, lidx, "ip.proto", "Protocol", "Proto", tmp, "Protokol layer di atas IP (1=ICMP, 6=TCP, 17=UDP).", start + 9, start + 10, 72, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), cs_status == NP_STATUS_VALID ? "0x%04x [Valid]" : "0x%04x [Expected 0x%04x]", csum, exp);
    add_field(res, lidx, "ip.checksum", "Header Checksum", "Checksum", tmp, "Checksum header IPv4 (dihitung ulang tiap router).", start + 10, start + 12, 80, 16, cs_status);
    add_field(res, lidx, "ip.src", "Source Address", "Source IP", res->src_ip, "Alamat IPv4 pengirim.", start + 12, start + 16, 96, 32, NP_STATUS_NORMAL);
    add_field(res, lidx, "ip.dst", "Destination Address", "Dest IP", res->dst_ip, "Alamat IPv4 tujuan.", start + 16, start + 20, 128, 32, NP_STATUS_NORMAL);

    int is_frag = (frag_off > 0 || mf == 1);
    safe_copy(res->protocol, sizeof(res->protocol), pname);
    safe_copy(res->summary, sizeof(res->summary), lsum);

    if (frag_off > 0 && hdr_end < ip_end) {
        snprintf(res->summary, sizeof(res->summary),
                 "Fragmented IPv4 (%s) ID=0x%04x Offset=%u %s",
                 pname, ip_id, frag_off, mf ? "[MF]" : "[Last]");
        int fidx = add_layer(res, 4, "payload", "IPv4 Fragment Data", res->summary, "", hdr_end, ip_end);
        add_field(res, fidx, "ip.fragdata", "Fragment Payload", "Frag Data", res->summary,
                  "Lanjutan payload datagram IPv4 yang terfragmentasi.",
                  hdr_end, ip_end, 0, (uint32_t)((ip_end - hdr_end) * 8U), NP_STATUS_NORMAL);
    } else if (hdr_end < ip_end) {
        if (proto == 6) {
            dissect_tcp(b, hdr_end, ip_end, 1, src4, dst4, is_frag, res);
        } else if (proto == 17) {
            dissect_udp(b, hdr_end, ip_end, 1, src4, dst4, is_frag, res);
        } else if (proto == 1) {
            dissect_icmp(b, hdr_end, ip_end, res);
        }
        if (mf == 1 && frag_off == 0) {
            char suffix[48];
            snprintf(suffix, sizeof(suffix), " [Frag MF=1 ID=0x%04x]", ip_id);
            if (strlen(res->summary) + strlen(suffix) < sizeof(res->summary)) {
                strcat(res->summary, suffix);
            }
        }
    }
}

static void dissect_ipv6(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 40) return;
    uint32_t vtcfl = rd_u32_be(b, start);
    uint16_t plen = rd_u16_be(b, start + 4);
    uint8_t next_hdr = b[start + 6];
    uint8_t hop = b[start + 7];
    np_format_ipv6(b + start + 8, res->src_ip);
    np_format_ipv6(b + start + 24, res->dst_ip);
    res->ttl = hop;
    res->ip_proto = next_hdr;

    size_t hdr_end = start + 40;
    size_t ip_end = hdr_end + plen;
    if (ip_end > end) ip_end = end;

    const char *nname = ip_proto_name(next_hdr);
    char lsum[192];
    snprintf(lsum, sizeof(lsum), "Src: %s, Dst: %s, Hop: %u, Next: %s",
             res->src_ip, res->dst_ip, hop, nname);
    int lidx = add_layer(res, 3, "ipv6", "Internet Protocol Version 6 (IPv6)", lsum, "", start, hdr_end);

    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%u (IPv6)", (vtcfl >> 28) & 0x0FU);
    add_field(res, lidx, "ipv6.ver", "Version", "Ver", tmp, "Versi IPv6.", start, start + 1, 0, 4, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u bytes", plen);
    add_field(res, lidx, "ipv6.plen", "Payload Length", "Payload Len", tmp, "Panjang payload IPv6.", start + 4, start + 6, 32, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%s (%u)", nname, next_hdr);
    add_field(res, lidx, "ipv6.next", "Next Header", "Next Hdr", tmp, "Protokol layer berikutnya.", start + 6, start + 7, 48, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", hop);
    add_field(res, lidx, "ipv6.hop", "Hop Limit", "Hop Limit", tmp, "Batas hop IPv6.", start + 7, start + 8, 56, 8, NP_STATUS_NORMAL);
    add_field(res, lidx, "ipv6.src", "Source IPv6", "Source", res->src_ip, "Alamat IPv6 pengirim.", start + 8, start + 24, 64, 128, NP_STATUS_NORMAL);
    add_field(res, lidx, "ipv6.dst", "Destination IPv6", "Dest", res->dst_ip, "Alamat IPv6 tujuan.", start + 24, start + 40, 192, 128, NP_STATUS_NORMAL);

    safe_copy(res->protocol, sizeof(res->protocol), nname);
    safe_copy(res->summary, sizeof(res->summary), lsum);

    if (hdr_end < ip_end) {
        if (next_hdr == 6) dissect_tcp(b, hdr_end, ip_end, 0, NULL, NULL, 0, res);
        else if (next_hdr == 17) dissect_udp(b, hdr_end, ip_end, 0, NULL, NULL, 0, res);
    }
}

static void dissect_arp(const uint8_t *b, size_t start, size_t end, np_dissect_result_t *res) {
    if (end - start < 28) return;
    uint16_t htype = rd_u16_be(b, start);
    uint16_t ptype = rd_u16_be(b, start + 2);
    uint8_t hlen = b[start + 4];
    uint8_t plen = b[start + 5];
    uint16_t op = rd_u16_be(b, start + 6);
    char sha[18], tha[18];
    np_format_mac(b + start + 8, sha);
    np_format_ipv4(b + start + 14, res->src_ip);
    np_format_mac(b + start + 18, tha);
    np_format_ipv4(b + start + 24, res->dst_ip);

    const char *op_txt = op == 1 ? "Request" : op == 2 ? "Reply" : "ARP";
    char sum[192];
    if (op == 1) snprintf(sum, sizeof(sum), "Who has %s? Tell %s", res->dst_ip, res->src_ip);
    else snprintf(sum, sizeof(sum), "%s is at %s", res->src_ip, sha);

    int lidx = add_layer(res, 2, "arp", "Address Resolution Protocol (ARP)", sum, "arp", start, start + 28);
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%u (Ethernet)", htype);
    add_field(res, lidx, "arp.htype", "Hardware Type", "HTYPE", tmp, "Tipe hardware link.", start, start + 2, 0, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "0x%04x (IPv4)", ptype);
    add_field(res, lidx, "arp.ptype", "Protocol Type", "PTYPE", tmp, "Tipe alamat protokol.", start + 2, start + 4, 16, 16, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", hlen);
    add_field(res, lidx, "arp.hlen", "Hardware Size", "HLEN", tmp, "Panjang MAC.", start + 4, start + 5, 32, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u", plen);
    add_field(res, lidx, "arp.plen", "Protocol Size", "PLEN", tmp, "Panjang IP.", start + 5, start + 6, 40, 8, NP_STATUS_NORMAL);
    snprintf(tmp, sizeof(tmp), "%u (%s)", op, op_txt);
    add_field(res, lidx, "arp.op", "Opcode", "Opcode", tmp, "1=Request (Broadcast), 2=Reply (Unicast).", start + 6, start + 8, 48, 16, NP_STATUS_NORMAL);
    add_field(res, lidx, "arp.sha", "Sender MAC", "Sender MAC", sha, "MAC pengirim ARP.", start + 8, start + 14, 64, 48, NP_STATUS_NORMAL);
    add_field(res, lidx, "arp.spa", "Sender IP", "Sender IP", res->src_ip, "IP pengirim ARP.", start + 14, start + 18, 112, 32, NP_STATUS_NORMAL);
    add_field(res, lidx, "arp.tha", "Target MAC", "Target MAC", tha, "MAC target ARP.", start + 18, start + 24, 144, 48, NP_STATUS_NORMAL);
    add_field(res, lidx, "arp.tpa", "Target IP", "Target IP", res->dst_ip, "IP target yang dicari.", start + 24, start + 28, 192, 32, NP_STATUS_NORMAL);

    safe_copy(res->protocol, sizeof(res->protocol), "ARP");
    safe_copy(res->summary, sizeof(res->summary), sum);
}

/* Membedah satu frame utuh sesuai tipe Data Link (Ethernet II, Loopback, SLL, SLL2) & memetakan OSI byte-map */
void np_dissect_frame(
    const uint8_t *bytes,
    size_t len,
    uint32_t link_type,
    uint32_t number,
    double timestamp_sec,
    double time_delta,
    uint32_t orig_len,
    np_dissect_result_t *out
) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->number = number;
    out->timestamp_sec = timestamp_sec;
    out->time_delta = time_delta;
    out->orig_len = orig_len ? orig_len : (uint32_t)len;
    out->cap_len = (uint32_t)len;
    out->link_type = link_type;
    out->src_port = -1;
    out->dst_port = -1;
    out->ttl = -1;
    out->checksum_status = NP_STATUS_VALID;
    safe_copy(out->src_mac, sizeof(out->src_mac), "-");
    safe_copy(out->dst_mac, sizeof(out->dst_mac), "-");
    safe_copy(out->src_ip, sizeof(out->src_ip), "Unknown");
    safe_copy(out->dst_ip, sizeof(out->dst_ip), "Unknown");
    safe_copy(out->protocol, sizeof(out->protocol), "RAW");
    snprintf(out->summary, sizeof(out->summary), "Frame (%zu bytes)", len);

    if (!bytes || len == 0) return;

    size_t l3_off = 0;
    uint16_t etype = 0;
    int has_l3_type = 0;

    if (link_type == 1 && len >= 14) {
        np_format_mac(bytes, out->dst_mac);
        np_format_mac(bytes + 6, out->src_mac);
        etype = rd_u16_be(bytes, 12);
        l3_off = 14;
        has_l3_type = 1;

        uint16_t orig_etype = etype;
        if (etype == 0x8100U && len >= 18) {
            etype = rd_u16_be(bytes, 16);
            l3_off = 18;
        }
        char lsum[192];
        snprintf(lsum, sizeof(lsum), "Src: %s, Dst: %s, Type: %s",
                 out->src_mac, out->dst_mac, ethertype_name(etype));
        int lidx = add_layer(out, 2, "eth", "Ethernet II Frame Header", lsum, "ethernet", 0, l3_off);

        char dst_disp[48];
        if (strcmp(out->dst_mac, "ff:ff:ff:ff:ff:ff") == 0) {
            snprintf(dst_disp, sizeof(dst_disp), "%s (Broadcast)", out->dst_mac);
        } else {
            safe_copy(dst_disp, sizeof(dst_disp), out->dst_mac);
        }
        add_field(out, lidx, "eth.dst", "Destination MAC", "Dst MAC", dst_disp,
                  "Alamat MAC fisik tujuan pada segmen LAN.", 0, 6, 0, 48, NP_STATUS_NORMAL);
        add_field(out, lidx, "eth.src", "Source MAC", "Src MAC", out->src_mac,
                  "Alamat MAC fisik pengirim.", 6, 12, 48, 48, NP_STATUS_NORMAL);
        char et_disp[48];
        snprintf(et_disp, sizeof(et_disp), "0x%04x (%s)", orig_etype, ethertype_name(orig_etype));
        add_field(out, lidx, "eth.type", "EtherType", "Type", et_disp,
                  "Protokol di dalam frame Ethernet.", 12, 14, 96, 16, NP_STATUS_NORMAL);
    } else if ((link_type == 0 || link_type == 108) && len >= 5) {
        uint8_t ver = (bytes[4] >> 4) & 0x0FU;
        etype = (ver == 6) ? 0x86DDU : 0x0800U;
        l3_off = 4;
        has_l3_type = 1;
        int lidx = add_layer(out, 2, "eth", "Loopback Null Encapsulation",
                             etype == 0x0800U ? "Family: IPv4" : "Family: IPv6", "", 0, 4);
        add_field(out, lidx, "null.af", "Address Family", "Family",
                  etype == 0x0800U ? "IPv4" : "IPv6", "Loopback pseudo-header.", 0, 4, 0, 32, NP_STATUS_NORMAL);
    } else if (link_type == 101 && len >= 1) {
        uint8_t ver = (bytes[0] >> 4) & 0x0FU;
        etype = (ver == 6) ? 0x86DDU : 0x0800U;
        l3_off = 0;
        has_l3_type = 1;
    } else if (link_type == 113 && len >= 16) {
        etype = rd_u16_be(bytes, 14);
        l3_off = 16;
        has_l3_type = 1;
        add_layer(out, 2, "eth", "Linux Cooked Capture (SLL)", ethertype_name(etype), "", 0, 16);
    } else if (link_type == 276 && len >= 20) {
        etype = rd_u16_be(bytes, 0);
        l3_off = 20;
        has_l3_type = 1;
        add_layer(out, 2, "eth", "Linux Cooked Capture v2 (SLL2)", ethertype_name(etype), "", 0, 20);
    }

    if (has_l3_type) {
        if (etype == 0x0800U) dissect_ipv4(bytes, l3_off, len, out);
        else if (etype == 0x86DDU) dissect_ipv6(bytes, l3_off, len, out);
        else if (etype == 0x0806U) dissect_arp(bytes, l3_off, len, out);
    }

    for (uint32_t li = 0; li < out->layer_count; li++) {
        uint32_t bs = out->layers[li].byte_start;
        uint32_t be = out->layers[li].byte_end;
        if (be > NP_MAX_BYTE_MAP) be = NP_MAX_BYTE_MAP;
        for (uint32_t b = bs; b < be; b++) {
            out->byte_layer_map[b] = out->layers[li].osi_layer;
        }
    }
}

static size_t encode_dns_wire(const np_build_spec_t *spec, uint8_t *out, size_t cap) {
    const char *domain = spec->dns_domain[0] ? spec->dns_domain : "api.netpulse.local";
    uint8_t qname[140];
    size_t qlen = 0;
    const char *p = domain;
    while (*p && qlen + 2 < sizeof(qname)) {
        const char *dot = strchr(p, '.');
        size_t seg = dot ? (size_t)(dot - p) : strlen(p);
        if (seg > 63) seg = 63;
        if (seg > 0) {
            qname[qlen++] = (uint8_t)seg;
            memcpy(qname + qlen, p, seg);
            qlen += seg;
        }
        if (!dot) break;
        p = dot + 1;
    }
    qname[qlen++] = 0;

    size_t ans_len = spec->dns_is_response ? 16U : 0U;
    size_t total = 12U + qlen + 4U + ans_len;
    if (total > cap) return 0;

    memset(out, 0, total);
    wr_u16_be(out, 0, spec->dns_tx_id ? spec->dns_tx_id : 0x4a2fU);
    wr_u16_be(out, 2, spec->dns_is_response ? 0x8180U : 0x0100U);
    wr_u16_be(out, 4, 1);
    wr_u16_be(out, 6, spec->dns_is_response ? 1 : 0);
    memcpy(out + 12, qname, qlen);
    size_t qend = 12 + qlen;
    wr_u16_be(out + qend, 0, 1); /* A */
    wr_u16_be(out + qend, 2, 1); /* IN */
    if (spec->dns_is_response) {
        size_t a = qend + 4;
        wr_u16_be(out + a, 0, 0xC00CU);
        wr_u16_be(out + a, 2, 1);
        wr_u16_be(out + a, 4, 1);
        wr_u32_be(out + a, 6, 300);
        wr_u16_be(out + a, 10, 4);
        memcpy(out + a + 12, spec->dns_answer_ip, 4);
    }
    return total;
}

static size_t build_l4_segment(
    const np_build_spec_t *spec,
    uint8_t *l4_buf,
    size_t l4_cap,
    uint8_t *out_l4_proto
) {
    char p_up[16] = "";
    for (size_t i = 0; i < 15 && spec->protocol[i]; i++) {
        p_up[i] = (char)toupper((unsigned char)spec->protocol[i]);
        p_up[i + 1] = '\0';
    }

    if (strcmp(p_up, "ICMP") == 0) {
        *out_l4_proto = 1;
        const uint8_t *pay = spec->payload;
        size_t plen = spec->payload_len;
        const char *fallback = "NetPulseNativeICMP";
        if (!pay || plen == 0) {
            pay = (const uint8_t *)fallback;
            plen = strlen(fallback);
        }
        size_t total = 8 + plen;
        if (total > l4_cap) return 0;
        memset(l4_buf, 0, total);
        l4_buf[0] = spec->icmp_type;
        l4_buf[1] = spec->icmp_code;
        wr_u16_be(l4_buf, 4, spec->icmp_id ? spec->icmp_id : 0x1042U);
        wr_u16_be(l4_buf, 6, spec->icmp_seq ? spec->icmp_seq : 1U);
        memcpy(l4_buf + 8, pay, plen);
        wr_u16_be(l4_buf, 2, np_icmp_checksum(l4_buf, total));
        return total;
    }

    uint8_t app_buf[2048];
    size_t app_len = 0;
    if (strcmp(p_up, "DNS") == 0) {
        app_len = encode_dns_wire(spec, app_buf, sizeof(app_buf));
    } else if (spec->payload && spec->payload_len > 0) {
        app_len = spec->payload_len < sizeof(app_buf) ? spec->payload_len : sizeof(app_buf);
        memcpy(app_buf, spec->payload, app_len);
    } else if (strcmp(p_up, "HTTP") == 0) {
        const char *def_http = "GET /api/status HTTP/1.1\r\nHost: server.netpulse.local\r\n\r\n";
        app_len = strlen(def_http);
        memcpy(app_buf, def_http, app_len);
    }

    if (strcmp(p_up, "UDP") == 0 || strcmp(p_up, "DNS") == 0) {
        *out_l4_proto = 17;
        size_t total = 8 + app_len;
        if (total > l4_cap) return 0;
        memset(l4_buf, 0, total);
        wr_u16_be(l4_buf, 0, spec->src_port ? spec->src_port : 51420U);
        wr_u16_be(l4_buf, 2, spec->dst_port ? spec->dst_port : (strcmp(p_up, "DNS") == 0 ? 53U : 9000U));
        wr_u16_be(l4_buf, 4, (uint16_t)total);
        if (app_len > 0) memcpy(l4_buf + 8, app_buf, app_len);
        wr_u16_be(l4_buf, 6, np_ipv4_pseudo_checksum(spec->src_ip, spec->dst_ip, 17, l4_buf, total, 6));
        return total;
    }

    /* TCP / HTTP */
    *out_l4_proto = 6;
    size_t tcp_hdr = spec->include_mss ? 24U : 20U;
    size_t total = tcp_hdr + app_len;
    if (total > l4_cap) return 0;
    memset(l4_buf, 0, total);
    wr_u16_be(l4_buf, 0, spec->src_port ? spec->src_port : 54321U);
    wr_u16_be(l4_buf, 2, spec->dst_port ? spec->dst_port : (strcmp(p_up, "HTTP") == 0 ? 80U : 443U));
    wr_u32_be(l4_buf, 4, spec->seq);
    wr_u32_be(l4_buf, 8, spec->ack);
    l4_buf[12] = (uint8_t)(((tcp_hdr / 4U) << 4) & 0xF0U);
    l4_buf[13] = spec->tcp_flags;
    wr_u16_be(l4_buf, 14, spec->window_size ? spec->window_size : 64240U);
    if (spec->include_mss) {
        l4_buf[20] = 2;
        l4_buf[21] = 4;
        wr_u16_be(l4_buf, 22, spec->mss ? spec->mss : 1460U);
    }
    if (app_len > 0) memcpy(l4_buf + tcp_hdr, app_buf, app_len);
    wr_u16_be(l4_buf, 16, np_ipv4_pseudo_checksum(spec->src_ip, spec->dst_ip, 6, l4_buf, total, 16));
    return total;
}

/* Merakit frame Ethernet+IP+L4+Payload utuh dari np_build_spec_t (termasuk kalkulasi semua checksum) */
size_t np_build_packet(const np_build_spec_t *spec, uint8_t *out_buf, size_t out_cap) {
    if (!spec || !out_buf) return 0;
    char p_up[16] = "";
    for (size_t i = 0; i < 15 && spec->protocol[i]; i++) {
        p_up[i] = (char)toupper((unsigned char)spec->protocol[i]);
        p_up[i + 1] = '\0';
    }

    if (strcmp(p_up, "ARP") == 0) {
        if (out_cap < 42) return 0;
        memset(out_buf, 0, 42);
        memcpy(out_buf, spec->dst_mac, 6);
        memcpy(out_buf + 6, spec->src_mac, 6);
        wr_u16_be(out_buf, 12, 0x0806U);
        wr_u16_be(out_buf, 14, 1);
        wr_u16_be(out_buf, 16, 0x0800U);
        out_buf[18] = 6;
        out_buf[19] = 4;
        wr_u16_be(out_buf, 20, spec->arp_op ? spec->arp_op : 1);
        memcpy(out_buf + 22, spec->src_mac, 6);
        memcpy(out_buf + 28, spec->src_ip, 4);
        memcpy(out_buf + 32, spec->target_mac, 6);
        memcpy(out_buf + 38, spec->dst_ip, 4);
        return 42;
    }

    uint8_t l4_buf[4096];
    uint8_t l4_proto = 6;
    size_t l4_len = build_l4_segment(spec, l4_buf, sizeof(l4_buf), &l4_proto);
    size_t total = 14U + 20U + l4_len;
    if (l4_len == 0 || total > out_cap) return 0;

    memset(out_buf, 0, total);
    memcpy(out_buf, spec->dst_mac, 6);
    memcpy(out_buf + 6, spec->src_mac, 6);
    wr_u16_be(out_buf, 12, 0x0800U);
    out_buf[14] = 0x45U;
    out_buf[15] = 0x00U;
    wr_u16_be(out_buf, 16, (uint16_t)(20U + l4_len));
    wr_u16_be(out_buf, 18, spec->ip_id ? spec->ip_id : 0x3b91U);
    wr_u16_be(out_buf, 20, spec->dont_fragment ? 0x4000U : 0x0000U);
    out_buf[22] = spec->ttl ? spec->ttl : 64;
    out_buf[23] = l4_proto;
    memcpy(out_buf + 26, spec->src_ip, 4);
    memcpy(out_buf + 30, spec->dst_ip, 4);
    memcpy(out_buf + 34, l4_buf, l4_len);
    wr_u16_be(out_buf, 24, np_ipv4_checksum(out_buf + 14, 20));
    return total;
}

/* Memecah payload IPv4 menjadi beberapa frame fragmen bila ukuran melebihi batas MTU yang ditentukan */
int np_build_fragmented_ipv4(
    const np_build_spec_t *spec,
    uint16_t mtu,
    uint8_t *out_frames_flat,
    size_t per_frame_cap,
    size_t *out_frame_lens,
    int max_frags
) {
    if (!spec || !out_frames_flat || !out_frame_lens || max_frags <= 0) return 0;
    if (mtu < 68) mtu = 68;
    if (strcmp(spec->protocol, "ARP") == 0) {
        size_t len = np_build_packet(spec, out_frames_flat, per_frame_cap);
        if (len == 0) return 0;
        out_frame_lens[0] = len;
        return 1;
    }

    uint8_t l4_buf[4096];
    uint8_t l4_proto = 6;
    size_t l4_len = build_l4_segment(spec, l4_buf, sizeof(l4_buf), &l4_proto);
    if (l4_len == 0) return 0;

    if (l4_len <= (size_t)(mtu - 20U) || spec->dont_fragment) {
        size_t len = np_build_packet(spec, out_frames_flat, per_frame_cap);
        if (len == 0) return 0;
        out_frame_lens[0] = len;
        return 1;
    }

    size_t max_data = ((size_t)(mtu - 20U) / 8U) * 8U;
    if (max_data < 8) max_data = 8;

    int count = 0;
    uint16_t ip_id = spec->ip_id ? spec->ip_id : 0x55aaU;
    for (size_t off = 0; off < l4_len && count < max_frags; off += max_data) {
        size_t slice_end = off + max_data;
        if (slice_end > l4_len) slice_end = l4_len;
        size_t slice_len = slice_end - off;
        size_t frame_len = 14U + 20U + slice_len;
        if (frame_len > per_frame_cap) break;

        uint8_t *f = out_frames_flat + (size_t)count * per_frame_cap;
        memset(f, 0, frame_len);
        memcpy(f, spec->dst_mac, 6);
        memcpy(f + 6, spec->src_mac, 6);
        wr_u16_be(f, 12, 0x0800U);
        f[14] = 0x45U;
        wr_u16_be(f, 16, (uint16_t)(20U + slice_len));
        wr_u16_be(f, 18, ip_id);
        uint16_t mf = (slice_end < l4_len) ? 0x2000U : 0x0000U;
        wr_u16_be(f, 20, mf | (uint16_t)((off / 8U) & 0x1FFFU));
        f[22] = spec->ttl ? spec->ttl : 64;
        f[23] = l4_proto;
        memcpy(f + 26, spec->src_ip, 4);
        memcpy(f + 30, spec->dst_ip, 4);
        memcpy(f + 34, l4_buf + off, slice_len);
        wr_u16_be(f, 24, np_ipv4_checksum(f + 14, 20));

        out_frame_lens[count] = frame_len;
        count++;
    }
    return count;
}
