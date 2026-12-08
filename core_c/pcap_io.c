/**
 * pcap_io.c
 * Parser & Exporter format tangkapan biner libpcap (.pcap, microsecond/nanosecond,
 * Little/Big-Endian) serta pcap-ng (.pcapng: blok SHB, IDB, EPB, SPB, OPB).
 */
#include "netpulse_c.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

/* Membaca integer 16-bit & 32-bit secara aman sesuai flag endianness (le = 1 Little-Endian). */
static uint16_t rd16(const uint8_t *b, size_t off, int le) {
    if (le) return (uint16_t)b[off] | (uint16_t)((uint16_t)b[off + 1] << 8);
    return (uint16_t)((uint16_t)b[off] << 8) | (uint16_t)b[off + 1];
}

static uint32_t rd32(const uint8_t *b, size_t off, int le) {
    if (le) {
        return (uint32_t)b[off] | ((uint32_t)b[off + 1] << 8) |
               ((uint32_t)b[off + 2] << 16) | ((uint32_t)b[off + 3] << 24);
    }
    return ((uint32_t)b[off] << 24) | ((uint32_t)b[off + 1] << 16) |
           ((uint32_t)b[off + 2] << 8) | (uint32_t)b[off + 3];
}

static void wr32_le(uint8_t *b, size_t off, uint32_t v) {
    b[off] = (uint8_t)(v & 0xFFU);
    b[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
    b[off + 2] = (uint8_t)((v >> 16) & 0xFFU);
    b[off + 3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr16_le(uint8_t *b, size_t off, uint16_t v) {
    b[off] = (uint8_t)(v & 0xFFU);
    b[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
}

/* Memparsing format .pcap klasik setelah memvalidasi 24-byte Global Header. */
static int parse_classic_pcap(
    const uint8_t *buf,
    size_t len,
    uint32_t magic_be,
    np_pcap_frame_cb cb,
    void *user_data,
    char *format_out,
    size_t format_cap
) {
    int le = (magic_be == 0xD4C3B2A1U || magic_be == 0x4D3CB2A1U);
    int is_ns = (magic_be == 0x4D3CB2A1U || magic_be == 0xA1B23C4DU);
    uint32_t link_type = rd32(buf, 20, le) & 0x0FFFFFFFU;

    if (format_out && format_cap > 0) {
        snprintf(format_out, format_cap, "PCAP (%s, %s)", le ? "Little-Endian" : "Big-Endian", is_ns ? "ns" : "us");
    }

    size_t off = 24;
    int has_first = 0;
    double first_ts = 0.0, prev_ts = 0.0;
    uint32_t num = 1;

    while (off + 16 <= len) {
        uint32_t ts_sec = rd32(buf, off, le);
        uint32_t ts_sub = rd32(buf, off + 4, le);
        uint32_t incl_len = rd32(buf, off + 8, le);
        uint32_t orig_len = rd32(buf, off + 12, le);
        off += 16;

        if (incl_len > 262144U || off + incl_len > len) break;

        double raw_ts = (double)ts_sec + ((double)ts_sub / (is_ns ? 1e9 : 1e6));
        if (!has_first) {
            first_ts = raw_ts;
            prev_ts = 0.0;
            has_first = 1;
        }
        double rel_ts = raw_ts - first_ts;
        double delta = rel_ts > prev_ts ? (rel_ts - prev_ts) : 0.0;
        prev_ts = rel_ts;

        if (cb) {
            cb(user_data, num, rel_ts, delta, orig_len, link_type, buf + off, incl_len);
        }
        num++;
        off += incl_len;
    }
    return (int)(num - 1);
}

typedef struct {
    uint32_t link_type;
    uint32_t snap_len;
    double ts_unit;
} ng_iface_t;

/* Memparsing format .pcapng modern berbasis blok (Section, Interface, & Packet Blocks). */
static int parse_pcapng(
    const uint8_t *buf,
    size_t len,
    np_pcap_frame_cb cb,
    void *user_data,
    char *format_out,
    size_t format_cap
) {
    ng_iface_t ifaces[32];
    size_t iface_cnt = 0;
    int le = 1;
    size_t off = 0;
    int has_first = 0;
    double first_ts = 0.0, prev_ts = 0.0;
    uint32_t num = 1;

    while (off + 12 <= len) {
        uint32_t btype_le = rd32(buf, off, 1);
        if (btype_le == 0x0A0D0D0AU && off + 28 <= len) {
            uint32_t bom_le = rd32(buf, off + 8, 1);
            uint32_t bom_be = rd32(buf, off + 8, 0);
            if (bom_le == 0x1A2B3C4DU) le = 1;
            else if (bom_be == 0x1A2B3C4DU) le = 0;
            iface_cnt = 0;
        }

        uint32_t btype = rd32(buf, off, le);
        uint32_t blen = rd32(buf, off + 4, le);
        if (blen < 12 || off + blen > len) break;

        if (btype == 0x00000001U && blen >= 20 && iface_cnt < 32) {
            ng_iface_t *ifc = &ifaces[iface_cnt++];
            ifc->link_type = rd16(buf, off + 8, le);
            ifc->snap_len = rd32(buf, off + 12, le);
            ifc->ts_unit = 1e-6;

            size_t opt = off + 16;
            size_t opt_end = off + blen - 4;
            while (opt + 4 <= opt_end) {
                uint16_t oc = rd16(buf, opt, le);
                uint16_t ol = rd16(buf, opt + 2, le);
                opt += 4;
                if (oc == 0) break;
                if (oc == 9 && ol >= 1 && opt < opt_end) {
                    uint8_t v = buf[opt];
                    ifc->ts_unit = (v & 0x80U) ? pow(2.0, -(double)(v & 0x7FU)) : pow(10.0, -(double)v);
                }
                opt += ((size_t)ol + 3U) & ~3U;
            }
        } else if (btype == 0x00000006U && blen >= 32) {
            uint32_t iid = rd32(buf, off + 8, le);
            uint32_t ts_hi = rd32(buf, off + 12, le);
            uint32_t ts_lo = rd32(buf, off + 16, le);
            uint32_t cap_len = rd32(buf, off + 20, le);
            uint32_t orig_len = rd32(buf, off + 24, le);
            size_t dstart = off + 28;
            if (dstart + cap_len <= off + blen - 4) {
                uint32_t lt = iid < iface_cnt ? ifaces[iid].link_type : 1;
                double unit = iid < iface_cnt ? ifaces[iid].ts_unit : 1e-6;
                double ticks = ((double)ts_hi * 4294967296.0) + (double)ts_lo;
                double raw_ts = ticks * unit;
                if (!has_first) {
                    first_ts = raw_ts;
                    prev_ts = 0.0;
                    has_first = 1;
                }
                double rel_ts = raw_ts > first_ts ? (raw_ts - first_ts) : 0.0;
                double delta = rel_ts > prev_ts ? (rel_ts - prev_ts) : 0.0;
                prev_ts = rel_ts;
                if (cb) cb(user_data, num, rel_ts, delta, orig_len, lt, buf + dstart, cap_len);
                num++;
            }
        } else if (btype == 0x00000003U && blen >= 16) {
            uint32_t orig_len = rd32(buf, off + 8, le);
            uint32_t lt = iface_cnt > 0 ? ifaces[0].link_type : 1;
            uint32_t snap = iface_cnt > 0 && ifaces[0].snap_len ? ifaces[0].snap_len : orig_len;
            uint32_t cap_len = orig_len < snap ? orig_len : snap;
            if (cap_len > blen - 16U) cap_len = blen - 16U;
            double delta = has_first ? 0.001 : 0.0;
            double rel_ts = has_first ? (prev_ts + delta) : 0.0;
            has_first = 1;
            prev_ts = rel_ts;
            if (cb) cb(user_data, num, rel_ts, delta, orig_len, lt, buf + off + 12, cap_len);
            num++;
        } else if (btype == 0x00000002U && blen >= 32) {
            uint16_t iid = rd16(buf, off + 8, le);
            uint32_t ts_hi = rd32(buf, off + 12, le);
            uint32_t ts_lo = rd32(buf, off + 16, le);
            uint32_t cap_len = rd32(buf, off + 20, le);
            uint32_t orig_len = rd32(buf, off + 24, le);
            size_t dstart = off + 28;
            if (dstart + cap_len <= off + blen - 4) {
                uint32_t lt = iid < iface_cnt ? ifaces[iid].link_type : 1;
                double unit = iid < iface_cnt ? ifaces[iid].ts_unit : 1e-6;
                double raw_ts = (((double)ts_hi * 4294967296.0) + (double)ts_lo) * unit;
                if (!has_first) {
                    first_ts = raw_ts;
                    prev_ts = 0.0;
                    has_first = 1;
                }
                double rel_ts = raw_ts > first_ts ? (raw_ts - first_ts) : 0.0;
                double delta = rel_ts > prev_ts ? (rel_ts - prev_ts) : 0.0;
                prev_ts = rel_ts;
                if (cb) cb(user_data, num, rel_ts, delta, orig_len, lt, buf + dstart, cap_len);
                num++;
            }
        }
        off += blen;
    }

    if (format_out && format_cap > 0) {
        snprintf(format_out, format_cap, "PCAPNG (%s, %zu iface)", le ? "Little-Endian" : "Big-Endian", iface_cnt);
    }
    return (int)(num - 1);
}

/* Entry point parsing buffer capture dengan deteksi otomatis magic number .pcap / .pcapng. */
int np_parse_capture_buffer(
    const uint8_t *buf,
    size_t buf_len,
    np_pcap_frame_cb cb,
    void *user_data,
    char *format_out,
    size_t format_cap,
    char *err_out,
    size_t err_cap
) {
    if (!buf || buf_len < 24) {
        if (err_out && err_cap) snprintf(err_out, err_cap, "File capture terlalu kecil (%zu byte).", buf_len);
        return -1;
    }
    uint32_t magic_be = rd32(buf, 0, 0);
    if (magic_be == 0x0A0D0D0AU) {
        return parse_pcapng(buf, buf_len, cb, user_data, format_out, format_cap);
    }
    if (magic_be == 0xA1B2C3D4U || magic_be == 0xD4C3B2A1U ||
        magic_be == 0xA1B23C4DU || magic_be == 0x4D3CB2A1U) {
        return parse_classic_pcap(buf, buf_len, magic_be, cb, user_data, format_out, format_cap);
    }
    if (err_out && err_cap) {
        snprintf(err_out, err_cap, "Magic header tidak valid: 0x%08x", magic_be);
    }
    return -1;
}

/* Menulis 24-byte Global Header PCAP standar Little-Endian (kompatibel Wireshark). */
size_t np_write_pcap_header(uint8_t *out, uint32_t link_type) {
    if (!out) return 0;
    wr32_le(out, 0, 0xA1B2C3D4U);
    wr16_le(out, 4, 2);
    wr16_le(out, 6, 4);
    wr32_le(out, 8, 0);
    wr32_le(out, 12, 0);
    wr32_le(out, 16, 65535U);
    wr32_le(out, 20, link_type);
    return 24;
}

size_t np_write_pcap_record(
    uint8_t *out,
    double timestamp_sec,
    uint32_t orig_len,
    const uint8_t *data,
    uint32_t cap_len
) {
    if (!out || !data) return 0;
    double sec_part = floor(timestamp_sec >= 0.0 ? timestamp_sec : 0.0);
    double frac = (timestamp_sec >= 0.0 ? timestamp_sec : 0.0) - sec_part;
    uint32_t ts_sec = (uint32_t)sec_part;
    uint32_t ts_usec = (uint32_t)(frac * 1000000.0);
    wr32_le(out, 0, ts_sec);
    wr32_le(out, 4, ts_usec);
    wr32_le(out, 8, cap_len);
    wr32_le(out, 12, orig_len ? orig_len : cap_len);
    memcpy(out + 16, data, cap_len);
    return 16U + (size_t)cap_len;
}
