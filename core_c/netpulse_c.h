/**
 * netpulse_c.h
 * Deklarasi antarmuka (API) inti C11 untuk NetPulse Studio 2.0.
 * Mencakup struktur hasil diseksi paket L2-L7, spesifikasi pembangkitan paket,
 * fungsi perhitungan checksum RFC 1071, parser/exporter PCAP & PCAPNG,
 * serta wrapper penangkapan paket langsung (Live Capture) via Windows Npcap.
 */
#ifndef NETPULSE_C_H
#define NETPULSE_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Batas maksimum elemen statis pada satu struktur hasil bedah paket */
#define NP_MAX_LAYERS 8
#define NP_MAX_FIELDS 64
#define NP_MAX_IFACES 32
#define NP_MAX_BYTE_MAP 2048

/* Status validasi field atau checksum protokol */
typedef enum {
    NP_STATUS_NORMAL = 0,
    NP_STATUS_VALID = 1,
    NP_STATUS_INVALID = 2,
    NP_STATUS_WARN = 3
} np_status_t;

/* Metadata satu lapisan protokol (Ethernet, IPv4, TCP, HTTP, dll.) */
typedef struct {
    uint8_t osi_layer;
    char id[16];
    char name[64];
    char summary[192];
    char schema[16];
    uint32_t byte_start;
    uint32_t byte_end;
} np_layer_info_t;

/* Metadata satu field header beserta rentang byte & bit-offset untuk diagram RFC */
typedef struct {
    int32_t layer_idx;
    char id[32];
    char name[48];
    char short_name[24];
    char display[160];
    char description[192];
    uint32_t byte_start;
    uint32_t byte_end;
    uint32_t bit_offset;
    uint32_t bit_length;
    uint8_t status;
} np_field_info_t;

/* Struktur lengkap hasil pembedahan (dissection) satu frame biner */
typedef struct {
    uint32_t number;
    double timestamp_sec;
    double time_delta;
    uint32_t orig_len;
    uint32_t cap_len;
    uint32_t link_type;

    char src_mac[18];
    char dst_mac[18];
    char src_ip[48];
    char dst_ip[48];
    int32_t src_port;
    int32_t dst_port;
    int32_t ttl;
    uint8_t ip_proto;
    uint8_t tcp_flags;
    uint8_t has_tcp_flags;
    uint16_t ip_id;
    uint16_t frag_offset;
    uint8_t mf_flag;
    uint8_t df_flag;
    uint8_t checksum_status;

    char protocol[16];
    char summary[256];

    uint32_t layer_count;
    np_layer_info_t layers[NP_MAX_LAYERS];

    uint32_t field_count;
    np_field_info_t fields[NP_MAX_FIELDS];

    uint8_t byte_layer_map[NP_MAX_BYTE_MAP];
} np_dissect_result_t;

/* Parameter masukan untuk merakit (encode) frame biner protokol dari nol */
typedef struct {
    char protocol[16];
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t target_mac[6];
    uint8_t src_ip[4];
    uint8_t dst_ip[4];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ttl;
    uint32_t seq;
    uint32_t ack;
    uint8_t tcp_flags;
    uint16_t window_size;
    uint8_t include_mss;
    uint16_t mss;
    uint16_t ip_id;
    uint8_t dont_fragment;
    uint16_t arp_op;
    uint8_t icmp_type;
    uint8_t icmp_code;
    uint16_t icmp_id;
    uint16_t icmp_seq;
    const uint8_t *payload;
    uint32_t payload_len;
    char dns_domain[128];
    uint16_t dns_tx_id;
    uint8_t dns_is_response;
    uint8_t dns_answer_ip[4];
} np_build_spec_t;

typedef struct {
    int index;
    char name[256];
    char description[256];
} np_iface_info_t;

typedef struct np_live_capture np_live_capture_t;

typedef void (*np_pcap_frame_cb)(
    void *user_data,
    uint32_t number,
    double timestamp_sec,
    double time_delta,
    uint32_t orig_len,
    uint32_t link_type,
    const uint8_t *bytes,
    uint32_t cap_len
);

/* Checksum & Router Forwarding (checksum.c) */
uint16_t np_ones_complement_sum(const uint8_t *data, size_t len, uint32_t initial_sum);
uint16_t np_ipv4_checksum(const uint8_t *ip_hdr, size_t ihl_bytes);
uint16_t np_icmp_checksum(const uint8_t *icmp_msg, size_t len);
uint16_t np_ipv4_pseudo_checksum(
    const uint8_t src_ip[4],
    const uint8_t dst_ip[4],
    uint8_t proto,
    const uint8_t *segment,
    size_t seg_len,
    size_t cs_offset
);
int np_forward_router_hop(
    uint8_t *frame,
    size_t frame_len,
    const uint8_t new_src_mac[6],
    const uint8_t new_dst_mac[6]
);

/* Formatters & Parsers (packet_codec.c) */
void np_format_mac(const uint8_t mac[6], char out[18]);
void np_format_ipv4(const uint8_t ip[4], char out[48]);
void np_format_ipv6(const uint8_t ip[16], char out[48]);
int np_parse_mac(const char *str, uint8_t out[6]);
int np_parse_ipv4(const char *str, uint8_t out[4]);

/* Dissector & Builder (packet_codec.c) */
void np_dissect_frame(
    const uint8_t *bytes,
    size_t len,
    uint32_t link_type,
    uint32_t number,
    double timestamp_sec,
    double time_delta,
    uint32_t orig_len,
    np_dissect_result_t *out
);

size_t np_build_packet(
    const np_build_spec_t *spec,
    uint8_t *out_buf,
    size_t out_cap
);

int np_build_fragmented_ipv4(
    const np_build_spec_t *spec,
    uint16_t mtu,
    uint8_t *out_frames_flat,
    size_t per_frame_cap,
    size_t *out_frame_lens,
    int max_frags
);

/* PCAP / PCAPNG I/O (pcap_io.c) */
int np_parse_capture_buffer(
    const uint8_t *buf,
    size_t buf_len,
    np_pcap_frame_cb cb,
    void *user_data,
    char *format_out,
    size_t format_cap,
    char *err_out,
    size_t err_cap
);

size_t np_write_pcap_header(uint8_t *out, uint32_t link_type);
size_t np_write_pcap_record(
    uint8_t *out,
    double timestamp_sec,
    uint32_t orig_len,
    const uint8_t *data,
    uint32_t cap_len
);

/* Native Npcap Capture (npcap_capture.c) */
int np_is_npcap_available(void);
int np_list_interfaces(np_iface_info_t *out_ifaces, int max_ifaces, char *err_buf, size_t err_sz);
np_live_capture_t *np_capture_open(const char *dev_name, const char *bpf_filter, char *err_buf, size_t err_sz);
int np_capture_next(
    np_live_capture_t *cap,
    const uint8_t **data_out,
    uint32_t *cap_len_out,
    uint32_t *orig_len_out,
    double *ts_out,
    uint32_t *link_type_out
);
void np_capture_close(np_live_capture_t *cap);

#ifdef __cplusplus
}
#endif

#endif /* NETPULSE_C_H */
