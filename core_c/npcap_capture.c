/**
 * npcap_capture.c
 * Jembatan dinamis ke pustaka Npcap Windows (wpcap.dll) menggunakan LoadLibraryA.
 * Pendekatan runtime dynamic loading ini memungkinkan netpulse.exe tetap bisa berjalan
 * dalam mode simulasi & analisis PCAP meskipun Npcap tidak terpasang di mesin pengguna.
 */
#include "netpulse_c.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Definisi struct ABI Windows x64 milik Npcap/libpcap agar kompatibel tanpa header SDK eksternal */
typedef struct np_wpcap_if {
    struct np_wpcap_if *next;
    char *name;
    char *description;
    void *addresses;
    unsigned int flags;
} np_wpcap_if_t;

typedef struct {
    int32_t tv_sec;
    int32_t tv_usec;
    uint32_t caplen;
    uint32_t len;
} np_wpcap_pkthdr_t;

typedef struct {
    unsigned int bf_len;
    void *bf_insns;
} np_bpf_program_t;

typedef int (*fn_pcap_findalldevs)(np_wpcap_if_t **alldevsp, char *errbuf);
typedef void (*fn_pcap_freealldevs)(np_wpcap_if_t *alldevs);
typedef void *(*fn_pcap_open_live)(const char *device, int snaplen, int promisc, int to_ms, char *errbuf);
typedef int (*fn_pcap_compile)(void *p, np_bpf_program_t *fp, const char *str, int optimize, uint32_t netmask);
typedef int (*fn_pcap_setfilter)(void *p, np_bpf_program_t *fp);
typedef void (*fn_pcap_freecode)(np_bpf_program_t *fp);
typedef int (*fn_pcap_next_ex)(void *p, np_wpcap_pkthdr_t **pkt_hdr, const uint8_t **pkt_data);
typedef void (*fn_pcap_close)(void *p);
typedef int (*fn_pcap_datalink)(void *p);
typedef char *(*fn_pcap_geterr)(void *p);

static HMODULE g_wpcap_mod = NULL;
static fn_pcap_findalldevs p_findalldevs = NULL;
static fn_pcap_freealldevs p_freealldevs = NULL;
static fn_pcap_open_live p_open_live = NULL;
static fn_pcap_compile p_compile = NULL;
static fn_pcap_setfilter p_setfilter = NULL;
static fn_pcap_freecode p_freecode = NULL;
static fn_pcap_next_ex p_next_ex = NULL;
static fn_pcap_close p_close = NULL;
static fn_pcap_datalink p_datalink = NULL;
static fn_pcap_geterr p_geterr = NULL;

/* Memuat wpcap.dll dan memetakan seluruh pointer fungsi Npcap satu kali (idempoten). */
static int load_wpcap(void) {
    if (g_wpcap_mod && p_findalldevs && p_open_live && p_next_ex) return 1;

    SetDllDirectoryA("C:\\Windows\\System32\\Npcap");
    g_wpcap_mod = LoadLibraryA("C:\\Windows\\System32\\Npcap\\wpcap.dll");
    if (!g_wpcap_mod) {
        g_wpcap_mod = LoadLibraryA("wpcap.dll");
    }
    if (!g_wpcap_mod) return 0;

    p_findalldevs = (fn_pcap_findalldevs)(void *)GetProcAddress(g_wpcap_mod, "pcap_findalldevs");
    p_freealldevs = (fn_pcap_freealldevs)(void *)GetProcAddress(g_wpcap_mod, "pcap_freealldevs");
    p_open_live   = (fn_pcap_open_live)(void *)GetProcAddress(g_wpcap_mod, "pcap_open_live");
    p_compile     = (fn_pcap_compile)(void *)GetProcAddress(g_wpcap_mod, "pcap_compile");
    p_setfilter   = (fn_pcap_setfilter)(void *)GetProcAddress(g_wpcap_mod, "pcap_setfilter");
    p_freecode    = (fn_pcap_freecode)(void *)GetProcAddress(g_wpcap_mod, "pcap_freecode");
    p_next_ex     = (fn_pcap_next_ex)(void *)GetProcAddress(g_wpcap_mod, "pcap_next_ex");
    p_close       = (fn_pcap_close)(void *)GetProcAddress(g_wpcap_mod, "pcap_close");
    p_datalink    = (fn_pcap_datalink)(void *)GetProcAddress(g_wpcap_mod, "pcap_datalink");
    p_geterr      = (fn_pcap_geterr)(void *)GetProcAddress(g_wpcap_mod, "pcap_geterr");

    return (p_findalldevs && p_freealldevs && p_open_live && p_next_ex && p_close) ? 1 : 0;
}

struct np_live_capture {
    void *pcap_handle;
    uint32_t link_type;
    double first_ts;
    int has_first;
};

int np_is_npcap_available(void) {
    return load_wpcap();
}

/* Mengambil daftar adapter jaringan yang dikenali driver Npcap. */
int np_list_interfaces(np_iface_info_t *out_ifaces, int max_ifaces, char *err_buf, size_t err_sz) {
    if (!out_ifaces || max_ifaces <= 0) return 0;
    if (!load_wpcap()) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "Npcap wpcap.dll tidak dapat dimuat.");
        return -1;
    }

    char pcap_err[512] = "";
    np_wpcap_if_t *alldevs = NULL;
    if (p_findalldevs(&alldevs, pcap_err) != 0) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "%s", pcap_err[0] ? pcap_err : "pcap_findalldevs gagal");
        return -1;
    }

    int cnt = 0;
    for (np_wpcap_if_t *d = alldevs; d != NULL && cnt < max_ifaces; d = d->next) {
        out_ifaces[cnt].index = cnt + 1;
        snprintf(out_ifaces[cnt].name, sizeof(out_ifaces[cnt].name), "%s", d->name ? d->name : "");
        snprintf(out_ifaces[cnt].description, sizeof(out_ifaces[cnt].description), "%s",
                 (d->description && d->description[0]) ? d->description : (d->name ? d->name : "Unknown"));
        cnt++;
    }
    p_freealldevs(alldevs);
    return cnt;
}

/* Membuka interface dalam mode promiscuous serta mengompilasi filter BPF opsional. */
np_live_capture_t *np_capture_open(const char *dev_name, const char *bpf_filter, char *err_buf, size_t err_sz) {
    if (!dev_name || !dev_name[0]) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "Nama interface kosong.");
        return NULL;
    }
    if (!load_wpcap()) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "Npcap wpcap.dll tidak tersedia.");
        return NULL;
    }

    char pcap_err[512] = "";
    void *handle = p_open_live(dev_name, 65535, 1, 100, pcap_err);
    if (!handle) {
        if (err_buf && err_sz) snprintf(err_buf, err_sz, "%s", pcap_err[0] ? pcap_err : "pcap_open_live gagal");
        return NULL;
    }

    if (bpf_filter && bpf_filter[0] && p_compile && p_setfilter) {
        np_bpf_program_t fp;
        memset(&fp, 0, sizeof(fp));
        if (p_compile(handle, &fp, bpf_filter, 1, 0xFFFFFFFFU) < 0) {
            const char *e = p_geterr ? p_geterr(handle) : "BPF filter tidak valid";
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "BPF error: %s", e ? e : "invalid");
            p_close(handle);
            return NULL;
        }
        if (p_setfilter(handle, &fp) < 0) {
            const char *e = p_geterr ? p_geterr(handle) : "pcap_setfilter gagal";
            if (err_buf && err_sz) snprintf(err_buf, err_sz, "SetFilter error: %s", e ? e : "failed");
            if (p_freecode) p_freecode(&fp);
            p_close(handle);
            return NULL;
        }
        if (p_freecode) p_freecode(&fp);
    }

    np_live_capture_t *cap = (np_live_capture_t *)calloc(1, sizeof(np_live_capture_t));
    if (!cap) {
        p_close(handle);
        return NULL;
    }
    cap->pcap_handle = handle;
    cap->link_type = p_datalink ? (uint32_t)p_datalink(handle) : 1U;
    return cap;
}

/* Mengambil 1 paket berikutnya (non-blocking berbatas timeout 100ms) dari handle Npcap. */
int np_capture_next(
    np_live_capture_t *cap,
    const uint8_t **data_out,
    uint32_t *cap_len_out,
    uint32_t *orig_len_out,
    double *ts_out,
    uint32_t *link_type_out
) {
    if (!cap || !cap->pcap_handle) return -1;
    np_wpcap_pkthdr_t *hdr = NULL;
    const uint8_t *pkt = NULL;
    int rc = p_next_ex(cap->pcap_handle, &hdr, &pkt);
    if (rc <= 0 || !hdr || !pkt) return rc <= 0 ? rc : -1; /* 0 = timeout, -1 = error, -2 = EOF */

    double raw_ts = (double)hdr->tv_sec + ((double)hdr->tv_usec / 1000000.0);
    if (!cap->has_first) {
        cap->first_ts = raw_ts;
        cap->has_first = 1;
    }
    if (data_out) *data_out = pkt;
    if (cap_len_out) *cap_len_out = hdr->caplen;
    if (orig_len_out) *orig_len_out = hdr->len;
    if (ts_out) *ts_out = raw_ts >= cap->first_ts ? (raw_ts - cap->first_ts) : 0.0;
    if (link_type_out) *link_type_out = cap->link_type;
    return 1;
}

void np_capture_close(np_live_capture_t *cap) {
    if (!cap) return;
    if (cap->pcap_handle && p_close) {
        p_close(cap->pcap_handle);
    }
    free(cap);
}
