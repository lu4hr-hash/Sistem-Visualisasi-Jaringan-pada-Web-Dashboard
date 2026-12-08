/**
 * packet_bridge.hpp
 * Lapisan pembungkus C++17 (RAII & STL) yang menjembatani hasil diseksi struct C11
 * (np_dissect_result_t / pcap_io.c) menuju objek C++ dan serialisasi JSON ke UI web.
 */
#pragma once

#include "../core_c/netpulse_c.h"
#include <cstdint>
#include <string>
#include <vector>

namespace netpulse {

/* Menyimpan hasil pembedahan C11 beserta salinan byte mentah frame */
struct DissectedPacket {
    np_dissect_result_t c_res;
    std::vector<uint8_t> raw_bytes;

    static DissectedPacket fromBytes(
        const std::vector<uint8_t> &bytes,
        uint32_t linkType = 1,
        uint32_t number = 1,
        double timestampSec = 0.0,
        double timeDelta = 0.0,
        uint32_t origLen = 0
    );

    std::string toJson(bool includeHex = true) const;
};

/* Ringkasan perubahan byte antar dua hop router berturut-turut */
struct HopDiff {
    std::vector<uint32_t> changedOffsets;
    std::string summary;
};

HopDiff computeByteDiff(const std::vector<uint8_t> &prevBytes, const std::vector<uint8_t> &curBytes);

bool parseCaptureBytes(
    const uint8_t *buf,
    size_t len,
    std::vector<DissectedPacket> &outPackets,
    std::string &outFormat,
    std::string &outError
);

std::vector<uint8_t> exportPacketsToPcap(const std::vector<DissectedPacket> &packets);

} // namespace netpulse
