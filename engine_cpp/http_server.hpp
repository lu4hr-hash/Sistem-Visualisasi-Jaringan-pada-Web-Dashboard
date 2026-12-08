/**
 * http_server.hpp
 * Deklarasi server HTTP/1.1 multithreaded berbasis Winsock2 untuk menyajikan UI web
 * dan API JSON/biner lokal serta mengelola sesi thread background Live Capture Npcap.
 */
#pragma once

#include "simulator.hpp"
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace netpulse {

/* HTTP Server lokal + pengelola worker thread capture Npcap */
class HttpServer {
public:
    HttpServer(std::string rootDir, int port);
    ~HttpServer();

    bool start(bool openBrowser = false);
    void stop();

private:
    std::string m_rootDir;
    int m_port;
    std::atomic<bool> m_running{false};
    uintptr_t m_listenSock = static_cast<uintptr_t>(-1);

    /* State sesi Live Npcap Capture yang dibagi lintas thread secara aman (mutex + atomic) */
    std::mutex m_capMutex;
    std::thread m_capThread;
    std::atomic<bool> m_capRunning{false};
    std::string m_capError;
    std::string m_capIfaceLabel;
    std::vector<DissectedPacket> m_livePackets;

    void handleClient(uintptr_t clientSock);
    void startCaptureSession(const std::string &ifaceParam, const std::string &bpfFilter, int durationSec, int maxCount);
    void stopCaptureSession();

    std::string routeApi(
        const std::string &method,
        const std::string &path,
        const std::string &query,
        const std::string &body,
        int &outStatus,
        std::string &outContentType
    );
};

} // namespace netpulse
