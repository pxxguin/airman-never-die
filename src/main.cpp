#include <pcap.h>

#include <chrono>
#include <csignal>
#include <iostream>

#include "ap_table.hpp"
#include "display.hpp"
#include "dot11_parser.hpp"
#include "radiotap.hpp"

namespace {

using Clock = std::chrono::steady_clock;

struct AppState {
    hong::ApTable table;
    Clock::time_point startTime = Clock::now();
    Clock::time_point lastRender = Clock::time_point{};
};

pcap_t* g_handle = nullptr;

void handleSigint(int) {
    if (g_handle) pcap_breakloop(g_handle);
}

void packetHandler(u_char* user, const struct pcap_pkthdr* pkthdr, const u_char* packet) {
    auto* state = reinterpret_cast<AppState*>(user);

    hong::RadiotapInfo rtap;
    size_t rtapLen = hong::parseRadiotap(packet, pkthdr->caplen, rtap);
    if (rtapLen == 0 || rtapLen >= pkthdr->caplen) return;
    if (rtap.hasChannel) state->table.setChannel(rtap.channelNumber);

    const uint8_t* dot11Data = packet + rtapLen;
    size_t dot11Len = pkthdr->caplen - rtapLen;

    hong::Dot11Header hdr;
    if (!hong::parseDot11Header(dot11Data, dot11Len, hdr)) return;

    const uint8_t* body = dot11Data + hdr.headerLen;
    size_t bodyLen = dot11Len - hdr.headerLen;

    switch (hdr.subtype) {
        case hong::FrameSubtype::BEACON:
            state->table.onBeacon(hdr, rtap, body, bodyLen);
            break;
        case hong::FrameSubtype::PROBE_REQUEST:
            state->table.onProbeRequest(hdr, rtap, body, bodyLen);
            break;
        case hong::FrameSubtype::DATA:
            state->table.onData(hdr, rtap);
            break;
        default:
            break;
    }

    if (Clock::now() - state->lastRender >= std::chrono::seconds(1)) {
        hong::render(state->table, state->startTime);
        state->lastRender = Clock::now();
    }
}

}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "syntax : airodump <interface>\n";
        std::cerr << "sample : airodump mon0\n";
        return 1;
    }

    const char* iface = argv[1];
    char errbuf[PCAP_ERRBUF_SIZE];

    pcap_t* handle = pcap_open_live(iface, BUFSIZ, 1, 100, errbuf);
    if (handle == nullptr) {
        std::cerr << "couldn't open device " << iface << ": " << errbuf << "\n";
        return 1;
    }

    if (pcap_datalink(handle) != DLT_IEEE802_11_RADIO) {
        std::cerr << iface << " does not provide a radiotap link layer; "
                  << "put it in monitor mode first.\n";
        pcap_close(handle);
        return 1;
    }

    g_handle = handle;
    std::signal(SIGINT, handleSigint);

    AppState state;
    pcap_loop(handle, -1, packetHandler, reinterpret_cast<u_char*>(&state));

    pcap_close(handle);
    std::cout << "\ncapture stopped.\n";
    return 0;
}
