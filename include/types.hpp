#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>

namespace hong {

struct MacAddress {
    std::array<uint8_t, 6> bytes{};

    std::string toString() const {
        char buf[18];
        std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                      bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
        return buf;
    }

    bool isBroadcast() const {
        for (uint8_t b : bytes) if (b != 0xFF) return false;
        return true;
    }

    bool operator==(const MacAddress& other) const { return bytes == other.bytes; }
    bool operator<(const MacAddress& other) const { return bytes < other.bytes; }
};

struct MacAddressHash {
    std::size_t operator()(const MacAddress& mac) const {
        std::size_t h = 0;
        for (uint8_t b : mac.bytes) h = h * 131 + b;
        return h;
    }
};

enum class Encryption {
    OPEN,
    WEP,
    WPA,
    WPA2,
};

inline const char* toString(Encryption enc) {
    switch (enc) {
        case Encryption::OPEN: return "OPN";
        case Encryption::WEP:  return "WEP";
        case Encryption::WPA:  return "WPA";
        case Encryption::WPA2: return "WPA2";
    }
    return "?";
}

struct ApInfo {
    MacAddress bssid;
    std::string essid;
    int channel = 0;
    int pwr = 0;
    uint32_t beacons = 0;
    uint32_t dataCount = 0;
    Encryption enc = Encryption::OPEN;
};

struct StationInfo {
    MacAddress mac;
    MacAddress bssid;
    bool associated = false;
    int pwr = 0;
    uint32_t frames = 0;
    std::string lastProbe;
};

}
