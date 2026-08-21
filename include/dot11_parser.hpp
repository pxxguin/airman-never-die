#pragma once

#include <cstdint>
#include <string>

#include "types.hpp"

namespace hong {

enum class FrameType {
    MANAGEMENT,
    CONTROL,
    DATA,
    UNKNOWN,
};

enum class FrameSubtype {
    BEACON,
    PROBE_REQUEST,
    PROBE_RESPONSE,
    DATA,
    OTHER,
};

struct Dot11Header {
    FrameType type = FrameType::UNKNOWN;
    FrameSubtype subtype = FrameSubtype::OTHER;
    bool toDs = false;
    bool fromDs = false;
    MacAddress addr1;
    MacAddress addr2;
    MacAddress addr3;
    size_t headerLen = 0;
};

struct BeaconInfo {
    std::string essid;
    int channel = 0;
    Encryption enc = Encryption::OPEN;
};

bool parseDot11Header(const uint8_t* data, size_t len, Dot11Header& header);

bool parseBeaconBody(const uint8_t* data, size_t len, BeaconInfo& info);

std::string parseProbeRequestEssid(const uint8_t* data, size_t len);

}
