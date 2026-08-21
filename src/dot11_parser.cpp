#include "dot11_parser.hpp"

#include <cstring>

namespace hong {

namespace {

constexpr size_t kMinHeaderLen = 10;
constexpr size_t kMgmtHeaderLen = 24;

MacAddress readMac(const uint8_t* data) {
    MacAddress mac;
    std::memcpy(mac.bytes.data(), data, 6);
    return mac;
}

Encryption encryptionFromTags(const uint8_t* data, size_t len, bool privacyBit) {
    if (!privacyBit) return Encryption::OPEN;

    Encryption enc = Encryption::WEP;
    size_t pos = 0;
    while (pos + 2 <= len) {
        uint8_t tagNum = data[pos];
        uint8_t tagLen = data[pos + 1];
        size_t valueStart = pos + 2;
        if (valueStart + tagLen > len) break;

        if (tagNum == 48) {
            return Encryption::WPA2;
        }
        if (tagNum == 221 && tagLen >= 4 &&
            data[valueStart] == 0x00 && data[valueStart + 1] == 0x50 &&
            data[valueStart + 2] == 0xF2 && data[valueStart + 3] == 0x01) {
            enc = Encryption::WPA;
        }

        pos = valueStart + tagLen;
    }
    return enc;
}

}

bool parseDot11Header(const uint8_t* data, size_t len, Dot11Header& header) {
    header = Dot11Header{};
    if (len < kMinHeaderLen) return false;

    uint16_t fc;
    std::memcpy(&fc, data, sizeof(fc));

    int protocolVersion = fc & 0x3;
    int typeBits = (fc >> 2) & 0x3;
    int subtypeBits = (fc >> 4) & 0xF;
    (void)protocolVersion;

    header.toDs = (fc >> 8) & 0x1;
    header.fromDs = (fc >> 9) & 0x1;

    switch (typeBits) {
        case 0: header.type = FrameType::MANAGEMENT; break;
        case 1: header.type = FrameType::CONTROL; break;
        case 2: header.type = FrameType::DATA; break;
        default: header.type = FrameType::UNKNOWN; break;
    }

    if (header.type == FrameType::MANAGEMENT) {
        if (len < kMgmtHeaderLen) return false;
        header.addr1 = readMac(data + 4);
        header.addr2 = readMac(data + 10);
        header.addr3 = readMac(data + 16);
        header.headerLen = kMgmtHeaderLen;

        switch (subtypeBits) {
            case 0x8: header.subtype = FrameSubtype::BEACON; break;
            case 0x4: header.subtype = FrameSubtype::PROBE_REQUEST; break;
            case 0x5: header.subtype = FrameSubtype::PROBE_RESPONSE; break;
            default: header.subtype = FrameSubtype::OTHER; break;
        }
    } else if (header.type == FrameType::DATA) {
        if (len < kMgmtHeaderLen) return false;
        header.addr1 = readMac(data + 4);
        header.addr2 = readMac(data + 10);
        header.addr3 = readMac(data + 16);
        header.headerLen = kMgmtHeaderLen;
        header.subtype = FrameSubtype::DATA;
    } else {
        header.addr1 = readMac(data + 4);
        header.headerLen = kMinHeaderLen;
        header.subtype = FrameSubtype::OTHER;
    }

    return true;
}

bool parseBeaconBody(const uint8_t* data, size_t len, BeaconInfo& info) {
    info = BeaconInfo{};

    constexpr size_t kFixedLen = 12;
    if (len < kFixedLen) return false;

    uint16_t capability;
    std::memcpy(&capability, data + 10, sizeof(capability));
    bool privacyBit = capability & 0x0010;

    const uint8_t* tags = data + kFixedLen;
    size_t tagsLen = len - kFixedLen;

    size_t pos = 0;
    int channelFromTag = 0;
    while (pos + 2 <= tagsLen) {
        uint8_t tagNum = tags[pos];
        uint8_t tagLen = tags[pos + 1];
        size_t valueStart = pos + 2;
        if (valueStart + tagLen > tagsLen) break;

        if (tagNum == 0) {
            info.essid.assign(reinterpret_cast<const char*>(tags + valueStart), tagLen);
        } else if (tagNum == 3 && tagLen >= 1) {
            channelFromTag = tags[valueStart];
        }

        pos = valueStart + tagLen;
    }

    info.channel = channelFromTag;
    info.enc = encryptionFromTags(tags, tagsLen, privacyBit);
    return true;
}

std::string parseProbeRequestEssid(const uint8_t* data, size_t len) {
    size_t pos = 0;
    while (pos + 2 <= len) {
        uint8_t tagNum = data[pos];
        uint8_t tagLen = data[pos + 1];
        size_t valueStart = pos + 2;
        if (valueStart + tagLen > len) break;

        if (tagNum == 0) {
            return std::string(reinterpret_cast<const char*>(data + valueStart), tagLen);
        }

        pos = valueStart + tagLen;
    }
    return "";
}

}
