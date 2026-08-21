#include "radiotap.hpp"

#include <cstring>

namespace hong {

namespace {

constexpr int IT_CHANNEL = 3;
constexpr int IT_DBM_ANTSIGNAL = 5;
constexpr int IT_EXT = 31;

struct FieldLayout {
    int align;
    int size;
};

constexpr FieldLayout kFieldLayout[32] = {
    {8, 8},
    {1, 1},
    {1, 1},
    {2, 4},
    {2, 2},
    {1, 1},
    {1, 1},
    {2, 2},
    {2, 2},
    {2, 2},
    {1, 1},
    {1, 1},
    {1, 1},
    {1, 1},
    {2, 2},
    {2, 2},
    {1, 1},
    {1, 1},
    {4, 8},
    {1, 3},
    {4, 8},
    {2, 12},
    {0, 0},
    {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},
    {0, 0},
};

size_t alignUp(size_t offset, int align) {
    if (align <= 1) return offset;
    return (offset + static_cast<size_t>(align) - 1) & ~(static_cast<size_t>(align) - 1);
}

}

size_t parseRadiotap(const uint8_t* data, size_t len, RadiotapInfo& info) {
    info = RadiotapInfo{};

    if (len < 8) return 0;
    if (data[0] != 0) return 0;

    uint16_t itLen;
    std::memcpy(&itLen, data + 2, sizeof(itLen));
    if (itLen < 8 || itLen > len) return 0;

    constexpr int kMaxPresentWords = 8;
    uint32_t presentWords[kMaxPresentWords];
    int wordCount = 0;
    {
        size_t offset = 4;
        uint32_t word;
        do {
            if (wordCount >= kMaxPresentWords || offset + 4 > itLen) return itLen;
            std::memcpy(&word, data + offset, sizeof(word));
            presentWords[wordCount++] = word;
            offset += 4;
        } while (word & (1u << IT_EXT));

        size_t fieldOffset = offset;
        for (int w = 0; w < wordCount && fieldOffset <= itLen; ++w) {
            uint32_t currentPresent = presentWords[w];
            for (int bit = 0; bit < 32; ++bit) {
                if (bit == IT_EXT) continue;
                if (!(currentPresent & (1u << bit))) continue;

                const FieldLayout& layout = kFieldLayout[bit];
                if (layout.size == 0) return itLen;

                fieldOffset = alignUp(fieldOffset, layout.align);
                if (fieldOffset + static_cast<size_t>(layout.size) > itLen) return itLen;

                switch (bit) {
                    case IT_CHANNEL: {
                        uint16_t freq;
                        std::memcpy(&freq, data + fieldOffset, sizeof(freq));
                        info.hasChannel = true;
                        info.channelFreq = freq;
                        if (freq >= 2412 && freq <= 2484) {
                            info.channelNumber = (freq == 2484) ? 14 : (freq - 2412) / 5 + 1;
                        } else if (freq >= 5000) {
                            info.channelNumber = (freq - 5000) / 5;
                        }
                        break;
                    }
                    case IT_DBM_ANTSIGNAL: {
                        info.hasSignal = true;
                        info.signalDbm = static_cast<int8_t>(data[fieldOffset]);
                        break;
                    }
                    default:
                        break;
                }

                fieldOffset += static_cast<size_t>(layout.size);
            }
        }
    }

    return itLen;
}

}
