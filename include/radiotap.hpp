#pragma once

#include <cstddef>
#include <cstdint>

namespace hong {

struct RadiotapInfo {
    bool hasSignal = false;
    int8_t signalDbm = 0;

    bool hasChannel = false;
    uint16_t channelFreq = 0;
    int channelNumber = 0;
};

size_t parseRadiotap(const uint8_t* data, size_t len, RadiotapInfo& info);

}
