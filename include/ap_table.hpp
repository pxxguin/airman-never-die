#pragma once

#include <cstddef>
#include <unordered_map>
#include <vector>

#include "dot11_parser.hpp"
#include "radiotap.hpp"
#include "types.hpp"

namespace hong {

class ApTable {
public:
    void onBeacon(const Dot11Header& hdr, const RadiotapInfo& rtap, const uint8_t* body, size_t bodyLen);
    void onProbeRequest(const Dot11Header& hdr, const RadiotapInfo& rtap, const uint8_t* body, size_t bodyLen);
    void onData(const Dot11Header& hdr, const RadiotapInfo& rtap);

    void setChannel(int channel) { currentChannel_ = channel; }
    int currentChannel() const { return currentChannel_; }

    size_t apCount() const { return aps_.size(); }
    size_t stationCount() const { return stations_.size(); }

    std::vector<const ApInfo*> apsSortedByPwr() const;
    std::vector<const StationInfo*> stationsSortedByPwr() const;

private:
    ApInfo& upsertAp(const MacAddress& bssid);
    StationInfo& upsertStation(const MacAddress& mac);

    std::unordered_map<MacAddress, ApInfo, MacAddressHash> aps_;
    std::unordered_map<MacAddress, StationInfo, MacAddressHash> stations_;
    int currentChannel_ = 0;
};

}
