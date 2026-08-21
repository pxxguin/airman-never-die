#include "ap_table.hpp"

#include <algorithm>

namespace hong {

ApInfo& ApTable::upsertAp(const MacAddress& bssid) {
    auto it = aps_.find(bssid);
    if (it != aps_.end()) return it->second;
    ApInfo ap;
    ap.bssid = bssid;
    return aps_.emplace(bssid, ap).first->second;
}

StationInfo& ApTable::upsertStation(const MacAddress& mac) {
    auto it = stations_.find(mac);
    if (it != stations_.end()) return it->second;
    StationInfo sta;
    sta.mac = mac;
    return stations_.emplace(mac, sta).first->second;
}

void ApTable::onBeacon(const Dot11Header& hdr, const RadiotapInfo& rtap, const uint8_t* body, size_t bodyLen) {
    BeaconInfo beacon;
    if (!parseBeaconBody(body, bodyLen, beacon)) return;

    ApInfo& ap = upsertAp(hdr.addr3);
    ap.beacons++;
    if (rtap.hasSignal) ap.pwr = rtap.signalDbm;
    if (!beacon.essid.empty()) ap.essid = beacon.essid;
    if (beacon.channel != 0) ap.channel = beacon.channel;
    else if (rtap.hasChannel) ap.channel = rtap.channelNumber;
    ap.enc = beacon.enc;
}

void ApTable::onProbeRequest(const Dot11Header& hdr, const RadiotapInfo& rtap, const uint8_t* body, size_t bodyLen) {
    if (hdr.addr2.isBroadcast()) return;

    StationInfo& sta = upsertStation(hdr.addr2);
    sta.frames++;
    if (rtap.hasSignal) sta.pwr = rtap.signalDbm;

    std::string essid = parseProbeRequestEssid(body, bodyLen);
    if (!essid.empty()) sta.lastProbe = essid;
}

void ApTable::onData(const Dot11Header& hdr, const RadiotapInfo& rtap) {
    MacAddress bssid;
    MacAddress station;
    bool valid = true;

    if (hdr.toDs && !hdr.fromDs) {
        bssid = hdr.addr1;
        station = hdr.addr2;
    } else if (!hdr.toDs && hdr.fromDs) {
        bssid = hdr.addr2;
        station = hdr.addr1;
    } else if (!hdr.toDs && !hdr.fromDs) {
        bssid = hdr.addr3;
        station = hdr.addr1;
    } else {
        valid = false;
    }
    if (!valid || station.isBroadcast()) return;

    auto apIt = aps_.find(bssid);
    if (apIt != aps_.end()) apIt->second.dataCount++;

    StationInfo& sta = upsertStation(station);
    sta.frames++;
    sta.associated = true;
    sta.bssid = bssid;
    if (rtap.hasSignal) sta.pwr = rtap.signalDbm;
}

std::vector<const ApInfo*> ApTable::apsSortedByPwr() const {
    std::vector<const ApInfo*> list;
    list.reserve(aps_.size());
    for (const auto& [bssid, ap] : aps_) list.push_back(&ap);
    std::sort(list.begin(), list.end(),
              [](const ApInfo* a, const ApInfo* b) { return a->pwr > b->pwr; });
    return list;
}

std::vector<const StationInfo*> ApTable::stationsSortedByPwr() const {
    std::vector<const StationInfo*> list;
    list.reserve(stations_.size());
    for (const auto& [mac, sta] : stations_) list.push_back(&sta);
    std::sort(list.begin(), list.end(),
              [](const StationInfo* a, const StationInfo* b) { return a->pwr > b->pwr; });
    return list;
}

}
