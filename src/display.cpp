#include "display.hpp"

#include <chrono>
#include <cstdio>
#include <string>

namespace hong {

void render(const ApTable& table, std::chrono::steady_clock::time_point startTime) {
    auto apList = table.apsSortedByPwr();
    auto staList = table.stationsSortedByPwr();

    auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::steady_clock::now() - startTime)
                       .count();

    std::string out;
    out += "\033[2J\033[H";

    char line[256];
    std::snprintf(line, sizeof(line), " CH %2d ][ Elapsed: %llds ][ BSSID: %zu  STATION: %zu\n\n",
                  table.currentChannel(), static_cast<long long>(elapsed), table.apCount(), table.stationCount());
    out += line;

    out += " BSSID              PWR  Beacons    #Data  CH  ENC   ESSID\n\n";
    for (const auto* ap : apList) {
        std::snprintf(line, sizeof(line), " %s  %4d  %7u  %7u  %2d  %-4s  %s\n",
                      ap->bssid.toString().c_str(), ap->pwr, ap->beacons, ap->dataCount,
                      ap->channel, toString(ap->enc), ap->essid.c_str());
        out += line;
    }

    out += "\n BSSID              STATION             PWR  Frames  Probe\n\n";
    for (const auto* sta : staList) {
        std::string bssidStr = sta->associated ? sta->bssid.toString() : "(not associated)";
        std::snprintf(line, sizeof(line), " %-18s  %s  %4d  %6u  %s\n",
                      bssidStr.c_str(), sta->mac.toString().c_str(), sta->pwr, sta->frames,
                      sta->lastProbe.c_str());
        out += line;
    }

    std::fwrite(out.data(), 1, out.size(), stdout);
    std::fflush(stdout);
}

}
