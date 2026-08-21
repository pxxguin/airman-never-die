#pragma once

#include <chrono>

#include "ap_table.hpp"

namespace hong {

void render(const ApTable& table, std::chrono::steady_clock::time_point startTime);

}
