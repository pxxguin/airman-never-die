cmake_minimum_required(VERSION 4.3)
project(CXX_Project)

set(CMAKE_CXX_STANDARD 20)

add_executable(CXX_Project src/main.cpp
        src/radiotap.cpp
        src/dot11_parser.cpp
        src/ap_table.cpp
        src/display.cpp)
target_include_directories(CXX_Project PRIVATE include)

find_library(PCAP_LIBRARY pcap REQUIRED)
target_link_libraries(CXX_Project PRIVATE ${PCAP_LIBRARY})