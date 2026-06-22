cmake_minimum_required(VERSION 3.11.0)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(BeaconSpam)
target_link_libraries(${CMAKE_PROJECT_NAME}.elf PRIVATE -Wl,-zmuldefs)
