cmake_minimum_required(VERSION 3.26)

option(JB7_OFFLINE_ONLY "Configure only the offline JB7 INQUIRY-94 experiment" OFF)
if(JB7_OFFLINE_ONLY)
    project(OmniDriveJB7 LANGUAGES NONE)
    include(cmake/jb7.cmake)
    return()
endif()

if (NOT CMAKE_TOOLCHAIN_FILE)
    set(CMAKE_TOOLCHAIN_FILE "${CMAKE_SOURCE_DIR}/arm-toolchain.cmake")
endif()

project(OmniDrive VERSION 1.0.4
        LANGUAGES C ASM)

set(CMAKE_C_STANDARD 11)

add_library(OmniDrive STATIC
        src/main.c
)

file(GLOB firmware_list LIST_DIRECTORIES false "${CMAKE_SOURCE_DIR}/firmware/*.bin")
foreach(firmware_file ${firmware_list})
    cmake_path(GET firmware_file STEM LAST_ONLY firmware_name)
    if(firmware_name STREQUAL "ASUS_BW-16D1HT_1.01")
        include(cmake/jb7.cmake)
        continue()
    endif()
    set(patched_firmware_name "${firmware_name}_OmniDrive-${PROJECT_VERSION}.bin")
    add_custom_command(OUTPUT "${CMAKE_SOURCE_DIR}/patched_firmware/${patched_firmware_name}"
            COMMAND armips ${firmware_name}.asm
            COMMAND python ../scripts/update_cmac.py ${CMAKE_SOURCE_DIR}/patched_firmware/${patched_firmware_name}
            DEPENDS OmniDrive
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/asm
            COMMENT "Patching firmware ${firmware_name}.bin"
            VERBATIM
    )
    string(MAKE_C_IDENTIFIER ${firmware_name} target_name)
    add_custom_target(${target_name} ALL 
            DEPENDS "${CMAKE_SOURCE_DIR}/patched_firmware/${patched_firmware_name}"
    )
endforeach()
include(cmake/mt1939.cmake)
