# Keep the original INQUIRY-94 diagnostic available independently of OmniDrive.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(JB7_STOCK "${CMAKE_SOURCE_DIR}/firmware/ASUS_BW-16D1HT_1.01.bin" CACHE FILEPATH "First JB7 acquisition")
set(JB7_SECOND_READ "" CACHE FILEPATH "Independent second JB7 acquisition (optional for reference builds)")
set(jb7_second_args)
if(JB7_SECOND_READ)
    list(APPEND jb7_second_args --second-read "${JB7_SECOND_READ}")
endif()
set(jb7_builder "${CMAKE_SOURCE_DIR}/tools/liteon/patch_build/build_jb7_inquiry94.py")
set(jb7_output "${CMAKE_CURRENT_BINARY_DIR}/ASUS_BW-16D1HT_1.01_INQUIRY94.experimental.bin")
add_custom_target(jb7_inquiry94
    COMMAND "${Python3_EXECUTABLE}" "${jb7_builder}" --stock "${JB7_STOCK}"
            ${jb7_second_args} --armips armips --output "${jb7_output}"
    BYPRODUCTS "${jb7_output}"
    COMMENT "Verify JB7 stock, assemble INQUIRY-94 and compare the local readback"
    VERBATIM)

if(JB7_OFFLINE_ONLY)
    return()
endif()

add_library(OmniDriveJB7 STATIC src/liteon/mt1939.c)
target_compile_options(OmniDriveJB7 PRIVATE -Os)
target_compile_definitions(OmniDriveJB7 PRIVATE OMNIDRIVE_JB7)

set(jb7_profile "${CMAKE_SOURCE_DIR}/asm/ASUS_BW-16D1HT_1.01.asm")
set(jb7_finalizer "${CMAKE_SOURCE_DIR}/scripts/update_cmac.py")
set(jb7_name "ASUS_BW-16D1HT_1.01_OmniDrive-${PROJECT_VERSION}.bin")
set(jb7_firmware "${CMAKE_SOURCE_DIR}/patched_firmware/${jb7_name}")
string(SHA256 jb7_build_id "${CMAKE_CURRENT_BINARY_DIR}")
set(jb7_staged "${jb7_firmware}.${jb7_build_id}.tmp")

add_custom_command(OUTPUT "${jb7_firmware}"
    COMMAND armips "${jb7_profile}"
            -strequ StockImage "${firmware_file}"
            -strequ PatchedImage "${jb7_staged}"
            -strequ OmniDriveLibrary "$<TARGET_FILE:OmniDrive>"
            -strequ MT1939Library "$<TARGET_FILE:OmniDriveJB7>"
    COMMAND "${Python3_EXECUTABLE}" "${jb7_finalizer}" "${jb7_staged}"
            --jb7-stock "${firmware_file}"
    COMMAND "${CMAKE_COMMAND}" -E rename "${jb7_staged}" "${jb7_firmware}"
    DEPENDS OmniDrive OmniDriveJB7 "${firmware_file}" "${jb7_profile}"
            "${CMAKE_SOURCE_DIR}/asm/version.asm" "${CMAKE_SOURCE_DIR}/asm/mmio.asm"
            "${jb7_finalizer}" "${CMAKE_SOURCE_DIR}/tools/liteon/patch_build/finalize_native.py"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/asm"
    COMMENT "Patching ASUS BW-16D1HT 1.01 (JB7)"
    VERBATIM)
add_custom_target(ASUS_BW_16D1HT_1_01 ALL DEPENDS "${jb7_firmware}")
