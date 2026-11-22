# An opt-in experiment, not an ALL target or a complete OmniDrive port.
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
