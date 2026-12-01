# Patch build

Offline builds and validation for the MT1939 profiles. The production build
is defined in `CMakeLists.txt`.

| File | Purpose | Used by |
| --- | --- | --- |
| `native_adapter.py` | Rebuild the BW-12B1LT 1.03 OmniDrive image in isolation exactly as CMake does (gcc for `libOmniDrive.a` and `libOmniDriveMT1939.a`, armips on `asm/ASUS_BW-12B1LT_1.03.asm`, native word sums), then check that every changed byte belongs to a reviewed site. `SOURCES` lists the files whose hashes bind the evidence. | Every `patch_verify` tool, tests |
| [`scripts/finalize_native.py`](../../../scripts/finalize_native.py) | Write the native MT1939 main and profile word sums. | `scripts/update_cmac.py`, `native_adapter.py` |
| `build_jb7_inquiry94.py` | Build and verify the experimental JB7 INQUIRY-94 image offline. | `cmake/jb7_inquiry94.cmake` |

Design and patch-site mapping: [NATIVE_ADAPTER.md](../docs/NATIVE_ADAPTER.md).

The historical two-byte INQUIRY-94 patch is assembled by
`dump_analysis/audit_integrity.py` (`build()`), see
[INQUIRY_TEST.md](../docs/INQUIRY_TEST.md).
