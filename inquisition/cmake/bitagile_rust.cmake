# CMake integration module linking BitAgile's Rust C-FFI static verifier
# (`libbitagile_verify.a`) into Bitcoin Inquisition 29.x (`bitcoin_consensus`).
#
# Supports two modes:
#   1. Prebuilt reproducible archive:
#        cmake -B build -DBITAGILE_PREBUILT_LIB=/path/to/libbitagile_verify.a \
#                       -DBITAGILE_INCLUDE_DIR=/path/to/inquisition/include
#   2. Automatic Cargo build from a BitAgile workspace checkout:
#        cmake -B build -DBITAGILE_WORKSPACE_ROOT=/path/to/BitAgile

include_guard(GLOBAL)

set(BITAGILE_WORKSPACE_ROOT "${CMAKE_SOURCE_DIR}/bitagile" CACHE PATH
    "Path to BitAgile Cargo workspace root when building libbitagile_verify.a from source")
set(BITAGILE_PREBUILT_LIB "" CACHE FILEPATH
    "Optional path to a prebuilt reproducible libbitagile_verify.a archive")
set(BITAGILE_INCLUDE_DIR "${CMAKE_SOURCE_DIR}/src/script/bitagile" CACHE PATH
    "Directory containing bitagile_ffi.h")

if(BITAGILE_PREBUILT_LIB)
  if(NOT EXISTS "${BITAGILE_PREBUILT_LIB}")
    message(FATAL_ERROR "BITAGILE_PREBUILT_LIB does not exist: ${BITAGILE_PREBUILT_LIB}")
  endif()
  set(_bitagile_archive "${BITAGILE_PREBUILT_LIB}")
else()
  find_program(CARGO_EXECUTABLE cargo REQUIRED)
  set(_bitagile_target_dir "${CMAKE_BINARY_DIR}/bitagile-rust-target")
  set(_bitagile_archive "${_bitagile_target_dir}/release/libbitagile_verify.a")

  add_custom_command(
    OUTPUT "${_bitagile_archive}"
    COMMAND "${CMAKE_COMMAND}" -E env
            "CARGO_TARGET_DIR=${_bitagile_target_dir}"
            "${CARGO_EXECUTABLE}" build --release --locked --offline -p bitagile-ffi
    WORKING_DIRECTORY "${BITAGILE_WORKSPACE_ROOT}"
    COMMENT "Building reproducible Rust consensus verifier libbitagile_verify.a"
    VERBATIM
  )
  add_custom_target(build_bitagile_verify_rust DEPENDS "${_bitagile_archive}")
endif()

add_library(bitagile_verify STATIC IMPORTED GLOBAL)
set_target_properties(bitagile_verify PROPERTIES
  IMPORTED_LOCATION "${_bitagile_archive}"
  INTERFACE_INCLUDE_DIRECTORIES "${BITAGILE_INCLUDE_DIR}"
)

if(TARGET build_bitagile_verify_rust)
  add_dependencies(bitagile_verify build_bitagile_verify_rust)
endif()

if(UNIX AND NOT APPLE)
  target_link_libraries(bitagile_verify INTERFACE pthread dl)
endif()
