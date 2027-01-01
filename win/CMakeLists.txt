cmake_minimum_required(VERSION 3.20)
project(bambu_keysaver_win CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Default to an optimized build; the factor-recovery search is compute-heavy.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
  # Static C++ runtime: the bundled OpenSSL is linked statically, so a static CRT
  # keeps the executable free of external runtime DLLs and avoids CRT-linkage
  # mismatches against those static libraries.
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
  # /utf-8: treat sources as UTF-8 and use UTF-8 as the narrow execution charset,
  # so the GUI's literal check/arrow glyphs and status text encode correctly.
  add_compile_options(/EHsc /W3 /utf-8)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)
endif()

set(SRC ${CMAKE_CURRENT_SOURCE_DIR}/../src)

# ---------------------------------------------------------------------------
# keysaver_core: the OS-independent key-recovery core, compiled under MSVC.
# Reconstruction needs no third-party libraries.
# ---------------------------------------------------------------------------
add_library(keysaver_core STATIC
  ${SRC}/reconstruct.cpp
  ${SRC}/bigint.cpp
  ${SRC}/envelope.cpp
  ${SRC}/version.cpp
  ${SRC}/vendored/BigIntModExp.cpp
)
target_include_directories(keysaver_core PUBLIC ${SRC})

# NOTE: output.cpp (PKCS#1 PEM writing) is now portable (pure bigint + ASN.1, no
# OpenSSL, no POSIX logging) and is compiled into bambu_host below, so the Windows
# host emits the same slicer_key.pem as the Linux tool.

# ---------------------------------------------------------------------------
# Phase 0 verification: round-trip a synthetic RSA-2048 key through the core.
# ---------------------------------------------------------------------------
add_executable(core_selftest core_selftest.cpp)
target_link_libraries(core_selftest PRIVATE keysaver_core)

# ---------------------------------------------------------------------------
# Phase 1: minimal loader host + verification-faking shim (Windows only).
# ---------------------------------------------------------------------------
if(WIN32)
  include(FetchContent)
  FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG        master
  )
  FetchContent_MakeAvailable(minhook)

  add_library(verify_fake STATIC shim/verify_fake.cpp)
  target_include_directories(verify_fake PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(verify_fake PUBLIC minhook crypt32 wintrust)

  # open-bamboo-networking's get_app_cert client (obn::appcert::fetch) + a WinHTTP
  # transport shim, so bambu_host retrieves the app cert from the cloud instead of
  # memory-scanning. Uses the OpenSSL already on the machine (libcrypto only).
  set(OBN ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/open-bamboo-networking)
  if(NOT OPENSSL_ROOT_DIR)
    set(OPENSSL_ROOT_DIR "C:/Program Files/OpenSSL-Win64")
  endif()
  find_package(OpenSSL REQUIRED)

  add_executable(bambu_host
    host/main.cpp
    host/known_scan.cpp
    host/plugin_fetch.cpp
    host/bambu_locate.cpp
    host/logkey.cpp
    host/verdict_flip.cpp
    host/cloud_tap.cpp
    host/rng_tap.cpp
    host/aes_tap.cpp
    host/blob_decode.cpp
    host/instr_cb.cpp
    host/app_key_sweep.cpp
    host/death_diag.cpp
    host/dump_regions.cpp
    host/lan_discover.cpp
    host/expshare.cpp
    host/app_cert_fetch.cpp
    host/obn_http_winhttp.cpp
    host/gui.cpp
    appcert_recover.cpp
    broker/fake_broker2.cpp
    ${OBN}/src/app_cert.cpp
    ${OBN}/src/json_lite.cpp
    ${OBN}/src/log.cpp
    ${OBN}/src/os_compat.cpp
    ${SRC}/output.cpp
    ${SRC}/bambu/BambuNetworkingPluginHandle.cpp)
  target_include_directories(bambu_host PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${SRC} ${OBN}/include)
  target_compile_definitions(bambu_host PRIVATE OBN_VERSION_STRING="02.07.01.99")
  # OpenSSL::SSL (in addition to Crypto) for the in-process fake-printer broker's
  # TLS server; ncrypt/bcrypt for the native AES-key recovery; winhttp for the
  # app-cert cloud fetch; comctl32 for the GUI front-end's progress control.
  target_link_libraries(bambu_host PRIVATE verify_fake keysaver_core ws2_32 psapi bcrypt ncrypt OpenSSL::SSL OpenSSL::Crypto winhttp comctl32)

  # Ship as bambu_slicer_key_saver.exe. A bare double-click opens the GUI
  # front-end (host/gui.cpp); command-line flags still drive the console tool and
  # the spawned capture workers. Console subsystem is kept so those workers' stdio
  # redirection keeps working; the GUI hides its own console when it owns one.
  set_target_properties(bambu_host PROPERTIES OUTPUT_NAME bambu_slicer_key_saver)

  # Standalone AES-128-ECB decoder for the plugin's debug_network_*.log.enc
  # numeric log. Own main().
  add_executable(declog host/declog.cpp)
  target_include_directories(declog PRIVATE ${SRC})
  target_link_libraries(declog PRIVATE bcrypt)

  # ---------------------------------------------------------------------------
  # app_key_selftest: OFFLINE round-trip for app_key_sweep -- recover p,q from
  # raw memory buffers given a caller-supplied RSA-2048 modulus (the cloud "app
  # key"). Synthetic key, no plugin. Own main(). Separate from bambu_host so its
  # source list never touches the live-capture host target.
  add_executable(app_key_selftest host/app_key_sweep.cpp host/app_key_selftest.cpp)
  target_include_directories(app_key_selftest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${SRC})
  target_link_libraries(app_key_selftest PRIVATE keysaver_core)
endif()
