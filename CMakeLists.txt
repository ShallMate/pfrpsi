cmake_minimum_required(VERSION 3.20)
project(pfrpsi LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

find_package(OpenMP REQUIRED)
find_package(Threads REQUIRED)

include(FetchContent)

# Configure libOTe / cryptoTools / coproto / volePSI options before FetchContent
set(FETCH_AUTO ON CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_SODIUM OFF CACHE BOOL "" FORCE)
set(VOLE_PSI_SODIUM_MONTGOMERY OFF CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_RELIC ON CACHE BOOL "" FORCE)
set(ENABLE_SODIUM OFF CACHE BOOL "" FORCE)
set(ENABLE_RELIC ON CACHE BOOL "" FORCE)
set(ENABLE_BOOST OFF CACHE BOOL "" FORCE)
set(COPROTO_ENABLE_BOOST OFF CACHE BOOL "" FORCE)
set(ENABLE_SILENT_VOLE ON CACHE BOOL "" FORCE)
set(ENABLE_SILENTOT ON CACHE BOOL "" FORCE)
set(ENABLE_SOFTSPOKEN_OT ON CACHE BOOL "" FORCE)
set(ENABLE_SSE ON CACHE BOOL "" FORCE)
set(ENABLE_AVX ON CACHE BOOL "" FORCE)
set(ENABLE_BITPOLYMUL ON CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_GMW OFF CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_CPSI OFF CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_OPPRF OFF CACHE BOOL "" FORCE)
set(VOLE_PSI_ENABLE_SSE ON CACHE BOOL "" FORCE)

FetchContent_Declare(
  volepsi
  GIT_REPOSITORY https://github.com/Visa-Research/volepsi.git
  GIT_TAG        main
  GIT_SHALLOW    TRUE
)

FetchContent_MakeAvailable(volepsi)

add_executable(pfrpsi
  main.cc
  semi2k.cc
  s3r.cc
  volepfrpsi.cc
  ecdhpfrpsi.cc
)

target_include_directories(pfrpsi PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(pfrpsi PRIVATE
  volePSI
  OpenMP::OpenMP_CXX
  Threads::Threads
)

target_compile_options(pfrpsi PRIVATE
  -O3
  -march=native
)
