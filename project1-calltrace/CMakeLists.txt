cmake_minimum_required(VERSION 3.20)
project(CallTrace VERSION 1.0.0 LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CALLTRACE_SOURCES
    src/platform.c
    src/ring_buffer.c
    src/mem_tracker.c
    src/calltrace.c
)

# 1. Shared Library (libcalltrace.so)
add_library(calltrace SHARED ${CALLTRACE_SOURCES})
target_include_directories(calltrace
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(calltrace PRIVATE CALLTRACE_EXPORTS)
if(UNIX)
    target_link_libraries(calltrace PRIVATE pthread)
    find_library(LIBDL_LIBRARY dl)
    if(LIBDL_LIBRARY)
        target_link_libraries(calltrace PRIVATE ${LIBDL_LIBRARY})
    endif()
endif()

# 2. Static Library (libcalltrace.a)
add_library(calltrace_static STATIC ${CALLTRACE_SOURCES})
set_target_properties(calltrace_static PROPERTIES OUTPUT_NAME calltrace)
target_include_directories(calltrace_static
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(UNIX)
    target_link_libraries(calltrace_static PRIVATE pthread)
    if(LIBDL_LIBRARY)
        target_link_libraries(calltrace_static PRIVATE ${LIBDL_LIBRARY})
    endif()
endif()

# 3. Diagnostic utility executable
add_executable(ct_diag src/ct_diag.c)

# Installation Configuration
install(TARGETS calltrace calltrace_static ct_diag
    EXPORT CallTraceTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES include/calltrace/calltrace.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/calltrace
)

# Export CMake Package Configuration
install(EXPORT CallTraceTargets
    FILE CallTraceTargets.cmake
    NAMESPACE CallTrace::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/CallTrace
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CallTraceConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/CallTraceConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/CallTrace
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/CallTraceConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY AnyNewerVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/CallTraceConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/CallTraceConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/CallTrace
)

# Subdirectories
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

add_subdirectory(examples)
