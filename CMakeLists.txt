cmake_minimum_required(VERSION 3.20)
project(Confluence VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

# Global Build Options
option(BUILD_SHARED_LIBS "Build shared libraries" ON)
option(ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(ENABLE_COVERAGE "Enable code coverage flags" OFF)
option(BUILD_TESTING "Build test suite" ON)

if(ENABLE_SANITIZERS)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(STATUS "Enabling AddressSanitizer and UndefinedBehaviorSanitizer")
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

if(ENABLE_COVERAGE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        add_compile_options(--coverage -O0 -g)
        add_link_options(--coverage)
    endif()
endif()

if(BUILD_TESTING)
    enable_testing()
endif()

# Core native projects
add_subdirectory(project1-calltrace)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/project2-netwatch/collector/CMakeLists.txt")
    add_subdirectory(project2-netwatch/collector)
endif()

# Demo applications
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/demo/sample_c_app/CMakeLists.txt")
    add_subdirectory(demo/sample_c_app)
endif()
