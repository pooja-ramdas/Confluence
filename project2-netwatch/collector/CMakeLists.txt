# project2-netwatch/collector/CMakeLists.txt
cmake_minimum_required(VERSION 3.16)

add_executable(netwatch
    main.c
    proc_reader.c
    rate_calc.c
    output.c
    uploader.c
)

target_include_directories(netwatch PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_compile_options(netwatch PRIVATE
    -Wall -Wextra -pedantic -std=c11
)

# Optional link with pthread or rt if needed
find_package(Threads REQUIRED)
target_link_libraries(netwatch PRIVATE Threads::Threads)

install(TARGETS netwatch
    RUNTIME DESTINATION bin
)
