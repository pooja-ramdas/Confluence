set(TEST_TARGETS
    test_nested_tracing
    test_multithreaded
    test_memory_tracking
    test_timeout
    test_bounds
    test_benchmark
)

foreach(t ${TEST_TARGETS})
    add_executable(${t} ${t}.c)
    target_link_libraries(${t} PRIVATE calltrace)
    if(UNIX)
        target_link_libraries(${t} PRIVATE pthread)
    endif()
    add_test(NAME ${t} COMMAND ${t})
endforeach()
