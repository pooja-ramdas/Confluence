# 1. Linked Consumer
add_executable(consumer_linked consumer_linked.c)
target_link_libraries(consumer_linked PRIVATE calltrace)

# 2. Dynamic dlopen Consumer (links only with dl, NOT calltrace!)
add_executable(consumer_dlopen consumer_dlopen.c)
if(UNIX)
    find_library(LIBDL_LIBRARY dl)
    if(LIBDL_LIBRARY)
        target_link_libraries(consumer_dlopen PRIVATE ${LIBDL_LIBRARY})
    endif()
endif()
target_include_directories(consumer_dlopen PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../include)

# Register examples as tests
add_test(NAME example_consumer_linked COMMAND consumer_linked)
add_test(NAME example_consumer_dlopen COMMAND consumer_dlopen $<TARGET_FILE:calltrace>)
