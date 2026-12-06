set(TARGET_NAME "main")

set(SOURCES main.c config.cpp tls_impl.c thread.cpp libco.cpp thread.h libco.h)

add_exec_vxp(${TARGET_NAME} 
    SRCS ${SOURCES}
    RESOURSES resourses
    APP_NAME "${APP_NAME}"
    APPID "${APPID}"
    BACKGROUND ${BACKGROUND}
    API "${API}"
    RAM "${RAM}"
)

set_source_files_properties(tls_impl.cpp PROPERTIES COMPILE_OPTIONS "-fpermissive")

target_include_directories(${TARGET_NAME}
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(${TARGET_NAME} mreapi)
