set(TARGET_NAME "main")
set(SOURCES main.cpp tls_impl.c thread.cpp libco.cpp thread.h libco.h)

add_exec_vxp(${TARGET_NAME}
  SRCS ${SOURCES}
  RESOURSES resourses
  APP_NAME "${APP_NAME}"
  APPID "${APPID}"
  BACKGROUND ${BACKGROUND}
  API "${API}"
  RAM "${RAM}"
)

target_include_directories(${TARGET_NAME} PRIVATE
  ${PROJECT_SOURCE_DIR}/include
  ${MRE_BEARSSL_INCLUDE_DIR}
)
target_link_libraries(${TARGET_NAME} mreapi)
