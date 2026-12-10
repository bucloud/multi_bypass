cmake_minimum_required(VERSION 3.4.1)
project(vpncore_napi)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})
include_directories(${NATIVERENDER_ROOT_PATH}
                    ${CMAKE_CURRENT_SOURCE_DIR}/../../libs/${OHOS_ARCH})

add_library(vpncore_napi SHARED napi_init.cpp)
target_link_libraries(vpncore_napi PUBLIC libace_napi.z.so libhilog_ndk.z.so dl)
