# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>

cmake_minimum_required(VERSION 3.13)
project(libomci-backend C)

option(OB_HOST "host build: the tests of the pure parts" OFF)

add_definitions(-D_GNU_SOURCE)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers")

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

find_library(UBOX_LIBRARY NAMES ubox)
if(NOT UBOX_LIBRARY)
	message(FATAL_ERROR "libubox is required")
endif()

if(OB_HOST)
	enable_testing()
	add_executable(test-network test/test_network.c openwrt/network_fill.c)
	target_include_directories(test-network PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_link_libraries(test-network ${UBOX_LIBRARY})
	add_test(NAME network COMMAND test-network)
	add_executable(test-publish test/test_publish.c openwrt/network.c
		       openwrt/network_fill.c)
	target_include_directories(test-publish PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_link_libraries(test-publish ${UBOX_LIBRARY})
	add_test(NAME publish COMMAND test-publish)
	add_executable(test-image test/test_image.c openwrt/image.c openwrt/log.c)
	target_include_directories(test-image PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_compile_definitions(test-image PRIVATE
		IMAGE_BASE="${CMAKE_CURRENT_BINARY_DIR}/image-base"
		IMAGE_VERIFY="${CMAKE_CURRENT_SOURCE_DIR}/test/verify.sh")
	target_link_libraries(test-image ${UBOX_LIBRARY})
	add_test(NAME image COMMAND test-image)
	add_executable(test-loop test/test_loop.c openwrt/loop.c openwrt/log.c)
	target_include_directories(test-loop PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_link_libraries(test-loop ${UBOX_LIBRARY})
	add_test(NAME loop COMMAND test-loop)
	add_executable(test-args test/test_args.c openwrt/args.c)
	target_include_directories(test-args PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_link_libraries(test-args ${UBOX_LIBRARY})
	add_test(NAME args COMMAND test-args)
	set(TEST_STATE_DIR ${CMAKE_CURRENT_BINARY_DIR}/state)
	file(READ ${CMAKE_CURRENT_SOURCE_DIR}/files/onu-disabled helper)
	string(REPLACE "/etc/omci/onu-disabled" "${TEST_STATE_DIR}/onu-disabled"
	       helper "${helper}")
	file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/gen/onu-disabled "${helper}")
	file(COPY ${CMAKE_CURRENT_BINARY_DIR}/gen/onu-disabled
	     DESTINATION ${CMAKE_CURRENT_BINARY_DIR}/helpers
	     FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
	add_executable(test-system test/test_system.c openwrt/system.c openwrt/log.c)
	target_include_directories(test-system PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/openwrt)
	target_compile_definitions(test-system PRIVATE
		ONU_DISABLED="${CMAKE_CURRENT_BINARY_DIR}/helpers/onu-disabled"
		TEST_STATE_DIR="${TEST_STATE_DIR}"
		TEST_STATE="${TEST_STATE_DIR}/onu-disabled")
	target_link_libraries(test-system ${UBOX_LIBRARY})
	add_test(NAME system COMMAND test-system)
else()
	find_library(UBUS_LIBRARY NAMES ubus)
	find_library(UCI_LIBRARY NAMES uci)
	find_library(UDEBUG_LIBRARY NAMES udebug)
	if(NOT UBUS_LIBRARY OR NOT UCI_LIBRARY OR NOT UDEBUG_LIBRARY)
		message(FATAL_ERROR "libubus, libuci and libudebug are required")
	endif()

	add_library(omci-backend SHARED
		openwrt/loop.c
		openwrt/log.c
		openwrt/trace.c
		openwrt/rpc.c
		openwrt/args.c
		openwrt/network.c
		openwrt/network_fill.c
		openwrt/config.c
		openwrt/image.c
		openwrt/system.c
	)
	target_link_libraries(omci-backend ${UBOX_LIBRARY} ${UBUS_LIBRARY} ${UCI_LIBRARY}
			      ${UDEBUG_LIBRARY})
	set_target_properties(omci-backend PROPERTIES VERSION 0.1 SOVERSION 0
		LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/libomci-backend.map")

	install(TARGETS omci-backend LIBRARY DESTINATION lib)
	install(FILES include/libomci-backend/backend.h DESTINATION include/libomci-backend)
endif()
