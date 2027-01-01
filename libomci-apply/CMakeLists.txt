# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>

cmake_minimum_required(VERSION 3.13)
project(libomci-apply C)

option(OA_HOST "host build: the library and its tests" OFF)
set(LIBNL_INCLUDE "" CACHE PATH "libnl-tiny include directory")

add_definitions(-D_GNU_SOURCE)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers")

if(OA_HOST)
	set(KERNEL_UAPI_INCLUDE "" CACHE PATH
	    "directory holding the uapi headers of traffic control and ethtool")
	set(PON_UAPI_INCLUDE "" CACHE PATH "directory holding linux/pon.h")
	set(LIBPON_INCLUDE "" CACHE PATH "directory holding libpon/pon.h")
	set(LIBPON_TEST_INCLUDE "" CACHE PATH "directory holding the test.h of libpon")
	if(NOT PON_UAPI_INCLUDE OR NOT LIBPON_INCLUDE OR NOT LIBPON_TEST_INCLUDE)
		message(FATAL_ERROR "the host build needs PON_UAPI_INCLUDE, LIBPON_INCLUDE "
				    "and LIBPON_TEST_INCLUDE")
	endif()
	if(KERNEL_UAPI_INCLUDE)
		include_directories(BEFORE ${KERNEL_UAPI_INCLUDE})
	endif()
	include_directories(${PON_UAPI_INCLUDE} ${LIBPON_INCLUDE})
endif()
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
if(LIBNL_INCLUDE)
	include_directories(${LIBNL_INCLUDE})
endif()

find_library(NL_LIBRARY NAMES nl-tiny)
find_library(PON_LIBRARY NAMES pon)
if(NOT NL_LIBRARY OR NOT PON_LIBRARY)
	message(FATAL_ERROR "libnl-tiny and libpon are required")
endif()

add_library(omci-apply SHARED tc.c link.c ethtool.c packet.c)
target_link_libraries(omci-apply ${PON_LIBRARY} ${NL_LIBRARY})
set_target_properties(omci-apply PROPERTIES VERSION 0.1 SOVERSION 0
	LINK_FLAGS "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/libomci-apply.map")

install(TARGETS omci-apply LIBRARY DESTINATION lib)
install(FILES include/libomci-apply/apply.h DESTINATION include/libomci-apply)

if(OA_HOST)
	enable_testing()
	include_directories(${LIBPON_TEST_INCLUDE})
	add_executable(test-tc test/test_tc.c)
	target_link_libraries(test-tc omci-apply ${PON_LIBRARY} ${NL_LIBRARY})
	add_test(NAME tc COMMAND test-tc)
	add_executable(test-qdisc test/test_qdisc.c)
	target_link_libraries(test-qdisc ${PON_LIBRARY} ${NL_LIBRARY})
	add_test(NAME qdisc COMMAND test-qdisc)
	add_executable(test-netns test/test_netns.c)
	target_link_libraries(test-netns omci-apply ${PON_LIBRARY} ${NL_LIBRARY})
	add_test(NAME netns COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/test/netns.sh
		 $<TARGET_FILE:test-netns>)
	set_tests_properties(netns PROPERTIES SKIP_RETURN_CODE 77)
endif()
