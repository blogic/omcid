# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>

cmake_minimum_required(VERSION 3.13)
project(pon-olt C)

option(OLT_HOST "host build: the daemon and its tests" OFF)

add_definitions(-D_GNU_SOURCE)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers")

find_library(UBOX_LIBRARY NAMES ubox)
if(NOT UBOX_LIBRARY)
	message(FATAL_ERROR "libubox is required")
endif()

add_library(oltploam STATIC ploam.c)

add_executable(pon-olt main.c wire.c onu.c relay.c control.c)
target_link_libraries(pon-olt oltploam ${UBOX_LIBRARY})
install(TARGETS pon-olt RUNTIME DESTINATION sbin)

if(OLT_HOST)
	enable_testing()
	add_executable(test-ploam test/test_ploam.c)
	target_link_libraries(test-ploam oltploam)
	add_test(NAME ploam COMMAND test-ploam)
endif()
