# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 John Crispin <john@phrozen.org>

cmake_minimum_required(VERSION 3.13)
project(omcid C)

option(OMCID_HOST "host build: the core, the mock backends and the tests" OFF)
set(LIBNL_INCLUDE "" CACHE PATH "libnl-tiny include directory")
set(OMCID_SCRIPTS "${CMAKE_CURRENT_SOURCE_DIR}/scripts" CACHE PATH "the generator scripts")

add_definitions(-D_GNU_SOURCE)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers")

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

find_library(UBOX_LIBRARY NAMES ubox)
if(NOT UBOX_LIBRARY)
	message(FATAL_ERROR "libubox not found")
endif()

set(OMCI_CORE_SOURCES
	omci/frame.c
	omci/mib.c
	omci/me_tables.c
	omci/actions.c
	omci/upload.c
	omci/notify.c
	omci/pm.c
	omci/security.c
	omci/swdl.c
	omci/tables.c
	omci/omci.c
)

add_library(omcicore STATIC ${OMCI_CORE_SOURCES})
target_link_libraries(omcicore ${UBOX_LIBRARY})

add_custom_target(me-tables-check
	COMMAND python3 ${OMCID_SCRIPTS}/gen_me_tables.py
		${CMAKE_CURRENT_SOURCE_DIR}/omci/me_defs.yaml
		-o ${CMAKE_CURRENT_BINARY_DIR}/me_tables.check.c
	COMMAND ${CMAKE_COMMAND} -E compare_files
		${CMAKE_CURRENT_BINARY_DIR}/me_tables.check.c
		${CMAKE_CURRENT_SOURCE_DIR}/omci/me_tables.c
	COMMENT "checking that me_tables.c matches the dictionary"
)

set(G988_SPEC "" CACHE FILEPATH
    "ITU-T G.988 (11/2022) converted to markdown, for me-defs-check")
if(G988_SPEC)
	add_custom_target(me-defs-check
		COMMAND python3 ${OMCID_SCRIPTS}/g988_extract.py ${G988_SPEC}
			--review ${OMCID_SCRIPTS}/me_review.yaml
			-o ${CMAKE_CURRENT_BINARY_DIR}/me_defs.check.yaml
		COMMAND ${CMAKE_COMMAND} -E compare_files
			${CMAKE_CURRENT_BINARY_DIR}/me_defs.check.yaml
			${CMAKE_CURRENT_SOURCE_DIR}/omci/me_defs.yaml
		COMMENT "checking me_defs.yaml against G.988 and the review"
	)
endif()

set(MCAST_SOURCES apply/mcast.c apply/mcast_worker.c mcast/frame.c mcast/table.c)

if(OMCID_HOST)
	enable_testing()
	add_test(NAME me-tables
		 COMMAND ${CMAKE_COMMAND} --build ${CMAKE_CURRENT_BINARY_DIR}
			 --target me-tables-check)
	if(G988_SPEC)
		add_test(NAME me-defs
			 COMMAND ${CMAKE_COMMAND}
				 --build ${CMAKE_CURRENT_BINARY_DIR}
				 --target me-defs-check)
		set_tests_properties(me-tables me-defs PROPERTIES
			RESOURCE_LOCK build-directory)
	endif()
	add_test(NAME me-scripts
		 COMMAND python3 ${OMCID_SCRIPTS}/test_me_scripts.py)
	add_test(NAME me-tables-header
		 COMMAND ${CMAKE_C_COMPILER} -fsyntax-only -Wall -x c
			 ${CMAKE_CURRENT_SOURCE_DIR}/omci/me_tables.h)
	add_test(NAME me-tables-gap
		 COMMAND python3 ${OMCID_SCRIPTS}/gen_me_tables.py
			 ${CMAKE_CURRENT_SOURCE_DIR}/test/me_gap.yaml
			 -o ${CMAKE_CURRENT_BINARY_DIR}/me_gap.c)
	set_tests_properties(me-tables-gap PROPERTIES
		PASS_REGULAR_EXPRESSION "attribute 2 has mask number 3")
	add_executable(test-core test/test_core.c seed.c)
	target_link_libraries(test-core omcicore fakebackend ${UBOX_LIBRARY})
	target_link_options(test-core PRIVATE -Wl,--wrap=calloc)
	add_test(NAME core COMMAND test-core)
	add_executable(test-security test/test_security.c)
	target_link_libraries(test-security omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME security COMMAND test-security)
	add_executable(test-model test/test_model.c test/fixtures.c model/model.c apply/tcrules.c)
	target_link_libraries(test-model omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME model COMMAND test-model)
	add_executable(test-mcast test/test_mcast.c mcast/frame.c mcast/table.c)
	target_link_libraries(test-mcast fakebackend ${UBOX_LIBRARY})
	add_test(NAME mcast COMMAND test-mcast)
	add_executable(fuzz-mcast test/fuzz_mcast.c mcast/frame.c mcast/table.c)
	add_test(NAME fuzz-mcast COMMAND fuzz-mcast)
	add_executable(test-ethernet test/test_ethernet.c ethernet.c)
	add_test(NAME ethernet COMMAND test-ethernet)
	set(PON_UAPI_INCLUDE "" CACHE PATH "directory holding linux/pon.h")
	set(LIBPON_INCLUDE "" CACHE PATH "directory holding libpon/pon.h")
	set(LIBPON_SOURCE "" CACHE PATH "directory holding the sources of libpon")
	set(LIBOMCI_APPLY_INCLUDE ${CMAKE_CURRENT_SOURCE_DIR}/../libomci-apply/include
	    CACHE PATH "directory holding libomci-apply/apply.h")
	set(LIBOMCI_BACKEND_INCLUDE ${CMAKE_CURRENT_SOURCE_DIR}/../libomci-backend/include
	    CACHE PATH "directory holding libomci-backend/backend.h")
	if(NOT PON_UAPI_INCLUDE OR NOT LIBPON_INCLUDE OR NOT LIBPON_SOURCE)
		message(FATAL_ERROR "the host build needs PON_UAPI_INCLUDE, LIBPON_INCLUDE "
				    "and LIBPON_SOURCE")
	endif()
	include_directories(${PON_UAPI_INCLUDE} ${LIBPON_INCLUDE} ${LIBOMCI_APPLY_INCLUDE}
			    ${LIBOMCI_BACKEND_INCLUDE})
	add_library(fakebackend STATIC test/fake_backend.c)
	add_executable(test-apply test/test_apply.c test/fake_kernel.c test/fixtures.c
		       apply/apply.c apply/observe.c apply/tcrules.c apply/network.c
		       ${MCAST_SOURCES} model/model.c ethernet.c)
	target_link_libraries(test-apply omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME apply COMMAND test-apply)
	add_executable(test-joins test/test_joins.c test/fake_kernel.c test/fixtures.c
		       apply/apply.c apply/observe.c apply/tcrules.c apply/network.c
		       ${MCAST_SOURCES} model/model.c ethernet.c)
	target_link_libraries(test-joins omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME joins COMMAND test-joins)
	find_path(LIBNL_TINY_INCLUDE netlink/netlink.h PATH_SUFFIXES libnl-tiny
		  HINTS ${LIBNL_INCLUDE})
	if(NOT LIBNL_TINY_INCLUDE)
		message(FATAL_ERROR "the libnl-tiny headers are required")
	endif()
	add_executable(test-identity test/test_identity.c test/fake_kernel.c identity.c
		       apply/pon.c apply/tcrules.c model/model.c)
	target_include_directories(test-identity PRIVATE ${LIBNL_TINY_INCLUDE})
	target_link_libraries(test-identity omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME identity COMMAND test-identity)
	add_executable(test-ber test/test_ber.c test/fake_kernel.c ber.c optics_alarm.c
		       pm_source.c netdev.c seed.c ethernet.c model/model.c
		       apply/tcrules.c)
	target_link_libraries(test-ber omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME ber COMMAND test-ber)
	add_executable(test-optics test/test_optics.c test/fake_kernel.c ber.c
		       optics_alarm.c pm_source.c netdev.c seed.c ethernet.c model/model.c
		       apply/tcrules.c)
	target_link_libraries(test-optics omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME optics COMMAND test-optics)
	add_executable(test-hwmon test/test_hwmon.c optics.c)
	add_test(NAME hwmon COMMAND test-hwmon)
	add_executable(test-pm-source test/test_pm_source.c test/fake_kernel.c ber.c
		       optics_alarm.c pm_source.c netdev.c seed.c ethernet.c model/model.c
		       apply/tcrules.c)
	target_link_libraries(test-pm-source omcicore fakebackend ${UBOX_LIBRARY})
	add_test(NAME pm-source COMMAND test-pm-source)
	add_executable(test-runtime test/test_runtime.c test/fake_kernel.c
		       test/fixtures.c main.c
		       config.c status.c swdl_store.c keys.c identity.c session.c seed.c
		       me/hooks.c me/bridge_live.c
		       ethernet.c ber.c optics_alarm.c pm_source.c netdev.c model/model.c
		       apply/apply.c apply/observe.c apply/tcrules.c
		       apply/network.c apply/pon.c apply/omcc.c
		       ${MCAST_SOURCES} ${LIBPON_SOURCE}/names.c)
	target_compile_definitions(test-runtime PRIVATE OMCID_TEST
		OMCID_SESSION_RECORD="${CMAKE_CURRENT_BINARY_DIR}/test-runtime.session")
	target_include_directories(test-runtime PRIVATE ${LIBNL_TINY_INCLUDE})
	target_link_libraries(test-runtime omcicore fakebackend ${UBOX_LIBRARY} m)
	add_test(NAME runtime COMMAND test-runtime)
	add_library(simhooks STATIC seed.c me/hooks.c me/bridge_live.c ethernet.c
		    netdev.c model/model.c apply/tcrules.c
		    ${LIBPON_SOURCE}/names.c)
	add_executable(test-bridge-live test/test_bridge_live.c test/fixtures.c
		       test/fake_kernel.c)
	target_link_libraries(test-bridge-live simhooks omcicore fakebackend
			      ${UBOX_LIBRARY} m)
	add_test(NAME bridge-live COMMAND test-bridge-live)
	add_executable(olt-sim test/olt_sim.c)
	target_link_libraries(olt-sim simhooks omcicore fakebackend
			      ${UBOX_LIBRARY} m -Wl,--wrap=calloc)
	add_executable(fuzz-rx test/fuzz_rx.c)
	target_link_libraries(fuzz-rx simhooks omcicore fakebackend
			      ${UBOX_LIBRARY} m -Wl,--wrap=calloc)
	add_test(NAME fuzz-rx COMMAND fuzz-rx)
	file(GLOB OLT_SCRIPTS ${CMAKE_CURRENT_SOURCE_DIR}/test/scripts/*.olt)
	foreach(script ${OLT_SCRIPTS})
		get_filename_component(name ${script} NAME_WE)
		set(onu "")
		if(name MATCHES "^gpon-")
			set(onu -m 0 -U 0)
		endif()
		if(name MATCHES "^xgpon-")
			set(onu -m 1)
		endif()
		add_test(NAME olt-${name} COMMAND olt-sim ${onu} ${script})
	endforeach()
else()
	find_library(NL_LIBRARY NAMES nl-tiny)
	find_library(PON_LIBRARY NAMES pon)
	find_library(OMCI_APPLY_LIBRARY NAMES omci-apply)
	find_library(OMCI_BACKEND_LIBRARY NAMES omci-backend)
	if(NOT NL_LIBRARY OR NOT PON_LIBRARY OR NOT OMCI_APPLY_LIBRARY OR
	   NOT OMCI_BACKEND_LIBRARY)
		message(FATAL_ERROR "libnl-tiny, libpon, libomci-apply and libomci-backend "
				    "are required")
	endif()
	if(LIBNL_INCLUDE)
		include_directories(${LIBNL_INCLUDE})
	endif()

	set(OMCID_SOURCES
		main.c
		ber.c
		config.c
		identity.c
		session.c
		seed.c
		status.c
		me/hooks.c
		me/bridge_live.c
		pm_source.c
		netdev.c
		swdl_store.c
		keys.c
		ethernet.c
		optics.c
		optics_alarm.c
		model/model.c
		apply/apply.c
		apply/observe.c
		apply/pon.c
		apply/omcc.c
		apply/tcrules.c
		apply/network.c
		${MCAST_SOURCES}
	)
	add_executable(omcid ${OMCID_SOURCES})
	target_link_libraries(omcid omcicore ${UBOX_LIBRARY} ${OMCI_BACKEND_LIBRARY}
			      ${OMCI_APPLY_LIBRARY} ${PON_LIBRARY} ${NL_LIBRARY} m)
	install(TARGETS omcid RUNTIME DESTINATION sbin)
endif()
