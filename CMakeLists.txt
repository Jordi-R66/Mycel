cmake_minimum_required(VERSION 3.25)

project(mycel
	VERSION 0.4.0
	DESCRIPTION "Transport-agnostic post-quantum P2P mesh networking stack"
	LANGUAGES C
)

include(GNUInstallDirs)
include(CTest)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_C_VISIBILITY_PRESET default)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_compile_definitions(_GNU_SOURCE)

find_package(Threads REQUIRED)
find_package(OpenSSL 3.5 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPNG REQUIRED IMPORTED_TARGET libcap-ng)

add_compile_options(
	-Wall
	-Wextra
	-Wpedantic
	-Wshadow
	-Wformat=2
	-Wconversion
	-Werror=implicit-function-declaration
)

add_library(mycel_common OBJECT
	src/common/wire.c
	src/common/frame.c
	src/common/ipc.c
	src/common/paths.c
)
target_include_directories(mycel_common
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_library(mycel SHARED
	$<TARGET_OBJECTS:mycel_common>
	src/core/node.c
	src/core/dht.c
	src/core/identity.c
	src/core/group.c
	src/core/session.c
	src/core/crypto.c
	src/core/diag.c
	src/core/nat.c
	src/transport/transport.c
	src/transport/tcp.c
	src/transport/udp.c
	src/transport/eth_l2.c
	src/transport/raw_ip.c
	src/transport/fragment.c
)
set_target_properties(mycel PROPERTIES
	VERSION ${PROJECT_VERSION}
	SOVERSION 0
	C_VISIBILITY_PRESET default
)
target_include_directories(mycel
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(mycel
	PRIVATE
		OpenSSL::Crypto
)

add_executable(myceld
	src/daemon/main.c
	src/daemon/config.c
	src/daemon/loop.c
	src/daemon/privs.c
	src/daemon/tun.c
)
target_include_directories(myceld
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(myceld
	PRIVATE
		mycel
		OpenSSL::Crypto
		PkgConfig::CAPNG
)

add_library(mycel-client SHARED
	$<TARGET_OBJECTS:mycel_common>
	src/client/client.c
)
set_target_properties(mycel-client PROPERTIES
	VERSION ${PROJECT_VERSION}
	SOVERSION 0
)
target_include_directories(mycel-client
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src
)

add_executable(mycel-ctl
	src/ctl/main.c
)
target_link_libraries(mycel-ctl
	PRIVATE
		mycel-client
)

install(TARGETS mycel mycel-client
	LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(TARGETS myceld
	RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR}
)
install(TARGETS mycel-ctl
	RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/mycel
	DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES packaging/myceld.conf
	DESTINATION /etc/mycel
)
install(FILES packaging/myceld.service
	DESTINATION /lib/systemd/system
)
install(FILES packaging/wireshark/mycel.lua
	DESTINATION ${CMAKE_INSTALL_DATADIR}/wireshark/plugins
)

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_NAME "mycel")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_CONTACT "Jordi Rocafort <jordi@rocafort.fr>")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${CPACK_PACKAGE_CONTACT}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Transport-agnostic post-quantum P2P mesh networking stack")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libcap-ng0, libssl3t64 | libssl3, libcap2-bin, adduser")
set(CPACK_DEBIAN_PACKAGE_CONFFILES "/etc/mycel/myceld.conf")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
	"${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst;${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/prerm"
)
include(CPack)

if(BUILD_TESTING)
	pkg_check_modules(CMOCKA REQUIRED IMPORTED_TARGET cmocka)

	add_executable(test_wire
		$<TARGET_OBJECTS:mycel_common>
		tests/test_wire.c
	)
	target_include_directories(test_wire
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_wire
		PRIVATE
			PkgConfig::CMOCKA
	)
	add_test(NAME wire_protocol COMMAND test_wire)

	add_executable(test_frame
		$<TARGET_OBJECTS:mycel_common>
		tests/test_frame.c
	)
	target_include_directories(test_frame
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_frame
		PRIVATE
			PkgConfig::CMOCKA
	)
	add_test(NAME frame_codec COMMAND test_frame)

	add_executable(test_ipc
		$<TARGET_OBJECTS:mycel_common>
		tests/test_ipc.c
	)
	target_include_directories(test_ipc
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_ipc
		PRIVATE
			PkgConfig::CMOCKA
	)
	add_test(NAME ipc_protocol COMMAND test_ipc)

	add_executable(test_crypto
		src/core/crypto.c
		tests/test_crypto.c
	)
	target_include_directories(test_crypto
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_crypto
		PRIVATE
			OpenSSL::Crypto
			PkgConfig::CMOCKA
	)
	add_test(NAME crypto_primitives COMMAND test_crypto)

	add_executable(test_client
		$<TARGET_OBJECTS:mycel_common>
		src/client/client.c
		tests/test_client.c
	)
	target_include_directories(test_client
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_client
		PRIVATE
			Threads::Threads
			PkgConfig::CMOCKA
	)
	add_test(NAME client_ipc COMMAND test_client)

	add_executable(test_session
		$<TARGET_OBJECTS:mycel_common>
		src/core/crypto.c
		src/core/session.c
		src/core/identity.c
		tests/test_session.c
	)
	target_include_directories(test_session
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_session
		PRIVATE
			OpenSSL::Crypto
			PkgConfig::CMOCKA
	)
	add_test(NAME session_protocol COMMAND test_session)

	add_executable(test_transport
		$<TARGET_OBJECTS:mycel_common>
		src/core/crypto.c
		src/core/session.c
		src/core/identity.c
		src/transport/transport.c
		src/transport/udp.c
		src/transport/tcp.c
		src/transport/eth_l2.c
		src/transport/raw_ip.c
		src/transport/fragment.c
		tests/test_transport.c
	)
	target_include_directories(test_transport
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_transport
		PRIVATE
			OpenSSL::Crypto
			PkgConfig::CMOCKA
	)
	add_test(NAME transport_drivers COMMAND test_transport)

	add_executable(test_dht
		$<TARGET_OBJECTS:mycel_common>
		src/core/crypto.c
		src/core/dht.c
		tests/test_dht.c
	)
	target_include_directories(test_dht
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_dht
		PRIVATE
			OpenSSL::Crypto
			PkgConfig::CMOCKA
	)
	add_test(NAME dht_routing COMMAND test_dht)

	add_executable(test_node
		$<TARGET_OBJECTS:mycel_common>
		src/core/crypto.c
		src/core/session.c
		src/core/identity.c
		src/core/dht.c
		src/core/node.c
		src/core/diag.c
		src/transport/transport.c
		src/transport/udp.c
		src/transport/tcp.c
		src/transport/eth_l2.c
		src/transport/raw_ip.c
		src/transport/fragment.c
		tests/test_node.c
	)
	target_include_directories(test_node
		PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	target_link_libraries(test_node
		PRIVATE
			OpenSSL::Crypto
			PkgConfig::CMOCKA
	)
	add_test(NAME node_orchestration COMMAND test_node)

	add_executable(test_identity
		src/core/crypto.c
		src/core/identity.c
		tests/test_identity.c
	)
	target_include_directories(test_identity PRIVATE src include)
	target_link_libraries(test_identity PRIVATE mycel_common OpenSSL::Crypto cmocka)
	add_test(NAME identity_delegation COMMAND test_identity)

	add_executable(test_group
		src/core/crypto.c
		src/core/group.c
		tests/test_group.c
	)
	target_include_directories(test_group PRIVATE src include)
	target_link_libraries(test_group PRIVATE mycel_common OpenSSL::Crypto cmocka)
	add_test(NAME virtual_groups COMMAND test_group)

	add_executable(test_diag
		src/core/diag.c
		tests/test_diag.c
	)
	target_include_directories(test_diag PRIVATE src include)
	target_link_libraries(test_diag PRIVATE mycel_common cmocka)
	add_test(NAME diagnostic_speedtest COMMAND test_diag)

	add_executable(test_fragment
		src/transport/fragment.c
		tests/test_fragment.c
	)
	target_include_directories(test_fragment PRIVATE src include)
	target_link_libraries(test_fragment PRIVATE mycel_common cmocka)
	add_test(NAME transport_fragmentation COMMAND test_fragment)

	add_executable(test_nat
		src/core/nat.c
		tests/test_nat.c
	)
	target_include_directories(test_nat PRIVATE src include)
	target_link_libraries(test_nat PRIVATE mycel_common cmocka)
	add_test(NAME nat_hole_punching COMMAND test_nat)
endif()