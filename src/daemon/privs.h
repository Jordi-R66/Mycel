#pragma once

#ifndef MYCEL_DAEMON_PRIVS_H
#define MYCEL_DAEMON_PRIVS_H 1

#include <stdint.h>

#pragma region Privilege hardening types

typedef enum mycel_privs_err : int8_t {
	MYCEL_PRIVS_OK = 0,
	MYCEL_PRIVS_ERR_NULL = -1,
	MYCEL_PRIVS_ERR_INVALID_ARG = -2,
	MYCEL_PRIVS_ERR_LOOKUP = -3,
	MYCEL_PRIVS_ERR_DROP = -4,
	MYCEL_PRIVS_ERR_HARDEN = -5
} MycelPrivsErr;

typedef struct mycel_privs_config {
	const char* user;
	const char* group;
	bool disable_dumpable;
	bool no_new_privs;
} MycelPrivsConfig, *MycelPrivsConfigPtr;

#pragma endregion

#pragma region Privilege hardening API

MycelPrivsErr mycelDaemonApplyPrivs(const MycelPrivsConfig* cfg);

#pragma endregion

#endif