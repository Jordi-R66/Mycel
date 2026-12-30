#pragma once

#ifndef MYCEL_INCLUDE_CLIENT_H
#define MYCEL_INCLUDE_CLIENT_H 1

#include "mycel/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#pragma region Client macros definitions

#if defined(__GNUC__) || defined(__clang__)
#define MYCEL_API __attribute__((visibility("default")))
#else
#define MYCEL_API
#endif

#define MYCEL_DEFAULT_SOCKET_PATH "/run/mycel/myceld.sock"
#define MYCEL_CLIENT_MAX_PAYLOAD_SIZE 16384

#pragma endregion

#pragma region Client API declarations

	MYCEL_API uint32_t mycelApiVersion(void);
	MYCEL_API const char* mycelErrStr(MycelErr err);

	MYCEL_API MycelErr mycelClientConnect(MycelClientPtr* out_client, const char* socket_path);
	MYCEL_API void mycelClientDisconnect(MycelClientPtr client);
	MYCEL_API int mycelClientGetFd(const MycelClient* client);

	MYCEL_API MycelErr mycelClientGetStatus(MycelClientPtr client, MycelNodeStatusPtr out_status);
	MYCEL_API MycelErr mycelClientListPeers(MycelClientPtr client, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count);

	MYCEL_API MycelErr mycelClientSend(MycelClientPtr client, const MycelPublicPeerId* dest_id, const uint8_t* payload, size_t payload_len);
	MYCEL_API MycelErr mycelClientRecv(MycelClientPtr client, MycelIncomingMsgPtr out_msg, int32_t timeout_ms);

#pragma endregion

#ifdef __cplusplus
}
#endif

#endif