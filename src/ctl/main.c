#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mycel/client.h"

#pragma region Constants and state

typedef enum mycel_ctl_const : uint32_t {
	MYCEL_CTL_MAX_PEERS = 128U,
	MYCEL_CTL_DEFAULT_RECV_TIMEOUT_MS = 500U
} MycelCtlConst;

static volatile sig_atomic_t g_ctl_stop = 0;

static void ctlHandleSignal(int sig) {
	(void)sig;
	g_ctl_stop = 1;
}

#pragma endregion

#pragma region Formatting and parsing helpers

static void ctlPrintUsage(const char* prog) {
	fprintf(
		stderr,
		"Usage: %s [-s <socket_path>] <command> [args...]\n"
		"Commands:\n"
		"\tversion                   Print libmycel-client API version\n"
		"\tstatus                    Show local daemon status\n"
		"\tpeers                     List connected peers\n"
		"\tsend <peer_hex> <msg>     Send a UTF-8 message to a peer\n"
		"\tlisten [timeout_ms]       Listen for incoming messages (Ctrl+C to stop)\n",
		(prog != nullptr) ? prog : "mycel-ctl"
	);
}

static const char* ctlStateStr(int32_t state) {
	const char* label = "unknown";

	switch ((MycelNodeState)state) {
	case MYCEL_STATE_STOPPED:
		label = "stopped";
		break;
	case MYCEL_STATE_STARTING:
		label = "starting";
		break;
	case MYCEL_STATE_RUNNING:
		label = "running";
		break;
	case MYCEL_STATE_DEGRADED:
		label = "degraded";
		break;
	default:
		break;
	}

	return label;
}

static const char* ctlTransportStr(int32_t transport) {
	const char* label = "unknown";

	switch ((MycelTransportKind)transport) {
		case MYCEL_TRANSPORT_ETHERNET_L2:
			label = "eth-l2";
			break;

		case MYCEL_TRANSPORT_RAW_IP_L3:
			label = "raw-ip";
			break;

		case MYCEL_TRANSPORT_UDP:
			label = "udp";
			break;

		case MYCEL_TRANSPORT_TCP:
			label = "tcp";
			break;

		default:
			break;
	}

	return label;
}

static void ctlPrintPeerId(FILE* stream, const MycelPublicPeerId* id) {
	if ((stream != nullptr) && (id != nullptr)) {
		for (size_t i = 0U; i < (size_t)MYCEL_PUBLIC_PEER_ID_SIZE; i++) {
			fprintf(stream, "%02x", id->bytes[i]);
		}
	}
}

static bool ctlHexNibble(char c, uint8_t* out_val) {
	bool ok = false;

	if (out_val != nullptr) {
		*out_val = 0U;
		if ((c >= '0') && (c <= '9')) {
			*out_val = (uint8_t)(c - '0');
			ok = true;
		} else if ((c >= 'a') && (c <= 'f')) {
			*out_val = (uint8_t)(10 + (c - 'a'));
			ok = true;
		} else if ((c >= 'A') && (c <= 'F')) {
			*out_val = (uint8_t)(10 + (c - 'A'));
			ok = true;
		}
	}

	return ok;
}

static bool ctlParsePeerId(const char* hex, MycelPublicPeerIdPtr out_id) {
	bool ok = false;

	if ((hex != nullptr) && (out_id != nullptr)) {
		memset(out_id, 0, sizeof(*out_id));
		const size_t expected_len = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE * 2U;

		if (strlen(hex) == expected_len) {
			bool valid = true;

			for (size_t i = 0U; (i < (size_t)MYCEL_PUBLIC_PEER_ID_SIZE) && valid; i++) {
				uint8_t hi = 0U;
				uint8_t lo = 0U;

				if (ctlHexNibble(hex[i * 2U], &hi) && ctlHexNibble(hex[(i * 2U) + 1U], &lo)) {
					out_id->bytes[i] = (uint8_t)((hi << 4U) | lo);
				} else {
					valid = false;
				}
			}

			ok = valid;
		}

		if (!ok) {
			memset(out_id, 0, sizeof(*out_id));
		}
	}

	return ok;
}

#pragma endregion

#pragma region Subcommands

static int ctlCmdStatus(MycelClientPtr client) {
	int exit_code = EXIT_FAILURE;

	if (client != nullptr) {
		MycelNodeStatus st = {};
		const MycelErr err = mycelClientGetStatus(client, &st);

		if (err == MYCEL_OK) {
			fprintf(stdout, "self_id:      ");
			ctlPrintPeerId(stdout, &st.self_id);
			fprintf(stdout, "\n");
			fprintf(stdout, "state:        %s\n", ctlStateStr(st.state));
			fprintf(stdout, "active_peers: %" PRIu32 "\n", st.active_peers);
			fprintf(stdout, "known_routes: %" PRIu32 "\n", st.known_routes);
			fprintf(stdout, "rx_bytes:     %" PRIu64 "\n", st.rx_bytes);
			fprintf(stdout, "tx_bytes:     %" PRIu64 "\n", st.tx_bytes);
			exit_code = EXIT_SUCCESS;
		} else {
			fprintf(stderr, "mycel-ctl: status failed: %s\n", mycelErrStr(err));
		}
	}

	return exit_code;
}

static int ctlCmdPeers(MycelClientPtr client) {
	int exit_code = EXIT_FAILURE;

	if (client != nullptr) {
		MycelPeerInfo peers[MYCEL_CTL_MAX_PEERS] = {};
		size_t count = 0U;
		const MycelErr err = mycelClientListPeers(client, peers, (size_t)MYCEL_CTL_MAX_PEERS, &count);

		if (err == MYCEL_OK) {
			fprintf(stdout, "peers (%zu):\n", count);
			for (size_t i = 0U; i < count; i++) {
				fprintf(stdout, "  ");
				ctlPrintPeerId(stdout, &peers[i].id);
				fprintf(
					stdout,
					"  %-6s  rtt=%" PRIu32 "ms  last_seen=%" PRIu64 "  %s\n",
					ctlTransportStr(peers[i].transport),
					peers[i].rtt_ms,
					peers[i].last_seen_unix,
					peers[i].endpoint
				);
			}
			exit_code = EXIT_SUCCESS;
		} else {
			fprintf(stderr, "mycel-ctl: peers failed: %s\n", mycelErrStr(err));
		}
	}

	return exit_code;
}

static int ctlCmdSend(MycelClientPtr client, const char* peer_hex, const char* msg) {
	int exit_code = EXIT_FAILURE;

	if ((client != nullptr) && (peer_hex != nullptr) && (msg != nullptr)) {
		MycelPublicPeerId dest_id = {};
		const size_t msg_len = strlen(msg);

		if (!ctlParsePeerId(peer_hex, &dest_id)) {
			fprintf(stderr, "mycel-ctl: invalid peer_id hex (expected 64 hex chars)\n");
		} else if (msg_len > (size_t)MYCEL_CLIENT_MAX_PAYLOAD_SIZE) {
			fprintf(stderr, "mycel-ctl: message exceeds maximum payload size (%u bytes)\n", (unsigned)MYCEL_CLIENT_MAX_PAYLOAD_SIZE);
		} else {
			const MycelErr err = mycelClientSend(client, &dest_id, (const uint8_t*)msg, msg_len);
			if (err == MYCEL_OK) {
				fprintf(stdout, "sent %zu bytes\n", msg_len);
				exit_code = EXIT_SUCCESS;
			} else {
				fprintf(stderr, "mycel-ctl: send failed: %s\n", mycelErrStr(err));
			}
		}
	}

	return exit_code;
}

static int ctlCmdListen(MycelClientPtr client, int32_t timeout_ms) {
	int exit_code = EXIT_FAILURE;

	if (client != nullptr) {
		struct sigaction sa = {};
		sa.sa_handler = ctlHandleSignal;
		sigemptyset(&sa.sa_mask);
		(void)sigaction(SIGINT, &sa, nullptr);
		(void)sigaction(SIGTERM, &sa, nullptr);

		const int32_t poll_ms = (timeout_ms > 0) ? timeout_ms : (int32_t)MYCEL_CTL_DEFAULT_RECV_TIMEOUT_MS;
		bool fatal = false;

		while ((!g_ctl_stop) && (!fatal)) {
			MycelIncomingMsg msg = {};
			const MycelErr err = mycelClientRecv(client, &msg, poll_ms);

			if (err == MYCEL_OK) {
				fprintf(stdout, "[%" PRIu64 "] ", msg.timestamp_ms);
				ctlPrintPeerId(stdout, &msg.sender_id);
				fprintf(stdout, ": ");
				if ((msg.payload != nullptr) && (msg.payload_len > 0U)) {
					(void)fwrite(msg.payload, 1U, msg.payload_len, stdout);
				}
				fprintf(stdout, "\n");
				fflush(stdout);
			} else if (err != MYCEL_ERR_TIMEOUT) {
				if (!g_ctl_stop) {
					fprintf(stderr, "mycel-ctl: recv failed: %s\n", mycelErrStr(err));
					fatal = true;
				}
			}
		}

		if (!fatal) {
			exit_code = EXIT_SUCCESS;
		}
	}

	return exit_code;
}

#pragma endregion

int main(int argc, char** argv) {
	int exit_code = EXIT_FAILURE;
	const char* socket_path = nullptr;
	bool show_help = false;
	bool cli_ok = true;
	int opt = -1;

	while (cli_ok && ((opt = getopt(argc, argv, "s:h")) != -1)) {
		switch (opt) {
			case 's':
				socket_path = optarg;
				break;
			case 'h':
				show_help = true;
				break;
			default:
				cli_ok = false;
				break;
		}
	}

	if (!cli_ok) {
		ctlPrintUsage(argv[0]);
	} else if (show_help) {
		ctlPrintUsage(argv[0]);
		exit_code = EXIT_SUCCESS;
	} else if (optind >= argc) {
		ctlPrintUsage(argv[0]);
	} else {
		const char* cmd = argv[optind];
		const int remaining = argc - optind - 1;

		if (strcmp(cmd, "version") == 0) {
			const uint32_t ver = mycelApiVersion();
			fprintf(
				stdout,
				"mycel-ctl api=%" PRIu32 ".%" PRIu32 ".%" PRIu32 "\n",
				(ver >> 16U) & 0xFFU,
				(ver >> 8U) & 0xFFU,
				ver & 0xFFU
			);
			exit_code = EXIT_SUCCESS;
		} else {
			MycelClientPtr client = nullptr;
			const MycelErr conn_err = mycelClientConnect(&client, socket_path);

			if (conn_err != MYCEL_OK) {
				fprintf(
					stderr,
					"mycel-ctl: connect(%s) failed: %s\n",
					(socket_path != nullptr) ? socket_path : "auto",
					mycelErrStr(conn_err)
				);
			} else {
				if ((strcmp(cmd, "status") == 0) && (remaining == 0)) {
					exit_code = ctlCmdStatus(client);
				} else if ((strcmp(cmd, "peers") == 0) && (remaining == 0)) {
					exit_code = ctlCmdPeers(client);
				} else if ((strcmp(cmd, "send") == 0) && (remaining == 2)) {
					exit_code = ctlCmdSend(client, argv[optind + 1], argv[optind + 2]);
				} else if ((strcmp(cmd, "listen") == 0) && (remaining <= 1)) {
					int32_t timeout_ms = (int32_t)MYCEL_CTL_DEFAULT_RECV_TIMEOUT_MS;
					bool timeout_ok = true;

					if (remaining == 1) {
						char* end = nullptr;
						const long val = strtol(argv[optind + 1], &end, 10);
						if ((end != argv[optind + 1]) && (*end == '\0') && (val > 0L) && (val <= 60000L)) {
							timeout_ms = (int32_t)val;
						} else {
							fprintf(stderr, "mycel-ctl: invalid timeout_ms\n");
							timeout_ok = false;
						}
					}

					if (timeout_ok) {
						exit_code = ctlCmdListen(client, timeout_ms);
					}
				} else {
					ctlPrintUsage(argv[0]);
				}

				mycelClientDisconnect(client);
			}
		}
	}

	return exit_code;
}