#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
		"\tversion                                     Print libmycel-client API version\n"
		"\tinstances                                   List active local myceld instances\n"
		"\tstatus                                      Show local daemon status\n"
		"\tpeers                                       List connected peers\n"
		"\tsend <peer_hex> <dst_port> <msg> [src_port] Send a UTF-8 message to a peer port\n"
		"\tlisten <port> [timeout_ms]                  Bind a port and listen for messages (Ctrl+C to stop)\n"
		"\tspeedtest <peer_hex> [duration_ms] [bytes]  Run an on-demand diagnostic speedtest\n",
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

static bool ctlParsePort(const char* str, bool allow_zero, uint32_t* out_port) {
	bool ok = false;

	if (out_port != nullptr) {
		*out_port = 0U;
	}

	if ((str != nullptr) && (out_port != nullptr) && (str[0] != '\0') && (str[0] != '-')) {
		char* end = nullptr;
		errno = 0;
		const unsigned long long val = strtoull(str, &end, 10);

		if ((errno == 0) && (end != str) && (*end == '\0') && (val <= (unsigned long long)UINT32_MAX)) {
			if (allow_zero || (val > 0ULL)) {
				*out_port = (uint32_t)val;
				ok = true;
			}
		}
	}

	return ok;
}

#pragma endregion

#pragma region Subcommands

static void ctlScanSocketDir(const char* dir_path, size_t* out_found) {
	if ((dir_path != nullptr) && (out_found != nullptr)) {
		DIR* dir = opendir(dir_path);

		if (dir != nullptr) {
			const struct dirent* ent = nullptr;

			while ((ent = readdir(dir)) != nullptr) {
				if ((ent->d_name[0] != '.') && (strstr(ent->d_name, ".sock") != nullptr)) {
					char full_path[PATH_MAX] = {};
					const int n = snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, ent->d_name);

					if ((n > 0) && ((size_t)n < sizeof(full_path))) {
						struct stat st = {};
						if ((stat(full_path, &st) == 0) && S_ISSOCK(st.st_mode)) {
							MycelClientPtr client = nullptr;
							MycelNodeStatus status = {};
							(*out_found)++;

							if ((mycelClientConnect(&client, full_path) == MYCEL_OK) &&
								(mycelClientGetStatus(client, &status) == MYCEL_OK)) {
								fprintf(stdout, "%s  state=%-8s  peers=%" PRIu32 "  peer_id=", full_path, ctlStateStr(status.state), status.active_peers);
								ctlPrintPeerId(stdout, &status.self_id);
								fprintf(stdout, "\n");
							} else {
								fprintf(stdout, "%s  state=stale\n", full_path);
							}

							mycelClientDisconnect(client);
						}
					}
				}
			}

			closedir(dir);
		}
	}
}

static int ctlCmdInstances(void) {
	size_t found = 0U;
	const char* xdg_rt = getenv("XDG_RUNTIME_DIR");
	char user_dir[PATH_MAX] = {};

	if ((xdg_rt != nullptr) && (xdg_rt[0] != '\0')) {
		if (snprintf(user_dir, sizeof(user_dir), "%s/mycel", xdg_rt) > 0) {
			ctlScanSocketDir(user_dir, &found);
		}
	} else {
		if (snprintf(user_dir, sizeof(user_dir), "/tmp/mycel-%lu", (unsigned long)getuid()) > 0) {
			ctlScanSocketDir(user_dir, &found);
		}
	}

	ctlScanSocketDir("/run/mycel", &found);

	if (found == 0U) {
		fprintf(stdout, "no myceld instances found\n");
	}

	return EXIT_SUCCESS;
}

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

static int ctlCmdSend(MycelClientPtr client, const char* peer_hex, uint32_t src_port, uint32_t dst_port, const char* msg) {
	int exit_code = EXIT_FAILURE;

	if ((client != nullptr) && (peer_hex != nullptr) && (msg != nullptr)) {
		MycelPublicPeerId dest_id = {};
		const size_t msg_len = strlen(msg);

		if (!ctlParsePeerId(peer_hex, &dest_id)) {
			fprintf(stderr, "mycel-ctl: invalid peer_id hex (expected 64 hex chars)\n");
		} else if (msg_len > (size_t)MYCEL_CLIENT_MAX_PAYLOAD_SIZE) {
			fprintf(stderr, "mycel-ctl: message exceeds maximum payload size (%u bytes)\n", (unsigned)MYCEL_CLIENT_MAX_PAYLOAD_SIZE);
		} else {
			const MycelErr err = mycelClientSend(client, &dest_id, src_port, dst_port, (const uint8_t*)msg, msg_len);
			if (err == MYCEL_OK) {
				fprintf(stdout, "sent %zu bytes (src_port=%" PRIu32 " dst_port=%" PRIu32 ")\n", msg_len, src_port, dst_port);
				exit_code = EXIT_SUCCESS;
			} else {
				fprintf(stderr, "mycel-ctl: send failed: %s\n", mycelErrStr(err));
			}
		}
	}

	return exit_code;
}

static int ctlCmdListen(MycelClientPtr client, uint32_t port, int32_t timeout_ms) {
	int exit_code = EXIT_FAILURE;

	if (client != nullptr) {
		const MycelErr bind_err = mycelClientBind(client, port);

		if (bind_err != MYCEL_OK) {
			fprintf(stderr, "mycel-ctl: bind(%" PRIu32 ") failed: %s\n", port, mycelErrStr(bind_err));
		} else {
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
					fprintf(stdout, ":%" PRIu32 " -> :%" PRIu32 ": ", msg.src_port, msg.dst_port);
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

			(void)mycelClientUnbind(client, port);

			if (!fatal) {
				exit_code = EXIT_SUCCESS;
			}
		}
	}

	return exit_code;
}

static int ctlCmdSpeedtest(MycelClientPtr client, const char* peer_hex, uint32_t duration_ms, uint64_t max_bytes) {
	int exit_code = EXIT_FAILURE;

	if ((client != nullptr) && (peer_hex != nullptr)) {
		MycelPublicPeerId dest_id = {};

		if (!ctlParsePeerId(peer_hex, &dest_id)) {
			fprintf(stderr, "mycel-ctl: invalid peer_id hex (expected 64 hex chars)\n");
		} else {
			MycelSpeedtestResult res = {};
			const MycelErr err = mycelClientSpeedtest(client, &dest_id, duration_ms, max_bytes, &res);

			if (err == MYCEL_OK) {
				fprintf(stdout, "speedtest id=%" PRIu32 " status=%u duration=%" PRIu32 "ms\n", res.test_id, (unsigned)res.status, res.duration_ms);
				fprintf(stdout, "  rx: %" PRIu64 " bytes (%" PRIu32 " B/s)\n", res.rx_bytes, res.rx_bps);
				fprintf(stdout, "  tx: %" PRIu64 " bytes (%" PRIu32 " B/s)\n", res.tx_bytes, res.tx_bps);
				fprintf(stdout, "  loss: %u.%u%%  jitter: %ums\n", (unsigned)(res.loss_permille / 10U), (unsigned)(res.loss_permille % 10U), (unsigned)res.jitter_ms);
				fprintf(stdout, "  rtt (min/avg/max): %u/%u/%ums\n", (unsigned)res.rtt_min_ms, (unsigned)res.rtt_avg_ms, (unsigned)res.rtt_max_ms);
				exit_code = EXIT_SUCCESS;
			} else {
				fprintf(stderr, "mycel-ctl: speedtest failed: %s\n", mycelErrStr(err));
			}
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
		} else if ((strcmp(cmd, "instances") == 0) && (remaining == 0)) {
			exit_code = ctlCmdInstances();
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
				} else if ((strcmp(cmd, "send") == 0) && ((remaining == 3) || (remaining == 4))) {
					uint32_t dst_port = 0U;
					uint32_t src_port = 0U;
					bool ports_ok = ctlParsePort(argv[optind + 2], false, &dst_port);

					if (!ports_ok) {
						fprintf(stderr, "mycel-ctl: invalid dst_port (expected 1..4294967295)\n");
					} else if ((remaining == 4) && (!ctlParsePort(argv[optind + 4], true, &src_port))) {
						fprintf(stderr, "mycel-ctl: invalid src_port (expected 0..4294967295)\n");
						ports_ok = false;
					}

					if (ports_ok) {
						exit_code = ctlCmdSend(client, argv[optind + 1], src_port, dst_port, argv[optind + 3]);
					}
				} else if ((strcmp(cmd, "listen") == 0) && ((remaining == 1) || (remaining == 2))) {
					uint32_t port = 0U;
					int32_t timeout_ms = (int32_t)MYCEL_CTL_DEFAULT_RECV_TIMEOUT_MS;
					bool args_ok = ctlParsePort(argv[optind + 1], false, &port);

					if (!args_ok) {
						fprintf(stderr, "mycel-ctl: invalid port (expected 1..4294967295)\n");
					} else if (remaining == 2) {
						char* end = nullptr;
						const long val = strtol(argv[optind + 2], &end, 10);
						if ((end != argv[optind + 2]) && (*end == '\0') && (val > 0L) && (val <= 60000L)) {
							timeout_ms = (int32_t)val;
						} else {
							fprintf(stderr, "mycel-ctl: invalid timeout_ms\n");
							args_ok = false;
						}
					}

					if (args_ok) {
						exit_code = ctlCmdListen(client, port, timeout_ms);
					}
				} else if ((strcmp(cmd, "speedtest") == 0) && (remaining >= 1) && (remaining <= 3)) {
					uint32_t duration_ms = 2000U;
					uint64_t max_bytes = 1048576ULL;
					bool args_ok = true;

					if (remaining >= 2) {
						args_ok = ctlParsePort(argv[optind + 2], false, &duration_ms);
					}
					if (args_ok && (remaining == 3)) {
						char* end = nullptr;
						errno = 0;
						const unsigned long long val = strtoull(argv[optind + 3], &end, 10);
						if ((errno == 0) && (end != argv[optind + 3]) && (*end == '\0') && (val > 0ULL)) {
							max_bytes = (uint64_t)val;
						} else {
							args_ok = false;
						}
					}

					if (args_ok) {
						exit_code = ctlCmdSpeedtest(client, argv[optind + 1], duration_ms, max_bytes);
					} else {
						fprintf(stderr, "mycel-ctl: invalid speedtest arguments\n");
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