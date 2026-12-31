#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "core/crypto.h"
#include "core/node.h"
#include "daemon/config.h"
#include "daemon/loop.h"
#include "daemon/privs.h"
#include "common/paths.h"

#pragma region CLI and identity constants

typedef enum mycel_main_const : uint32_t {
	MYCEL_MAIN_MAX_LISTEN_SPECS = 16U,
	MYCEL_MAIN_MAX_BOOTSTRAP_PEERS = 32U,
	MYCEL_MAIN_ID_FILE_MAGIC = 0x4D594944U,
	MYCEL_MAIN_ID_FILE_VERSION = 1U
} MycelMainConst;

typedef struct mycel_daemon_cli {
	const char* config_file;
	const char* ipc_socket;
	const char* key_file;
	const char* tap_name;
	const char* drop_user;
	const char* drop_group;
	uint32_t tick_ms;
	bool has_tick_ms;
	const char* listen_specs[MYCEL_MAIN_MAX_LISTEN_SPECS];
	size_t listen_count;
	const char* bootstrap_peers[MYCEL_MAIN_MAX_BOOTSTRAP_PEERS];
	size_t bootstrap_count;
	bool enable_tap;
	bool disable_tap;
	bool ephemeral;
	bool persistent;
	bool outbound_only;
	bool show_help;
} MycelDaemonCli, * MycelDaemonCliPtr;

typedef struct mycel_id_file_hdr {
	uint32_t magic;
	uint32_t version;
} MycelIdFileHdr;

typedef struct mycel_reload_ctx {
	const MycelDaemonCli* cli;
	MycelDaemonConfig* cfg;
	MycelNodePtr node;
	MycelDaemonLoopPtr loop;
} MycelReloadCtx, * MycelReloadCtxPtr;

#pragma endregion

#pragma region Internal helpers

static uint64_t daemonNowMs(void) {
	struct timespec ts = {};
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static void daemonPrintUsage(const char* prog) {
	fprintf(
		stderr,
		"Usage: %s [options]\n"
		"  -c <path>   Configuration file path (default: ~/.config/mycel/myceld.conf or /etc/mycel/myceld.conf)\n"
		"  -s <path>   IPC Unix socket path (default: auto-resolved XDG/system path)\n"
		"  -k <path>   Identity key file path (default: auto-resolved persistent path)\n"
		"  -n <name>   Force virtual TAP interface name (default: auto mycel%%d)\n"
		"  -N          Disable virtual TAP interface\n"
		"  -e          Ephemeral mode (RAM-only identity, do not load/save key file)\n"
		"  -o          Outbound-only mode (bind ephemeral UDP port 0 if no -l given)\n"
		"  -l <spec>   Listen interface: udp://[ifname@]<ip>:<port> or tcp://[ifname@]<ip>:<port>\n"
		"  -p <spec>   Bootstrap peer endpoint (repeatable, e.g. udp://127.0.0.1:7778)\n"
		"  -u <user>   Drop privileges to user after opening interfaces\n"
		"  -g <group>  Drop privileges to group after opening interfaces\n"
		"  -t <ms>     Tick interval in ms (default: 250)\n"
		"  -h          Show this help\n",
		(prog != nullptr) ? prog : "myceld"
	);
}

static void daemonPrintPeerIdHex(const MycelPeerId* id) {
	if (id != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_PEER_ID_SIZE; i++) {
			fprintf(stdout, "%02x", id->bytes[i]);
		}
	}
}

static bool daemonParsePort(const char* str, uint16_t* out_port) {
	bool ok = false;

	if ((str != nullptr) && (out_port != nullptr) && (str[0] != '\0')) {
		uint32_t acc = 0U;
		bool valid = true;

		for (size_t i = 0U; (str[i] != '\0') && valid; i++) {
			if ((str[i] >= '0') && (str[i] <= '9')) {
				acc = (acc * 10U) + (uint32_t)(str[i] - '0');
				if (acc > 65535U) {
					valid = false;
				}
			} else {
				valid = false;
			}
		}

		if (valid) {
			*out_port = (uint16_t)acc;
			ok = true;
		}
	}

	return ok;
}

static bool daemonParseListenSpec(const char* spec, MycelIfaceConfigPtr out_cfg) {
	bool ok = false;

	if ((spec != nullptr) && (out_cfg != nullptr)) {
		memset(out_cfg, 0, sizeof(*out_cfg));
		const char* cursor = nullptr;

		if (strncmp(spec, "udp://", 6U) == 0) {
			out_cfg->protocol = MYCEL_TRANSPORT_UDP;
			cursor = spec + 6U;
		} else if (strncmp(spec, "tcp://", 6U) == 0) {
			out_cfg->protocol = MYCEL_TRANSPORT_TCP;
			cursor = spec + 6U;
		}

		if (cursor != nullptr) {
			const char* at = strchr(cursor, '@');
			bool ifname_ok = true;

			if (at != nullptr) {
				const size_t iflen = (size_t)(at - cursor);
				if ((iflen > 0U) && (iflen < (size_t)MYCEL_TRANSPORT_MAX_IFNAME_LEN)) {
					memcpy(out_cfg->ifname, cursor, iflen);
					out_cfg->ifname[iflen] = '\0';
					cursor = at + 1;
				} else {
					ifname_ok = false;
				}
			}

			if (ifname_ok) {
				uint16_t port = 0U;

				if (cursor[0] == '[') {
					const char* close_b = strchr(cursor + 1, ']');
					const bool has_port = (close_b != nullptr) && (close_b[1] == ':');
					const size_t addr_len = has_port ? (size_t)(close_b - (cursor + 1)) : 0U;

					if (has_port && (addr_len > 0U) && (addr_len < (size_t)MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN) &&
						daemonParsePort(close_b + 2, &port)) {
						memcpy(out_cfg->bind_addr, cursor + 1, addr_len);
						out_cfg->bind_addr[addr_len] = '\0';
						out_cfg->port = port;
						ok = true;
					}
				} else {
					const char* colon = strrchr(cursor, ':');
					const size_t addr_len = (colon != nullptr) ? (size_t)(colon - cursor) : 0U;

					if ((colon != nullptr) && (addr_len < (size_t)MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN) &&
						(strchr(cursor, ':') == colon) &&
						daemonParsePort(colon + 1, &port)) {
						if (addr_len > 0U) {
							memcpy(out_cfg->bind_addr, cursor, addr_len);
							out_cfg->bind_addr[addr_len] = '\0';
						}
						out_cfg->port = port;
						ok = true;
					}
				}
			}
		}
	}

	return ok;
}

static bool daemonParseCli(int argc, char** argv, MycelDaemonCliPtr cli) {
	bool ok = false;

	if ((argv != nullptr) && (cli != nullptr)) {
		memset(cli, 0, sizeof(*cli));
		cli->tick_ms = (uint32_t)MYCEL_DAEMON_DEFAULT_TICK_MS;
		ok = true;

		int opt = -1;
		while (ok && ((opt = getopt(argc, argv, "c:s:k:l:p:u:g:t:n:Neoh")) != -1)) {
			switch (opt) {
				case 'c':
					cli->config_file = optarg;
					break;

				case 's':
					cli->ipc_socket = optarg;
					break;

				case 'k':
					cli->key_file = optarg;
					cli->persistent = true;
					break;

				case 'n':
					cli->tap_name = optarg;
					cli->enable_tap = true;
					break;

				case 'N':
					cli->disable_tap = true;
					break;

				case 'e':
					cli->ephemeral = true;
					break;

				case 'o':
					cli->outbound_only = true;
					break;

				case 'l':
					if (cli->listen_count < (size_t)MYCEL_MAIN_MAX_LISTEN_SPECS) {
						cli->listen_specs[cli->listen_count] = optarg;
						cli->listen_count++;
					} else {
						ok = false;
					}
					break;

				case 'p':
					if (cli->bootstrap_count < (size_t)MYCEL_MAIN_MAX_BOOTSTRAP_PEERS) {
						cli->bootstrap_peers[cli->bootstrap_count] = optarg;
						cli->bootstrap_count++;
					} else {
						ok = false;
					}
					break;

				case 'u':
					cli->drop_user = optarg;
					break;

				case 'g':
					cli->drop_group = optarg;
					break;

				case 't': {
					char* end = nullptr;
					const unsigned long val = strtoul(optarg, &end, 10);
					if ((end != optarg) && (*end == '\0') && (val > 0UL) && (val <= 60000UL)) {
						cli->tick_ms = (uint32_t)val;
						cli->has_tick_ms = true;
					} else {
						ok = false;
					}
					break;
				}

				case 'h':
					cli->show_help = true;
					break;

				default:
					ok = false;
					break;
			}
		}
	}

	return ok;
}

static bool daemonBuildEffectiveConfig(const MycelDaemonCli* cli, MycelDaemonConfigPtr out_cfg) {
	bool ok = false;

	if ((cli != nullptr) && (out_cfg != nullptr)) {
		mycelConfigSetDefaults(out_cfg);
		bool file_exists = false;
		const MycelConfigErr res_err = mycelConfigResolvePath(
			cli->config_file,
			out_cfg->config_path,
			sizeof(out_cfg->config_path),
			&file_exists
		);

		if (res_err == MYCEL_CONFIG_OK) {
			out_cfg->has_config_path = file_exists;
			if ((cli->config_file != nullptr) && (!file_exists)) {
				fprintf(stderr, "myceld: configuration file not found: %s\n", cli->config_file);
			} else if (file_exists && (mycelConfigLoadFile(out_cfg->config_path, out_cfg) != MYCEL_CONFIG_OK)) {
				fprintf(stderr, "myceld: failed to parse configuration file: %s\n", out_cfg->config_path);
			} else {
				ok = true;
			}
		}

		if (ok && (cli->ipc_socket != nullptr)) {
			const size_t len = strlen(cli->ipc_socket);
			if (len < sizeof(out_cfg->ipc_socket)) {
				memcpy(out_cfg->ipc_socket, cli->ipc_socket, len + 1U);
				out_cfg->has_ipc_socket = true;
			} else {
				ok = false;
			}
		}

		if (ok && (cli->key_file != nullptr)) {
			const size_t len = strlen(cli->key_file);
			if (len < sizeof(out_cfg->key_file)) {
				memcpy(out_cfg->key_file, cli->key_file, len + 1U);
				out_cfg->has_key_file = true;
			} else {
				ok = false;
			}
		}

		if (ok && cli->ephemeral) {
			out_cfg->ephemeral = true;
		} else if (ok && cli->persistent) {
			out_cfg->ephemeral = false;
		}

		if (ok && cli->disable_tap) {
			out_cfg->disable_tap = true;
		} else if (ok && cli->enable_tap) {
			out_cfg->disable_tap = false;
		}

		if (ok && (cli->tap_name != nullptr)) {
			const size_t len = strlen(cli->tap_name);
			if (len < sizeof(out_cfg->tap_name)) {
				memcpy(out_cfg->tap_name, cli->tap_name, len + 1U);
				out_cfg->has_tap_name = true;
			} else {
				ok = false;
			}
		}

		if (ok && cli->outbound_only) {
			out_cfg->outbound_only = true;
		}

		if (ok && (cli->drop_user != nullptr)) {
			const size_t len = strlen(cli->drop_user);
			if (len < sizeof(out_cfg->drop_user)) {
				memcpy(out_cfg->drop_user, cli->drop_user, len + 1U);
				out_cfg->has_drop_user = true;
			} else {
				ok = false;
			}
		}

		if (ok && (cli->drop_group != nullptr)) {
			const size_t len = strlen(cli->drop_group);
			if (len < sizeof(out_cfg->drop_group)) {
				memcpy(out_cfg->drop_group, cli->drop_group, len + 1U);
				out_cfg->has_drop_group = true;
			} else {
				ok = false;
			}
		}

		if (ok && cli->has_tick_ms) {
			out_cfg->tick_ms = cli->tick_ms;
		}

		if (ok && (cli->listen_count > 0U)) {
			out_cfg->listen_count = 0U;
			for (size_t i = 0U; (i < cli->listen_count) && ok; i++) {
				const size_t len = strlen(cli->listen_specs[i]);
				if (len < sizeof(out_cfg->listen_specs[0])) {
					memcpy(out_cfg->listen_specs[out_cfg->listen_count], cli->listen_specs[i], len + 1U);
					out_cfg->listen_count++;
				} else {
					ok = false;
				}
			}
		}

		if (ok && (cli->bootstrap_count > 0U)) {
			for (size_t i = 0U; (i < cli->bootstrap_count) && ok; i++) {
				const size_t len = strlen(cli->bootstrap_peers[i]);
				if ((out_cfg->bootstrap_count < (size_t)MYCEL_CONFIG_MAX_BOOTSTRAP_PEERS) &&
					(len < sizeof(out_cfg->bootstrap_peers[0]))) {
					memcpy(out_cfg->bootstrap_peers[out_cfg->bootstrap_count], cli->bootstrap_peers[i], len + 1U);
					out_cfg->bootstrap_count++;
				} else {
					ok = false;
				}
			}
		}
	}

	return ok;
}

static bool daemonLoadOrCreateIdentity(const char* key_file, MycelIdentityKeyPairPtr out_id) {
	bool ok = false;

	if (out_id != nullptr) {
		memset(out_id, 0, sizeof(*out_id));

		if ((key_file == nullptr) || (key_file[0] == '\0')) {
			ok = (mycelCryptoIdentityGenerate(out_id) == MYCEL_CRYPTO_OK);
		} else {
			const int fd = open(key_file, O_RDONLY | O_CLOEXEC);

			if (fd >= 0) {
				MycelIdFileHdr hdr = {};
				const ssize_t r1 = read(fd, &hdr, sizeof(hdr));
				const ssize_t r2 = read(fd, out_id, sizeof(*out_id));
				close(fd);

				ok = (r1 == (ssize_t)sizeof(hdr)) &&
					(r2 == (ssize_t)sizeof(*out_id)) &&
					(hdr.magic == (uint32_t)MYCEL_MAIN_ID_FILE_MAGIC) &&
					(hdr.version == (uint32_t)MYCEL_MAIN_ID_FILE_VERSION) &&
					(!mycelPeerIdIsZero(&out_id->peer_id));
			} else if (errno == ENOENT) {
				if (mycelCryptoIdentityGenerate(out_id) == MYCEL_CRYPTO_OK) {
					const int wfd = open(key_file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
					if (wfd >= 0) {
						const MycelIdFileHdr hdr = {
							.magic = (uint32_t)MYCEL_MAIN_ID_FILE_MAGIC,
							.version = (uint32_t)MYCEL_MAIN_ID_FILE_VERSION
						};
						const ssize_t w1 = write(wfd, &hdr, sizeof(hdr));
						const ssize_t w2 = write(wfd, out_id, sizeof(*out_id));
						const bool synced = (fsync(wfd) == 0);
						close(wfd);
						ok = (w1 == (ssize_t)sizeof(hdr)) &&
							(w2 == (ssize_t)sizeof(*out_id)) &&
							synced;
					}
				}
			}
		}

		if (!ok) {
			mycelCryptoSecureZero(out_id, sizeof(*out_id));
		}
	}

	return ok;
}

static uint16_t daemonPickIfaceForBootstrap(const MycelNode* node, const char* endpoint_str) {
	uint16_t iface_id = 0U;

	if ((node != nullptr) && (endpoint_str != nullptr)) {
		MycelTransportKind wanted = MYCEL_TRANSPORT_UDP;
		if (strncmp(endpoint_str, "tcp://", 6U) == 0) {
			wanted = MYCEL_TRANSPORT_TCP;
		}

		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (iface_id == 0U); i++) {
			const MycelNetIface* iface = &node->transport.ifaces[i];
			if (iface->is_open && (iface->protocol == wanted)) {
				iface_id = iface->iface_id;
			}
		}
	}

	return iface_id;
}

static void daemonConnectBootstrapPeers(MycelNodePtr node, const MycelDaemonConfig* cfg, uint64_t now_ms) {
	if ((node != nullptr) && (cfg != nullptr)) {
		for (size_t i = 0U; i < cfg->bootstrap_count; i++) {
			const uint16_t if_id = daemonPickIfaceForBootstrap(node, cfg->bootstrap_peers[i]);
			if ((if_id == 0U) ||
				(mycelNodeConnectEndpoint(node, if_id, cfg->bootstrap_peers[i], now_ms) != MYCEL_NODE_OK)) {
				fprintf(stderr, "myceld: warning: failed to initiate bootstrap peer %s\n", cfg->bootstrap_peers[i]);
			}
		}
	}
}

static void daemonHandleReload(void* user_ctx) {
	MycelReloadCtxPtr rctx = (MycelReloadCtxPtr)user_ctx;

	if ((rctx != nullptr) && (rctx->cli != nullptr) && (rctx->cfg != nullptr) &&
		(rctx->node != nullptr) && (rctx->loop != nullptr)) {
		MycelDaemonConfig next_cfg = {};
		if (daemonBuildEffectiveConfig(rctx->cli, &next_cfg)) {
			if (next_cfg.tick_ms != rctx->loop->tick_interval_ms) {
				(void)mycelDaemonLoopSetTickInterval(rctx->loop, next_cfg.tick_ms);
			}

			if (next_cfg.disable_tap && rctx->loop->tap.is_open) {
				mycelDaemonLoopDetachTap(rctx->loop);
			} else if ((!next_cfg.disable_tap) && (!rctx->loop->tap.is_open)) {
				const char* tap_arg = next_cfg.has_tap_name ? next_cfg.tap_name : nullptr;
				(void)mycelDaemonLoopAttachTap(rctx->loop, tap_arg, 0U);
			}

			*rctx->cfg = next_cfg;
			daemonConnectBootstrapPeers(rctx->node, rctx->cfg, daemonNowMs());

			fprintf(
				stdout,
				"myceld: reloaded configuration (tick=%ums tap=%s)\n",
				rctx->loop->tick_interval_ms,
				rctx->loop->tap.is_open ? rctx->loop->tap.ifname : "disabled"
			);
			fflush(stdout);
		} else {
			fprintf(stderr, "myceld: warning: SIGHUP reload failed, keeping active configuration\n");
		}
	}
}

#pragma endregion

int main(int argc, char** argv) {
	int exit_code = EXIT_FAILURE;

	MycelDaemonCli cli = {};
	MycelDaemonConfig cfg = {};
	MycelIdentityKeyPair identity = {};
	MycelNode node = {};
	MycelDaemonLoop loop = {};

	bool node_ready = false;
	bool loop_ready = false;

	const bool cli_ok = daemonParseCli(argc, argv, &cli);

	if (!cli_ok) {
		daemonPrintUsage(argv[0]);
	} else if (cli.show_help) {
		daemonPrintUsage(argv[0]);
		exit_code = EXIT_SUCCESS;
	} else {
		char ipc_socket_buf[MYCEL_DAEMON_IPC_PATH_MAX] = {};
		char key_path_buf[PATH_MAX] = {};
		const char* effective_key_path = nullptr;

		bool ok = daemonBuildEffectiveConfig(&cli, &cfg);

		if (ok) {
			const char* sock_arg = cfg.has_ipc_socket ? cfg.ipc_socket : nullptr;
			ok = mycelResolveDaemonSocketPath(sock_arg, ipc_socket_buf, sizeof(ipc_socket_buf)) &&
				mycelEnsureParentDir(ipc_socket_buf, 0750);

			if (!ok) {
				fprintf(stderr, "myceld: failed to resolve or create IPC socket directory\n");
			}
		}

		if (ok && (!cfg.ephemeral)) {
			const char* key_arg = cfg.has_key_file ? cfg.key_file : nullptr;
			ok = mycelResolveIdentityPath(key_arg, key_path_buf, sizeof(key_path_buf)) &&
				mycelEnsureParentDir(key_path_buf, 0700);

			if (ok) {
				effective_key_path = key_path_buf;
			} else {
				fprintf(stderr, "myceld: failed to resolve or create identity directory\n");
			}
		}

		if (ok) {
			ok = daemonLoadOrCreateIdentity(effective_key_path, &identity);

			if (!ok) {
				fprintf(stderr, "myceld: failed to initialize identity\n");
			}
		}

		const uint64_t now_ms = daemonNowMs();

		if (ok) {
			MycelNodeConfig node_cfg = {};

			node_cfg.local_caps = (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT);
			node_cfg.callbacks.on_local_data = mycelDaemonLoopOnLocalData;
			node_cfg.callbacks.user_ctx = &loop;
			node_cfg.callbacks.on_diag_result = mycelDaemonLoopOnDiagResult;

			ok = (mycelNodeInit(&node, &identity, &node_cfg, now_ms) == MYCEL_NODE_OK);
			node_ready = ok;

			if (!ok) {
				fprintf(stderr, "myceld: failed to initialize core node\n");
			}
		}

		if (ok) {
			if (cfg.listen_count == 0U) {
				MycelIfaceConfig def_cfg = {};
				def_cfg.protocol = MYCEL_TRANSPORT_UDP;
				def_cfg.port = cfg.outbound_only ? 0U : (uint16_t)MYCEL_TRANSPORT_DEFAULT_PORT;
				ok = (mycelNodeAddIface(&node, &def_cfg, nullptr) == MYCEL_NODE_OK);
			} else {
				for (size_t i = 0U; (i < cfg.listen_count) && ok; i++) {
					MycelIfaceConfig if_cfg = {};
					ok = daemonParseListenSpec(cfg.listen_specs[i], &if_cfg) &&
						(mycelNodeAddIface(&node, &if_cfg, nullptr) == MYCEL_NODE_OK);
				}
			}

			if (!ok) {
				fprintf(stderr, "myceld: failed to open listening interface(s)\n");
			}
		}

		if (ok) {
			ok = (mycelDaemonLoopInit(&loop, &node, ipc_socket_buf, cfg.tick_ms, true) == MYCEL_DAEMON_OK);
			loop_ready = ok;

			if (!ok) {
				fprintf(stderr, "myceld: failed to initialize epoll reactor on %s\n", ipc_socket_buf);
			}
		}

		if (ok && (!cfg.disable_tap)) {
			const bool explicit_tap = cfg.has_tap_name;
			const char* tap_arg = explicit_tap ? cfg.tap_name : nullptr;
			const MycelDaemonErr tap_err = mycelDaemonLoopAttachTap(&loop, tap_arg, 0U);

			if (tap_err != MYCEL_DAEMON_OK) {
				if (explicit_tap) {
					fprintf(stderr, "myceld: failed to open TAP interface %s (requires CAP_NET_ADMIN)\n", cfg.tap_name);
					ok = false;
				} else {
					fprintf(stderr, "myceld: warning: virtual TAP disabled (requires CAP_NET_ADMIN)\n");
				}
			}
		}

		if (ok) {
			const MycelPrivsConfig privs_cfg = {
				.user = cfg.has_drop_user ? cfg.drop_user : nullptr,
				.group = cfg.has_drop_group ? cfg.drop_group : nullptr,
				.disable_dumpable = true,
				.no_new_privs = true
			};

			ok = (mycelDaemonApplyPrivs(&privs_cfg) == MYCEL_PRIVS_OK);

			if (!ok) {
				fprintf(stderr, "myceld: failed to drop privileges or apply hardening\n");
			}
		}

		if (ok) {
			MycelReloadCtx reload_ctx = {
				.cli = &cli,
				.cfg = &cfg,
				.node = &node,
				.loop = &loop
			};
			mycelDaemonLoopSetReloadHandler(&loop, daemonHandleReload, &reload_ctx);

			daemonConnectBootstrapPeers(&node, &cfg, now_ms);

			fprintf(stdout, "myceld: started peer_id=");
			daemonPrintPeerIdHex(&identity.peer_id);
			fprintf(
				stdout,
				" ipc=%s identity=%s tap=%s config=%s\n",
				ipc_socket_buf,
				cfg.ephemeral ? "ephemeral" : effective_key_path,
				loop.tap.is_open ? loop.tap.ifname : "disabled",
				cfg.has_config_path ? cfg.config_path : "none"
			);
			fflush(stdout);

			if (mycelDaemonLoopRun(&loop) == MYCEL_DAEMON_OK) {
				exit_code = EXIT_SUCCESS;
			}
		}
	}

	if (loop_ready) {
		mycelDaemonLoopDestroy(&loop);
	}

	if (node_ready) {
		mycelNodeDestroy(&node);
	}

	mycelCryptoSecureZero(&identity, sizeof(identity));

	return exit_code;
}