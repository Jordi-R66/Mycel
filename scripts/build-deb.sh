#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
BUILD_TYPE="Release"
DO_CLEAN=0
DO_INSTALL=0
SKIP_TESTS=0

usage() {
	cat <<EOF
Usage: $(basename "$0") [options]
  --clean       Remove build/ and _CPack_Packages/ before configuring
  --debug       Build in Debug mode instead of Release
  --skip-tests  Skip ctest execution
  --install     Reinstall the generated .deb and restart myceld.service (uses sudo)
  -h, --help    Show this help
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--clean)
			DO_CLEAN=1
			shift
			;;
		--debug)
			BUILD_TYPE="Debug"
			shift
			;;
		--skip-tests)
			SKIP_TESTS=1
			shift
			;;
		--install)
			DO_INSTALL=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "Unknown option: $1" >&2
			usage >&2
			exit 1
			;;
	esac
done

cd "${ROOT_DIR}"

if [[ ${DO_CLEAN} -eq 1 ]]; then
	rm -rf "${BUILD_DIR}" "${ROOT_DIR}/_CPack_Packages"
fi

chmod +x packaging/debian/postinst packaging/debian/prerm

cmake -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" -DBUILD_TESTING=ON
cmake --build "${BUILD_DIR}" -j"$(nproc)"

if [[ ${SKIP_TESTS} -eq 0 ]]; then
	ctest --test-dir "${BUILD_DIR}" --output-on-failure
fi

rm -f "${BUILD_DIR}"/*.deb
cpack --config "${BUILD_DIR}/CPackConfig.cmake" -B "${BUILD_DIR}" -G DEB

DEB_FILE="$(ls -1 "${BUILD_DIR}"/*.deb | head -n 1)"
echo "Package ready: ${DEB_FILE}"

if [[ ${DO_INSTALL} -eq 1 ]]; then
	sudo apt install --reinstall -y "${DEB_FILE}"
	sudo systemctl daemon-reload
	sudo systemctl restart myceld
	sudo systemctl status myceld --no-pager
fi