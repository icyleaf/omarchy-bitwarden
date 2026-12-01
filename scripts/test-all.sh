#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: ./scripts/test-all.sh [OPTIONS]

Run the complete Omarchy Bitwarden plugin test suite:
  1. Python workflow & runner contract tests
  2. QML static gates, `qmllint`, and standalone Overlay QML test suites
     (headless `QT_QPA_PLATFORM=offscreen` by default)

Engine and CLI tests live in the `omawarden/omawarden` repository.

Options:
  -w, --workspace <WS>   Forward `--workspace <WS>` to `./scripts/test-qml.sh`
                         so Overlay QML test windows render silently on the
                         specified Hyprland workspace (e.g. 9 or special:qml-test)
                         without stealing focus.
  -h, --help             Show this help message and exit.

Environment Variables:
  QML_HYPRLAND_WORKSPACE=<WS>
                         Default Hyprland workspace forwarded to `./scripts/test-qml.sh`
                         when `--workspace` is not passed on the command line.
  QML_TEST_TIMEOUT=<DUR> Per-suite QML timeout forwarded to `./scripts/test-qml.sh`
                         (default: 30s).
EOF
}

QML_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -w|--workspace)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "ERROR: --workspace requires a non-empty workspace argument." >&2
        exit 2
      fi
      QML_ARGS+=("--workspace" "$2")
      shift 2
      ;;
    --workspace=*)
      ws_val="${1#*=}"
      if [[ -z "${ws_val}" ]]; then
        echo "ERROR: --workspace requires a non-empty workspace argument." >&2
        exit 2
      fi
      QML_ARGS+=("--workspace" "${ws_val}")
      shift
      ;;
    *)
      echo "ERROR: Unknown option '$1'. Run './scripts/test-all.sh --help' for usage." >&2
      exit 2
      ;;
  esac
done

echo "=== Running Python Workflow Tests ==="
python3 "${ROOT_DIR}/tests/test_workflow_action_pinning.py"
python3 "${ROOT_DIR}/tests/test_runner_scripts.py"
python3 "${ROOT_DIR}/tests/test_release_pr_fallback.py"

echo "=== Running QML Lint, Gate & Test Suites ==="
"${ROOT_DIR}/scripts/test-qml.sh" ${QML_ARGS[@]+"${QML_ARGS[@]}"}

echo "=== All Tests Passed Successfully ==="
