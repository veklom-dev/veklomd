#!/usr/bin/env bash
set -euo pipefail

# VEKLOM Bare-Metal Silicon Proof Script (Strike 2 — Externally Gated)
#
# Strict Epistemic & Product Separation Contract:
#   - Keeps Protective Dome (veklom-sovereign-perimeter) and CapabilityOS (veklomd)
#     strictly separated in all report sections.
#   - Keeps WSL2 recorded baseline strictly separated from BARE_METAL_LINUX and
#     BARE-METAL/EXTERNALLY GATED (HARDWARE_REQUIRED).
#   - Never provisions cloud VMs or fabricates hardware outputs.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-$(pwd)}"

usage() {
  cat <<'EOF'
Usage: bare_metal_silicon_proof.sh [--output-dir <dir>] [--help]

Environment overrides:
  PKU_BENCH_SRC   Explicit path to pku_vs_mprotect.c
  FC_BIN          Explicit path to firecracker binary
  FC_KERNEL       Explicit path to uncompressed vmlinux kernel image
  FC_ROOTFS       Explicit path to ext4 rootfs image
  OUTPUT_DIR      Directory for bare_metal_silicon_proof_report.json and
                  BARE_METAL_SILICON_PROOF_REPORT.md (default: current directory)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output-dir)
      if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
        echo "ERROR: --output-dir requires a directory argument" >&2
        exit 2
      fi
      OUTPUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/veklom_silicon_proof.XXXXXX")"
BPF_PIN_DIR=""
FC_PID=""

cleanup() {
  local rc=$?
  if [ -n "$FC_PID" ] && kill -0 "$FC_PID" 2>/dev/null; then
    kill "$FC_PID" 2>/dev/null || true
    wait "$FC_PID" 2>/dev/null || true
  fi
  if [ -n "$BPF_PIN_DIR" ] && [ -e "$BPF_PIN_DIR" ]; then
    rm -rf "$BPF_PIN_DIR" 2>/dev/null || true
  fi
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR" 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

utc_now() {
  date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "unknown"
}

CAPTURED_AT_UTC="$(utc_now)"

# Recorded WSL2 baseline from VEKLOM_Linux_Master_Package_v1.0.zip (ubuntu_wsl2_env_probe.json)
WSL2_BASELINE_DISTRO="Ubuntu 24.04.5 LTS (Noble Numbat)"
WSL2_BASELINE_KERNEL="6.18.58.1-microsoft-standard-WSL2"
WSL2_BASELINE_CAPTURED_AT="2026-12-28T05:13:02-05:00"
WSL2_BASELINE_MPROTECT_P50_US="2.285"
WSL2_BASELINE_MPROTECT_P99_US="8.071"
WSL2_BASELINE_MPROTECT_MAX_US="596.9"
WSL2_BASELINE_PKU_FLAGS="ABSENT"
WSL2_BASELINE_PKEY_ALLOC="ENOSPC (errno=28)"

echo "========================================================================"
echo "VEKLOM Bare-Metal Silicon Proof Harness (Strike 2)"
echo "Captured UTC: ${CAPTURED_AT_UTC}"
echo "Output Dir:   ${OUTPUT_DIR}"
echo "========================================================================"

# ----------------------------------------------------------------------------
# 1. Host Identity Probe
# ----------------------------------------------------------------------------
UNAME_A="$(uname -a 2>/dev/null || echo "unknown")"
UNAME_S="$(uname -s 2>/dev/null || echo "unknown")"
UNAME_R="$(uname -r 2>/dev/null || echo "unknown")"
ARCH="$(uname -m 2>/dev/null || echo "unknown")"

OS_RELEASE_PRETTY="ABSENT"
if [ -r /etc/os-release ]; then
  OS_RELEASE_PRETTY="$(grep -E '^PRETTY_NAME=' /etc/os-release | head -n 1 | cut -d= -f2- | tr -d '"' || true)"
  if [ -z "$OS_RELEASE_PRETTY" ]; then
    OS_RELEASE_PRETTY="PRESENT_UNPARSED"
  fi
fi

PROC_VERSION=""
if [ -r /proc/version ]; then
  PROC_VERSION="$(cat /proc/version 2>/dev/null || true)"
fi

if [ "$UNAME_S" != "Linux" ]; then
  ENVIRONMENT_TIER="NON_LINUX"
elif printf '%s %s' "$UNAME_R" "$PROC_VERSION" | grep -qiE 'microsoft|wsl'; then
  ENVIRONMENT_TIER="WSL2"
else
  ENVIRONMENT_TIER="BARE_METAL_LINUX"
fi

CPU_FLAGS="ABSENT"
if [ -r /proc/cpuinfo ]; then
  DETECTED_FLAGS="$(grep -E '^flags[[:space:]]*:' /proc/cpuinfo \
    | sed 's/^[^:]*://' \
    | tr ' \t' '\n' \
    | grep -xE 'pku|ospke|vmx|svm|sev|tdx' \
    | sort -u \
    | tr '\n' ' ' \
    | sed 's/[[:space:]]*$//' || true)"
  if [ -n "$DETECTED_FLAGS" ]; then
    CPU_FLAGS="$DETECTED_FLAGS"
  fi
fi

CGROUP_FS="ABSENT"
if [ -e /sys/fs/cgroup ]; then
  CGROUP_FS="$(stat -f -c '%T' /sys/fs/cgroup 2>/dev/null || echo "UNKNOWN")"
fi

DEV_KVM_INFO="ABSENT"
if [ -e /dev/kvm ]; then
  DEV_KVM_INFO="$(ls -l /dev/kvm 2>/dev/null || echo "PRESENT")"
fi

DEV_TPM_INFO="ABSENT"
if compgen -G "/dev/tpm*" >/dev/null 2>&1; then
  DEV_TPM_INFO="$(ls -l /dev/tpm* 2>/dev/null | tr '\n' ';' | sed 's/;$//' || echo "PRESENT")"
fi

BPFTOOL_BIN="$(command -v bpftool 2>/dev/null || true)"
GCC_BIN="$(command -v gcc 2>/dev/null || true)"
CLANG_BIN="$(command -v clang 2>/dev/null || true)"
EUID_VAL="$(id -u 2>/dev/null || echo "-1")"

echo "[Host Identity]"
echo "  environment_tier : ${ENVIRONMENT_TIER}"
echo "  uname -a         : ${UNAME_A}"
echo "  os-release       : ${OS_RELEASE_PRETTY}"
echo "  cpu_flags        : ${CPU_FLAGS}"
echo "  cgroup_fs        : ${CGROUP_FS}"
echo "  /dev/kvm         : ${DEV_KVM_INFO}"
echo "  /dev/tpm*        : ${DEV_TPM_INFO}"
echo "  bpftool          : ${BPFTOOL_BIN:-ABSENT}"
echo "  gcc              : ${GCC_BIN:-ABSENT}"
echo "  clang            : ${CLANG_BIN:-ABSENT}"
echo "  euid             : ${EUID_VAL}"

# ----------------------------------------------------------------------------
# 2. Probe A: Protective Dome — WRPKRU vs mprotect(2x) (pku_vs_mprotect.c)
# ----------------------------------------------------------------------------
echo ""
echo "[Probe A — Protective Dome: WRPKRU vs mprotect(2x)]"

RESOLVED_PKU_SRC=""
if [ -n "${PKU_BENCH_SRC:-}" ]; then
  if [ -f "${PKU_BENCH_SRC}" ]; then
    RESOLVED_PKU_SRC="${PKU_BENCH_SRC}"
  fi
elif [ -f "./benchmarks/pku_vs_mprotect.c" ]; then
  RESOLVED_PKU_SRC="./benchmarks/pku_vs_mprotect.c"
elif [ -f "../veklom-sovereign-perimeter/benchmarks/pku_vs_mprotect.c" ]; then
  RESOLVED_PKU_SRC="../veklom-sovereign-perimeter/benchmarks/pku_vs_mprotect.c"
elif [ -f "${SCRIPT_DIR}/pku_vs_mprotect.c" ]; then
  RESOLVED_PKU_SRC="${SCRIPT_DIR}/pku_vs_mprotect.c"
elif [ -f "${SCRIPT_DIR}/../../veklom-sovereign-perimeter/benchmarks/pku_vs_mprotect.c" ]; then
  RESOLVED_PKU_SRC="${SCRIPT_DIR}/../../veklom-sovereign-perimeter/benchmarks/pku_vs_mprotect.c"
fi

PROBE_A_STATUS="UNRUN"
PROBE_A_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
PROBE_A_GATE_REASON="HARDWARE_REQUIRED"
PROBE_A_EXIT_CODE=-1
PROBE_A_STDOUT=""
PROBE_A_MPROTECT_LINE="NOT_MEASURED"
PROBE_A_WRPKRU_LINE="NOT_MEASURED"
PROBE_A_ENFORCEMENT="NOT_MEASURED"
PROBE_A_NOTE=""

if [ -z "$RESOLVED_PKU_SRC" ]; then
  PROBE_A_STATUS="SOURCE_NOT_FOUND"
  PROBE_A_NOTE="pku_vs_mprotect.c not found (checked PKU_BENCH_SRC, ./benchmarks/pku_vs_mprotect.c, ../veklom-sovereign-perimeter/benchmarks/pku_vs_mprotect.c)"
  echo "  status           : SOURCE_NOT_FOUND"
  echo "  note             : ${PROBE_A_NOTE}"
elif [ "$UNAME_S" != "Linux" ]; then
  PROBE_A_STATUS="NON_LINUX_HOST"
  PROBE_A_NOTE="Linux x86_64 host required to compile and run pku_vs_mprotect.c"
  echo "  status           : NON_LINUX_HOST (${UNAME_S})"
elif [ -z "$GCC_BIN" ]; then
  PROBE_A_STATUS="GCC_UNAVAILABLE"
  PROBE_A_NOTE="gcc not found in PATH; cannot compile ${RESOLVED_PKU_SRC}"
  echo "  status           : GCC_UNAVAILABLE"
else
  echo "  source           : ${RESOLVED_PKU_SRC}"
  set +e
  COMPILE_OUT="$(gcc -O2 -Wall -Wextra -o /tmp/pku_vs_mprotect "$RESOLVED_PKU_SRC" -lpthread 2>&1)"
  COMPILE_RC=$?
  set -e

  if [ "$COMPILE_RC" -ne 0 ]; then
    PROBE_A_STATUS="COMPILE_FAILED"
    PROBE_A_EXIT_CODE="$COMPILE_RC"
    PROBE_A_STDOUT="$COMPILE_OUT"
    PROBE_A_NOTE="gcc exited ${COMPILE_RC}"
    echo "  status           : COMPILE_FAILED (rc=${COMPILE_RC})"
  else
    set +e
    PROBE_A_STDOUT="$(/tmp/pku_vs_mprotect 2>&1)"
    PROBE_A_EXIT_CODE=$?
    set -e

    PROBE_A_MPROTECT_LINE="$(printf '%s\n' "$PROBE_A_STDOUT" | grep -E '^mprotect\(2x\)' | head -n 1 || true)"
    PROBE_A_WRPKRU_LINE="$(printf '%s\n' "$PROBE_A_STDOUT" | grep -E '^WRPKRU\(2x\)' | head -n 1 || true)"
    PROBE_A_ENFORCEMENT="$(printf '%s\n' "$PROBE_A_STDOUT" | grep -E '^PKU_ENFORCEMENT:' | head -n 1 || true)"
    if [ -z "$PROBE_A_MPROTECT_LINE" ]; then PROBE_A_MPROTECT_LINE="NOT_REPORTED"; fi
    if [ -z "$PROBE_A_WRPKRU_LINE" ]; then PROBE_A_WRPKRU_LINE="NOT_REPORTED"; fi
    if [ -z "$PROBE_A_ENFORCEMENT" ]; then PROBE_A_ENFORCEMENT="NOT_REPORTED"; fi

    case "$PROBE_A_EXIT_CODE" in
      0)
        if [ "$ENVIRONMENT_TIER" = "BARE_METAL_LINUX" ]; then
          PROBE_A_STATUS="PKU_ENFORCED"
          PROBE_A_ASSURANCE="BARE-METAL VERIFIED"
          PROBE_A_GATE_REASON="NONE"
          PROBE_A_NOTE="Hardware WRPKRU latency and SIGSEGV enforcement verified on bare-metal Linux"
        else
          PROBE_A_STATUS="PKU_ENFORCED_NON_BAREMETAL"
          PROBE_A_ASSURANCE="$ENVIRONMENT_TIER"
          PROBE_A_GATE_REASON="HARDWARE_REQUIRED"
          PROBE_A_NOTE="WRPKRU executed inside ${ENVIRONMENT_TIER}; native bare-metal proof remains externally gated"
        fi
        ;;
      2)
        PROBE_A_STATUS="PKU_UNAVAILABLE"
        PROBE_A_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
        PROBE_A_GATE_REASON="HARDWARE_REQUIRED"
        PROBE_A_NOTE="mprotect(2x) measured; CPU/kernel masks pku or ospke (exit 2)"
        ;;
      4)
        PROBE_A_STATUS="PKEY_ALLOC_FAILED"
        PROBE_A_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
        PROBE_A_GATE_REASON="HARDWARE_REQUIRED"
        PROBE_A_NOTE="pku/ospke present but pkey_alloc failed (exit 4)"
        ;;
      *)
        PROBE_A_STATUS="BENCHMARK_FAILED"
        PROBE_A_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
        PROBE_A_GATE_REASON="HARDWARE_REQUIRED"
        PROBE_A_NOTE="pku_vs_mprotect exited ${PROBE_A_EXIT_CODE}"
        ;;
    esac

    echo "  exit_code        : ${PROBE_A_EXIT_CODE}"
    echo "  status           : ${PROBE_A_STATUS}"
    echo "  assurance        : ${PROBE_A_ASSURANCE} (${PROBE_A_GATE_REASON})"
    echo "  live mprotect    : ${PROBE_A_MPROTECT_LINE}"
    echo "  live WRPKRU      : ${PROBE_A_WRPKRU_LINE}"
    echo "  enforcement      : ${PROBE_A_ENFORCEMENT}"
  fi
fi

echo "  WSL2 baseline    : mprotect(2x) p50: ${WSL2_BASELINE_MPROTECT_P50_US} us | p99: ${WSL2_BASELINE_MPROTECT_P99_US} us | max: ${WSL2_BASELINE_MPROTECT_MAX_US} us | PKU_FLAGS=${WSL2_BASELINE_PKU_FLAGS} | pkey_alloc=${WSL2_BASELINE_PKEY_ALLOC} (${WSL2_BASELINE_KERNEL})"

# ----------------------------------------------------------------------------
# 3. Probe B: CapabilityOS — /dev/kvm Firecracker microVM Boot
# ----------------------------------------------------------------------------
echo ""
echo "[Probe B — CapabilityOS: /dev/kvm Firecracker microVM Boot]"

RESOLVED_FC_BIN="${FC_BIN:-}"
if [ -z "$RESOLVED_FC_BIN" ]; then
  RESOLVED_FC_BIN="$(command -v firecracker 2>/dev/null || true)"
fi

RESOLVED_FC_KERNEL="${FC_KERNEL:-}"
if [ -z "$RESOLVED_FC_KERNEL" ]; then
  for candidate in /var/lib/veklom/vmlinux /opt/veklom/vmlinux ./vmlinux; do
    if [ -f "$candidate" ]; then
      RESOLVED_FC_KERNEL="$candidate"
      break
    fi
  done
fi

RESOLVED_FC_ROOTFS="${FC_ROOTFS:-}"
if [ -z "$RESOLVED_FC_ROOTFS" ]; then
  for candidate in /var/lib/veklom/rootfs.ext4 /opt/veklom/rootfs.ext4 ./rootfs.ext4; do
    if [ -f "$candidate" ]; then
      RESOLVED_FC_ROOTFS="$candidate"
      break
    fi
  done
fi

PROBE_B_MISSING=""
add_b_missing() {
  if [ -z "$PROBE_B_MISSING" ]; then
    PROBE_B_MISSING="$1"
  else
    PROBE_B_MISSING="${PROBE_B_MISSING},$1"
  fi
}

if [ "$ENVIRONMENT_TIER" != "BARE_METAL_LINUX" ]; then
  add_b_missing "WSL2_OR_NON_BARE_METAL_HOST(${ENVIRONMENT_TIER})"
fi
if [ ! -c /dev/kvm ]; then
  add_b_missing "DEV_KVM_ABSENT"
elif [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  add_b_missing "DEV_KVM_NO_RW"
fi
if [ -z "$RESOLVED_FC_BIN" ] || [ ! -x "$RESOLVED_FC_BIN" ]; then
  add_b_missing "FC_BIN_MISSING"
fi
if [ -z "$RESOLVED_FC_KERNEL" ] || [ ! -f "$RESOLVED_FC_KERNEL" ]; then
  add_b_missing "FC_KERNEL_MISSING"
fi
if [ -z "$RESOLVED_FC_ROOTFS" ] || [ ! -f "$RESOLVED_FC_ROOTFS" ]; then
  add_b_missing "FC_ROOTFS_MISSING"
fi

PROBE_B_STATUS="EXTERNALLY_GATED"
PROBE_B_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
PROBE_B_GATE_REASON="HARDWARE_REQUIRED"
PROBE_B_BOOT_MS="null"
PROBE_B_EXIT_CODE=-1
PROBE_B_LOG=""
PROBE_B_NOTE=""

if [ -n "$PROBE_B_MISSING" ]; then
  PROBE_B_NOTE="Missing bare-metal KVM/Firecracker prerequisites: ${PROBE_B_MISSING}"
  echo "  status           : EXTERNALLY_GATED (${PROBE_B_GATE_REASON})"
  echo "  missing          : ${PROBE_B_MISSING}"
else
  FC_ROOTFS_COPY="${WORK_DIR}/rootfs.ext4"
  cp "$RESOLVED_FC_ROOTFS" "$FC_ROOTFS_COPY"
  FC_CONFIG="${WORK_DIR}/fc_config.json"
  cat > "$FC_CONFIG" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$(json_escape "$RESOLVED_FC_KERNEL")",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
  },
  "drives": [
    {
      "drive_id": "rootfs",
      "path_on_host": "$(json_escape "$FC_ROOTFS_COPY")",
      "is_root_device": true,
      "is_read_only": true
    }
  ],
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 128
  }
}
EOF

  T0_NS="$(date +%s%N 2>/dev/null || echo 0)"
  set +e
  PROBE_B_LOG="$(timeout 15s "$RESOLVED_FC_BIN" --no-api --config-file "$FC_CONFIG" 2>&1)"
  PROBE_B_EXIT_CODE=$?
  set -e
  T1_NS="$(date +%s%N 2>/dev/null || echo 0)"

  if [ "$T0_NS" -gt 0 ] 2>/dev/null && [ "$T1_NS" -ge "$T0_NS" ] 2>/dev/null; then
    PROBE_B_BOOT_MS="$(( (T1_NS - T0_NS) / 1000000 ))"
  fi

  if [ "$PROBE_B_EXIT_CODE" -eq 0 ]; then
    PROBE_B_STATUS="MICROVM_BOOT_VERIFIED"
    PROBE_B_ASSURANCE="BARE-METAL VERIFIED"
    PROBE_B_GATE_REASON="NONE"
    PROBE_B_NOTE="Firecracker microVM booted and exited cleanly in ${PROBE_B_BOOT_MS} ms"
  else
    PROBE_B_STATUS="MICROVM_BOOT_FAILED"
    PROBE_B_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
    PROBE_B_GATE_REASON="HARDWARE_REQUIRED"
    PROBE_B_NOTE="Firecracker exited with code ${PROBE_B_EXIT_CODE} after ${PROBE_B_BOOT_MS} ms"
  fi

  echo "  status           : ${PROBE_B_STATUS} (rc=${PROBE_B_EXIT_CODE}, duration_ms=${PROBE_B_BOOT_MS})"
fi

# ----------------------------------------------------------------------------
# 4. Probe C: CapabilityOS — eBPF/LSM Deny Hook
# ----------------------------------------------------------------------------
echo ""
echo "[Probe C — CapabilityOS: eBPF/LSM Deny Hook]"

PROBE_C_MISSING=""
add_c_missing() {
  if [ -z "$PROBE_C_MISSING" ]; then
    PROBE_C_MISSING="$1"
  else
    PROBE_C_MISSING="${PROBE_C_MISSING},$1"
  fi
}

LSM_LIST="ABSENT"
if [ -r /sys/kernel/security/lsm ]; then
  LSM_LIST="$(cat /sys/kernel/security/lsm 2>/dev/null || echo "UNREADABLE")"
fi

BPF_INCLUDE_DIR=""
for inc in /usr/include /usr/local/include; do
  if [ -f "${inc}/bpf/bpf_helpers.h" ] && [ -f "${inc}/bpf/bpf_core_read.h" ]; then
    BPF_INCLUDE_DIR="$inc"
    break
  fi
done

if [ "$ENVIRONMENT_TIER" != "BARE_METAL_LINUX" ]; then
  add_c_missing "WSL2_OR_NON_BARE_METAL_HOST(${ENVIRONMENT_TIER})"
fi
if [ "$EUID_VAL" != "0" ]; then
  add_c_missing "ROOT_REQUIRED(euid=${EUID_VAL})"
fi
if [ "$LSM_LIST" = "ABSENT" ] || ! printf '%s' "$LSM_LIST" | tr ',' '\n' | grep -qx 'bpf'; then
  add_c_missing "BPF_LSM_NOT_ENABLED(lsm=${LSM_LIST})"
fi
if [ ! -r /sys/kernel/btf/vmlinux ]; then
  add_c_missing "BTF_VMLINUX_ABSENT"
fi
if [ -z "$BPFTOOL_BIN" ]; then
  add_c_missing "BPFTOOL_MISSING"
fi
if [ -z "$CLANG_BIN" ]; then
  add_c_missing "CLANG_MISSING"
fi
if [ -z "$BPF_INCLUDE_DIR" ]; then
  add_c_missing "LIBBPF_HEADERS_MISSING"
fi
if [ ! -d /sys/fs/bpf ]; then
  add_c_missing "SYS_FS_BPF_ABSENT"
fi

PROBE_C_STATUS="EXTERNALLY_GATED"
PROBE_C_ASSURANCE="BARE-METAL/EXTERNALLY GATED"
PROBE_C_GATE_REASON="HARDWARE_REQUIRED"
PROBE_C_NOTE=""
PROBE_C_LOG=""

if [ -n "$PROBE_C_MISSING" ]; then
  PROBE_C_NOTE="Missing bare-metal eBPF/LSM prerequisites: ${PROBE_C_MISSING}"
  echo "  status           : EXTERNALLY_GATED (${PROBE_C_GATE_REASON})"
  echo "  missing          : ${PROBE_C_MISSING}"
else
  PROBE_MARKER="veklom_lsm_deny_$$"
  TARGET_FILE="${WORK_DIR}/${PROBE_MARKER}"
  printf 'veklom-ebpf-lsm-probe\n' > "$TARGET_FILE"

  BPF_SRC="${WORK_DIR}/lsm_deny_probe.bpf.c"
  BPF_OBJ="${WORK_DIR}/lsm_deny_probe.bpf.o"
  BPF_PIN_DIR="/sys/fs/bpf/veklom_probe_$$"

  cat > "$BPF_SRC" <<EOF
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

static __always_inline int matches_probe_name(const char *name) {
    const char target[] = "${PROBE_MARKER}";
    for (int i = 0; i < (int)sizeof(target); i++) {
        if (name[i] != target[i]) {
            return 0;
        }
        if (target[i] == '\0') {
            return 1;
        }
    }
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(veklom_deny_open, struct file *file) {
    char dname[64] = {};
    const unsigned char *ptr = NULL;
    struct dentry *de = NULL;

    bpf_core_read(&de, sizeof(de), &file->f_path.dentry);
    if (!de) {
        return 0;
    }
    bpf_core_read(&ptr, sizeof(ptr), &de->d_name.name);
    if (!ptr) {
        return 0;
    }
    if (bpf_probe_read_kernel_str(dname, sizeof(dname), ptr) <= 0) {
        return 0;
    }
    if (matches_probe_name(dname)) {
        return -1; /* -EPERM */
    }
    return 0;
}
EOF

  BPF_ARCH="x86"
  if [ "$ARCH" = "aarch64" ]; then
    BPF_ARCH="arm64"
  fi

  set +e
  PROBE_C_LOG="$("$BPFTOOL_BIN" btf dump file /sys/kernel/btf/vmlinux format c > "${WORK_DIR}/vmlinux.h" 2>&1)"
  BTF_RC=$?
  set -e

  if [ "$BTF_RC" -ne 0 ]; then
    PROBE_C_STATUS="BTF_DUMP_FAILED"
    PROBE_C_NOTE="bpftool btf dump exited ${BTF_RC}"
  else
    set +e
    COMPILE_BPF_LOG="$("$CLANG_BIN" -O2 -g -target bpf -D__TARGET_ARCH_"${BPF_ARCH}" -I"${WORK_DIR}" -I"${BPF_INCLUDE_DIR}" -c "$BPF_SRC" -o "$BPF_OBJ" 2>&1)"
    BPF_CC_RC=$?
    set -e
    PROBE_C_LOG="${PROBE_C_LOG}${COMPILE_BPF_LOG}"

    if [ "$BPF_CC_RC" -ne 0 ]; then
      PROBE_C_STATUS="EBPF_COMPILE_FAILED"
      PROBE_C_NOTE="clang eBPF compile exited ${BPF_CC_RC}"
    else
      set +e
      LOAD_LOG="$("$BPFTOOL_BIN" prog loadall "$BPF_OBJ" "$BPF_PIN_DIR" autoattach 2>&1)"
      LOAD_RC=$?
      set -e
      PROBE_C_LOG="${PROBE_C_LOG}${LOAD_LOG}"

      if [ "$LOAD_RC" -ne 0 ]; then
        PROBE_C_STATUS="EBPF_LOAD_FAILED"
        PROBE_C_NOTE="bpftool prog loadall autoattach exited ${LOAD_RC}"
      else
        set +e
        DENY_OUT="$(cat "$TARGET_FILE" 2>&1)"
        DENY_RC=$?
        set -e

        rm -rf "$BPF_PIN_DIR" 2>/dev/null || true
        BPF_PIN_DIR=""

        set +e
        RECOVER_OUT="$(cat "$TARGET_FILE" 2>&1)"
        RECOVER_RC=$?
        set -e

        if [ "$DENY_RC" -ne 0 ] && [ "$RECOVER_RC" -eq 0 ]; then
          PROBE_C_STATUS="EBPF_LSM_DENY_VERIFIED"
          PROBE_C_ASSURANCE="BARE-METAL VERIFIED"
          PROBE_C_GATE_REASON="NONE"
          PROBE_C_NOTE="lsm/file_open denied disposable probe open (rc=${DENY_RC}: ${DENY_OUT}) and recovered after detach (rc=${RECOVER_RC})"
        else
          PROBE_C_STATUS="EBPF_LSM_DENY_UNVERIFIED"
          PROBE_C_NOTE="deny_rc=${DENY_RC} (${DENY_OUT}), recover_rc=${RECOVER_RC} (${RECOVER_OUT})"
        fi
      fi
    fi
  fi
  echo "  status           : ${PROBE_C_STATUS}"
  echo "  note             : ${PROBE_C_NOTE}"
fi

# ----------------------------------------------------------------------------
# 5. Emit JSON & Markdown Reports
# ----------------------------------------------------------------------------
REPORT_JSON="${OUTPUT_DIR}/bare_metal_silicon_proof_report.json"
REPORT_MD="${OUTPUT_DIR}/BARE_METAL_SILICON_PROOF_REPORT.md"

cat > "$REPORT_JSON" <<EOF
{
  "schema": "veklom.bare_metal_silicon_proof.v1",
  "captured_at_utc": "$(json_escape "$CAPTURED_AT_UTC")",
  "host_identity": {
    "environment_tier": "$(json_escape "$ENVIRONMENT_TIER")",
    "uname_a": "$(json_escape "$UNAME_A")",
    "uname_s": "$(json_escape "$UNAME_S")",
    "uname_r": "$(json_escape "$UNAME_R")",
    "arch": "$(json_escape "$ARCH")",
    "os_release": "$(json_escape "$OS_RELEASE_PRETTY")",
    "cpu_flags": "$(json_escape "$CPU_FLAGS")",
    "cgroup_fs": "$(json_escape "$CGROUP_FS")",
    "dev_kvm": "$(json_escape "$DEV_KVM_INFO")",
    "dev_tpm": "$(json_escape "$DEV_TPM_INFO")",
    "bpftool": "$(json_escape "${BPFTOOL_BIN:-ABSENT}")",
    "gcc": "$(json_escape "${GCC_BIN:-ABSENT}")",
    "clang": "$(json_escape "${CLANG_BIN:-ABSENT}")",
    "euid": ${EUID_VAL}
  },
  "recorded_wsl2_baseline": {
    "assurance_label": "WSL2",
    "distro": "$(json_escape "$WSL2_BASELINE_DISTRO")",
    "kernel": "$(json_escape "$WSL2_BASELINE_KERNEL")",
    "captured_at": "$(json_escape "$WSL2_BASELINE_CAPTURED_AT")",
    "mprotect_2x_p50_us": ${WSL2_BASELINE_MPROTECT_P50_US},
    "mprotect_2x_p99_us": ${WSL2_BASELINE_MPROTECT_P99_US},
    "mprotect_2x_max_us": ${WSL2_BASELINE_MPROTECT_MAX_US},
    "pku_flags": "$(json_escape "$WSL2_BASELINE_PKU_FLAGS")",
    "pkey_alloc": "$(json_escape "$WSL2_BASELINE_PKEY_ALLOC")"
  },
  "protective_dome": {
    "product": "veklom-sovereign-perimeter",
    "probe_a_pku_vs_mprotect": {
      "source_path": "$(json_escape "${RESOLVED_PKU_SRC:-SOURCE_NOT_FOUND}")",
      "status": "$(json_escape "$PROBE_A_STATUS")",
      "assurance_label": "$(json_escape "$PROBE_A_ASSURANCE")",
      "gate_reason": "$(json_escape "$PROBE_A_GATE_REASON")",
      "exit_code": ${PROBE_A_EXIT_CODE},
      "mprotect_2x_line": "$(json_escape "$PROBE_A_MPROTECT_LINE")",
      "wrpkru_2x_line": "$(json_escape "$PROBE_A_WRPKRU_LINE")",
      "pku_enforcement": "$(json_escape "$PROBE_A_ENFORCEMENT")",
      "note": "$(json_escape "$PROBE_A_NOTE")",
      "raw_stdout": "$(json_escape "$PROBE_A_STDOUT")"
    }
  },
  "capability_os": {
    "product": "veklomd",
    "probe_b_firecracker_kvm": {
      "status": "$(json_escape "$PROBE_B_STATUS")",
      "assurance_label": "$(json_escape "$PROBE_B_ASSURANCE")",
      "gate_reason": "$(json_escape "$PROBE_B_GATE_REASON")",
      "fc_bin": "$(json_escape "${RESOLVED_FC_BIN:-ABSENT}")",
      "fc_kernel": "$(json_escape "${RESOLVED_FC_KERNEL:-ABSENT}")",
      "fc_rootfs": "$(json_escape "${RESOLVED_FC_ROOTFS:-ABSENT}")",
      "boot_duration_ms": ${PROBE_B_BOOT_MS},
      "exit_code": ${PROBE_B_EXIT_CODE},
      "missing_prerequisites": "$(json_escape "${PROBE_B_MISSING:-NONE}")",
      "note": "$(json_escape "$PROBE_B_NOTE")",
      "raw_log": "$(json_escape "$PROBE_B_LOG")"
    },
    "probe_c_ebpf_lsm_deny": {
      "status": "$(json_escape "$PROBE_C_STATUS")",
      "assurance_label": "$(json_escape "$PROBE_C_ASSURANCE")",
      "gate_reason": "$(json_escape "$PROBE_C_GATE_REASON")",
      "security_lsm": "$(json_escape "$LSM_LIST")",
      "btf_vmlinux": "$([ -r /sys/kernel/btf/vmlinux ] && echo PRESENT || echo ABSENT)",
      "missing_prerequisites": "$(json_escape "${PROBE_C_MISSING:-NONE}")",
      "note": "$(json_escape "$PROBE_C_NOTE")",
      "raw_log": "$(json_escape "$PROBE_C_LOG")"
    }
  }
}
EOF

cat > "$REPORT_MD" <<EOF
# VEKLOM Bare-Metal Silicon Proof Report

- **Captured UTC:** \`${CAPTURED_AT_UTC}\`
- **Host Environment Tier:** \`${ENVIRONMENT_TIER}\`
- **Kernel (\`uname -a\`):** \`${UNAME_A}\`
- **OS Release:** \`${OS_RELEASE_PRETTY}\`
- **CPU Flags (\`pku|ospke|vmx|svm|sev|tdx\`):** \`${CPU_FLAGS}\`
- **cgroup FS:** \`${CGROUP_FS}\` · **\`/dev/kvm\`:** \`${DEV_KVM_INFO}\` · **\`/dev/tpm*\`:** \`${DEV_TPM_INFO}\` · **\`bpftool\`:** \`${BPFTOOL_BIN:-ABSENT}\`

---

## 1. Recorded \`WSL2\` Baseline (Historical Reference — Never Bare-Metal)

| Metric | Recorded \`WSL2\` Baseline (\`${WSL2_BASELINE_DISTRO}\`, \`${WSL2_BASELINE_KERNEL}\`) |
| :--- | :--- |
| **Captured At** | \`${WSL2_BASELINE_CAPTURED_AT}\` |
| **\`mprotect(2x)\`** | \`p50: ${WSL2_BASELINE_MPROTECT_P50_US} us\`, \`p99: ${WSL2_BASELINE_MPROTECT_P99_US} us\`, \`max: ${WSL2_BASELINE_MPROTECT_MAX_US} us\` |
| **PKU Flags / \`pkey_alloc\`** | \`PKU_FLAGS=${WSL2_BASELINE_PKU_FLAGS}\`, \`pkey_alloc ${WSL2_BASELINE_PKEY_ALLOC}\` |

---

## 2. Protective Dome (\`veklom-sovereign-perimeter\`) — Probe A (\`WRPKRU\` vs \`mprotect(2x)\`)

- **Assurance Label:** \`${PROBE_A_ASSURANCE}\` · **Gate Reason:** \`${PROBE_A_GATE_REASON}\`
- **Status:** \`${PROBE_A_STATUS}\` (exit code \`${PROBE_A_EXIT_CODE}\`)
- **Source:** \`${RESOLVED_PKU_SRC:-SOURCE_NOT_FOUND}\`
- **Live \`mprotect(2x)\`:** \`${PROBE_A_MPROTECT_LINE}\`
- **Live \`WRPKRU(2x)\`:** \`${PROBE_A_WRPKRU_LINE}\`
- **PKU Enforcement:** \`${PROBE_A_ENFORCEMENT}\`
- **Note:** ${PROBE_A_NOTE}

---

## 3. CapabilityOS (\`veklomd\`) — Probe B (\`/dev/kvm\` Firecracker) & Probe C (\`eBPF/LSM\`)

### Probe B — \`/dev/kvm\` Firecracker microVM Boot
- **Assurance Label:** \`${PROBE_B_ASSURANCE}\` · **Gate Reason:** \`${PROBE_B_GATE_REASON}\`
- **Status:** \`${PROBE_B_STATUS}\` (exit code \`${PROBE_B_EXIT_CODE}\`, boot ms: \`${PROBE_B_BOOT_MS}\`)
- **Missing Prerequisites:** \`${PROBE_B_MISSING:-NONE}\`
- **Note:** ${PROBE_B_NOTE}

### Probe C — \`eBPF/LSM\` Deny Hook
- **Assurance Label:** \`${PROBE_C_ASSURANCE}\` · **Gate Reason:** \`${PROBE_C_GATE_REASON}\`
- **Status:** \`${PROBE_C_STATUS}\`
- **\`/sys/kernel/security/lsm\`:** \`${LSM_LIST}\`
- **Missing Prerequisites:** \`${PROBE_C_MISSING:-NONE}\`
- **Note:** ${PROBE_C_NOTE}
EOF

echo ""
echo "[Summary]"
echo "  Host Tier       : ${ENVIRONMENT_TIER}"
echo "  Protective Dome : Probe A (${PROBE_A_STATUS}) -> ${PROBE_A_ASSURANCE} [${PROBE_A_GATE_REASON}]"
echo "  CapabilityOS    : Probe B (${PROBE_B_STATUS}) -> ${PROBE_B_ASSURANCE} [${PROBE_B_GATE_REASON}]"
echo "  CapabilityOS    : Probe C (${PROBE_C_STATUS}) -> ${PROBE_C_ASSURANCE} [${PROBE_C_GATE_REASON}]"
echo "Reports written:"
echo "  JSON     : ${REPORT_JSON}"
echo "  Markdown : ${REPORT_MD}"
