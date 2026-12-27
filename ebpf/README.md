# VEKLOM Native eBPF for Windows Pipeline (`ebpf-for-windows`)

To maintain **Hypervisor-Protected Code Integrity (HVCI)** compliance on Windows 11 endpoints, CapabilityOS targets **Native eBPF Mode** rather than unsigned user-mode JIT (`eBPFSvc.exe`) or debug-only interpreter modes:

1. **Compile to ELF eBPF Bytecode**:
   ```powershell
   clang -target bpf -O2 -Werror -g -I "$env:EBPF_INC" -c ebpf\veklom_lineage_probe.c -o ebpf\veklom_lineage_probe.o
   ```
2. **PREVAIL Static Safety Verification** (proves zero infinite loops, zero invalid pointer dereferences, zero kernel memory corruption):
   ```powershell
   netsh ebpf show verification ebpf\veklom_lineage_probe.o
   ```
3. **HVCI-Compliant Native `.sys` Generation (`bpf2c` + Authenticode Sign)**:
   ```powershell
   bpf2c --bpf ebpf\veklom_lineage_probe.o --sys ebpf\veklom_lineage_probe.c.sys.c
   ```
   Compile with WDK + sign via Microsoft Artifact Signing / WHQL for HVCI enforcement.

User-space `veklomd` consumes events from `veklom_lineage_ringbuf` (`BPF_MAP_TYPE_RINGBUF`) via `ebpfapi.dll` (`ebpf_object_get_info_by_fd` / `bpf_ringbuf__new`).
