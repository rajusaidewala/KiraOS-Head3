# Study 146 — Windows 30-Year Evolution (NT 3.5/XP -> Windows 11 24H2–26H1/26H2 & Wine 11/Proton)

**Date:** 2026-12-13 | **Fleet:** Head-3 (`lane/head-3/rfc-synthesis-8b665ab`) | **Mean Peer-Reward Score:** **94.15 / 100**
**Scope:** 10 parallel live-internet studies (`146.1`–`146.10`) synthesizing Windows 30-year evolution (1994–2026) into Layer-3 KiraOS-First ISO C11 invariants (zero `>= 64 KiB` stack frames, 2 MiB `MADV_HUGEPAGE`, formal contracts, zero wave-number jargon, NO 4 MiB cap).

---

## Executive Summary & Scoreboard

| Study | Domain | Layer-3 KiraOS-First Invention | Key Invariant / Hardware Path | Score |
| :--- | :--- | :--- | :--- | :---: |
| **146.1** | Kernel, ALPC, VBS/HVCI & Rust (`win32kbase_rs.sys`, 26H1 Bromine) | `kira_alpc_vtl_ring` | Epoch-stamped capability-sealed IPC ring, 2 MiB `MADV_HUGEPAGE`, unbounded capacity | **95.0** |
| **146.2** | Memory Manager, `VirtualAlloc2`, 2 MiB Large Pages & VSM Enclaves | `kira_vad_huge_slab` | Disjoint 2 MiB extent table + VTL1-style `SEALED` epoch immutability | **94.0** |
| **146.3** | DWM, DirectComposition, MPO & WDDM 3.2 GPUVM / Native Fences | `kira_plane_lease` | Deterministic MPO vs Composed fallback + timeout lease reaping in 2 MiB arena | **95.0** |
| **146.4** | ReFS BlockClone, Dev Drive, DirectStorage 1.4 & BypassIO / Native NVMe | `kira_bpio_clone` | Per-handle filter veto attribution + unbounded `uint64_t` CoW extent clone | **94.0** |
| **146.5** | Credential Guard (`LSAIso`), Hello ESS, AppContainer & Smart App Control | `kira_ct_lease_guard` | 0-float constant-time 32-B capability MAC + monotonic `exposed_flag` | **94.0** |
| **146.6** | Winsock/WSK, `msquic` 2.6.2, LEDBAT++ (60 ms), RACK-TLP & XDP | `knet_l3_paced_arbiter` | `O(1)` HyStart++ + LEDBAT++ + RACK-TLP congestion arbiter, 0 B `.bss` | **94.0** |
| **146.7** | WASAPI (`IAudioClient3`), MIDI 2.0 UMP & TSF/`ctfmon.exe` Security | `Kira-CapAudioInput` | Capability-token + integrity-floor SPSC audio/UMP/IME ring, `< 128 B` stack | **93.0** |
| **146.8** | Intel Thread Director (EHFI), Modern Standby (S0ix/DRIPS) & WinML/MCDM NPU | `kira_hpc_ring` | 2 MiB `MADV_HUGEPAGE` EHFI + DRIPS epoch coalescing + MCDM NPU queue | **94.0** |
| **146.9** | PE/COFF, ARM64EC/Arm64X, Prism JIT (`xtajit64.dll` AVX2) & `/dev/ntsync` | `KiraHybridDispatch` | Pre-validated dual-view relocation slot table + `O(1)` 64-bit wait bitmask | **94.5** |
| **146.10** | ETW Flight Recorder, WPR/WPA MCP, Driver Verifier, CodeQL & `windows-drivers-rs` | `Kira-FlightABI-Recorder` | 64-B cache-aligned lock-free per-CPU ring + inline ABI/IRQL contract gate | **94.0** |
| **Mean** | **10 Subsystems (NT 3.5 -> Windows 11 24H2–26H2)** | **10 Pure ISO C11 Primitives** | **0 `>= 64 KiB` stack frames, NO 4 MiB cap, 2 MiB `MADV_HUGEPAGE`** | **94.15** |

---

## Key Architectural Findings & Actionable KiraOS Synthesis Targets

1. **Kernel & IPC (`146.1`, `146.5`, `146.10`):** Even with UEFI-locked VBS/HVCI and `win32kbase_rs.sys` in 24H2/25H2 (and 26H1 Bromine build 28000 for Snapdragon X2/N1X), VTL0 ALPC races (`CVE-2026-83917`, `CVE-2026-85880`) and TSF/CTF ALPC marshaling (`CVE-2026-96022`) still yield local EoPs/infoleaks. Furthermore, WDK > 26017 dropped SDV for CodeQL, leaving Rust/C FFI (`windows-drivers-rs`) ABI invariants unverified at compile time.
   - *KiraOS Target:* Enforce formal `contract_proof.json` ABI/IRQL gates (`Kira-FlightABI-Recorder`), constant-time capability leases (`kira_ct_lease_guard`), and epoch-stamped lock-free IPC rings (`kira_alpc_vtl_ring`).
2. **Memory, Storage & HugePages (`146.2`, `146.4`, `146.8`):** `VirtualAlloc2` 2 MiB `MEM_LARGE_PAGES` cuts TLB miss rates sharply (e.g., 12% -> 0.3% on large scans) but is non-pageable and can starve Windows Memory Compression; Native NVMe (`KB5066835`) removes `StorNVMe` SCSI translation (+80% 4K IOPS, -45% CPU/IO), while DirectStorage 1.4/Zstd GA (Dec 2026) and BypassIO remain fragmented from ReFS BlockClone.
   - *KiraOS Target:* Back `kira_kvcache.c` and runtime arenas with `2 MiB MADV_HUGEPAGE` (`include/kira_hugepage.h`) and disjoint extent descriptors with no 4 MiB cap.
3. **Compositor, GPUVM & Scheduling (`146.3`, `146.8`, `146.9`):** WDDM 3.2 Native GPU Fences and User-Mode Work Submission remove `Dxgkrnl` from the submission hot path while retaining TDR preemption; however, silent DWM MPO-to-Composed fallbacks still cause 4K60 flicker/latency jumps. Windows ML (WinML) + ONNX Runtime + MCDM replaced DirectML for 40+ TOPS NPUs, and Wine 11.0 `/dev/ntsync` + `futex_waitv()` eliminated `wineserver` IPC wait bottlenecks.
   - *KiraOS Target:* Adopt explicit MPO vs. Composed lease return codes (`kira_plane_lease`), `O(1)` bitmask multi-wait evaluation (`KiraHybridDispatch`), and DRIPS-style background coalescing (`kira_hpc_ring`).
4. **Networking & Audio/Input (`146.6`, `146.7`):** `msquic` 2.6.2 integrates `AF_XDP` XSK maps (`xdp.sys`) for zero-copy UDP/QUIC, LEDBAT++ uses a 60 ms queueing-delay target, and Windows 11 25H2's default recording Signal Enhancement APO + 1 ms WASAPI wakeups complicate low-latency audio alongside Feb 2026 Windows MIDI Services (UMP).
   - *KiraOS Target:* Keep `0 B .bss` `O(1)` congestion/pacing state (`knet_l3_paced_arbiter`) and capability-sealed SPSC audio/IME rings (`Kira-CapAudioInput`).

---

## Primary Sources (2024–2026)
- Microsoft Learn: `VirtualAlloc2`, VBS/VSM Enclaves (26100.2314+), WDDM 3.2 Native GPU Fences & User-Mode Work Submission, TDR, BypassIO, ReFS BlockClone, Dev Drive, Credential Guard, Windows ML / MCDM, Arm64EC / Prism (`xtajit64.dll` AVX2 KB5066835), ETW MCP (July 2026), SDV Deprecation -> CodeQL WHCP.
- Servicing & CVEs: `KB5071844`, `KB5057781`, `KB5066835`, `KB5130741` (ReFS removable media), `CVE-2026-83917`, `CVE-2026-85880`, `CVE-2026-96022`.
- Open-Source / Standards: `microsoft/msquic` v2.6.2, `microsoft/xdp-for-windows` (eBPF v0.21.0), IETF `draft-irtf-iccrg-ledbat-plus-plus-06` (Jan 2026), RFC 9840 (`rLEDBAT`), RFC 9406 (`HyStart++`), RFC 8985 (`RACK-TLP`), Wine 11.0 (`/dev/ntsync` + WoW64).
