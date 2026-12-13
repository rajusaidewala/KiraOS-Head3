# KiraOS Clean-Room Engineering RFC: Local Archive & Cross-OS Kernel/Shell/Runtime Synthesis (`v0.1.0-alpha`)

- **Date:** 2026-12-13
- **Target Version:** `v0.1.0-alpha` (1-Year Flagship + Lifelong Evolution)
- **Synthesis Inputs:** Studies `138`–`141` (20-subagent clean-room inspection of `/working_dir/gold_research/extracted/` — `nt5src-master.zip` `302,535` entries, `windows_nt_3_5_source_code-master.zip` `63,218` entries, `win2k-master.zip` `27,454` entries, `MS-DOS-main.zip` `1,645` entries = `394,852` entries + live 2024–2026 Windows 11, macOS/iOS, Linux `6.12+`/`7.0`, Android `15–17`, and ChromeOS/Aluminium OS research) cross-checked against live `upstream/main` (`5e6b6bd`) and the verified 6-binary build (`2,247,320 B` = `2.143 MiB <= 4.000 MiB`, `make qa` `490/490 PASS`).
- **Decision:** **CONDITIONAL GO** — all 10 Layer-3 inventions in Studies `140`–`141` (**94.20/100** mean) and top `BUILD_NOW` items from Studies `138`–`139` (**86.00/100** mean) compile under pure ISO C11 (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`) with **`0 B` new `.bss`** and **zero new standalone `.c` files** (in-place module merges only).

---

## 1. Live Build & QA Baseline (`upstream/main` + `shell/package.json` ESM Fix)

| Binary | `.text` (B) | `.data` (B) | `.bss` (B) | Stripped ELF Size (B) | Cap / Status |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `build/kira-init` | 290,826 | 1,768 | 3,816 | 332,448 | Clean (`0` warnings) |
| `build/kira-run` | 486,778 | 6,112 | 1,160 | 548,080 | Clean (`0` warnings) |
| `build/kira-pkg` | 232,908 | 1,400 | 48 | 262,800 | Clean (`0` warnings) |
| `build/kira-ai` | 410,089 | 4,040 | 80 | 462,688 | Clean (`0` warnings) |
| `build/kira-compositor` | 271,789 | 5,024 | 32,768 | 316,144 | Clean (`<= 52,000 B` `.bss` gate) |
| `build/kira-ctl` | 284,432 | 1,904 | 4,160 | 325,160 | Clean (`0` warnings) |
| **Total (6 Binaries)** | **1,976,822** | **20,248** | **42,032** | **2,247,320 (`2.143 MiB`)** | **`1.857 MiB` headroom under `4.000 MiB`** |

- **QA & Security Gate (`make qa`):** **490 / 490 PASS** (`0 FAIL`, `0 SKIP`) after adding `shell/package.json` (`"type": "module"`) inside Head-3's `shell/*` lane, resolving the Node `v18.20.4` `node --check` CommonJS vs. ESM parse error across `shell/public/js/*.js` (`Checks 49b–83b` + `node --check kira-shell JS`).

---

## 2. Team 1–4 Execution Matrix (In-Place Merges, `0 B .bss`)

| Team / Head | Workstream & Invention | Studies & Score | Target Existing Modules (In-Place Only) | Key Cross-OS & 4 GB RAM Invariant | Est. `.text` / `.bss` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Team 1** | **Fast Syscall Batching & SUD Trap-Frame + `ERESOURCE` Starvation Guard** (`Kira-TrapSyscall-FastABI`, `R9`) | `140.1` (**94**), `139 R9` (**88**) | `src/init/kira_iouring.c`, `src/init/kira_seccomp.c` | Caller-allocated `kira_abi_batch_t` (16-slot ring), `kira_probe_user_ptr()`, 8 B CET `ssp` check, `fred_sw_evt` guard, reader-barrier `ERESOURCE` | `+6 KiB` / `0 B` |
| **Team 1** | **Per-Core Lockless RingTrace + Directory B+Tree Index + MGLRU/PSI Balance Set** (`Kira-WMI-ETW-RingTrace`, `Kira-NTFS-BTreeIndex`, `R3/R4`) | `140.4` (**94**), `140.3` (**94**), `138 R3/R4` (**84/86**) | `src/init/kira_audit_ring.c`, `src/init/kira_vfs.c`, `src/init/kira_psi.c` | `_Alignas(64)` per-core `local_seq` + `(prod - cons) + total <= cap` wrap guard; dual-key `(hash64, dir_seq)` leaf slots; PSI-driven ZRAM trim | `+8 KiB` / `0 B` |
| **Team 1** | **Epoch-Fenced USB-C/USB4 Power-Idle & EROFS/Verify-Before-Decompress** (`R5`, `R6`) | `138 R5` (**86**), `139 R6` (**86**) | `src/init/kira_usb_pm.c`, `src/pkg/kira_store.c` | Epoch-fenced selective suspend; dm-verity/fs-verity signature verification prior to LZ4/Zstd block decompression | `+4 KiB` / `0 B` |
| **Team 2 (Head-3)** | **Capability-Sealed Shell Namespace Tree & Frame-Budgeted Async Enumeration** (`Kira-Shell-NamespaceTree`) | `141.4` (**94**) | `shell/public/js/app_files.js`, `src/compositor/kira_compositor.c` (post-PR #2) | Fixed 16 B `kira_ns_cap_t` tokens (zero `UNALIGNED` PIDLs), out-of-process `kira_band_slot_t` heartbeat, `frame_budget_us` async tree walk | `+4 KiB` / `0 B` |
| **Team 2 (Head-3)** | **Checked 28.4 Path Arena + Hybrid SDF/4×4 Tile Rasterizer** (`R8`) | `139 R8` (**86**) | `src/compositor/kira_renderer.c`, `src/compositor/kira_damage.c` | Fixed-point 28.4 checked coordinates, zero-alloc stack tile rasterizer, zero Haswell blur regressions | `+5 KiB` / `0 B` |
| **Team 3 (Head-2)** | **16 KiB Sparse VAD Tree + Capability-Sealed COM ROT + Per-Session CSR Broker** (`Kira-VADTree-SparseVM`, `Kira-COM-ROT-Activation`, `Kira-Win32BaseSrv-CSR`) | `140.2` (**95**), `141.2` (**94**), `140.5` (**95**) | `src/runtime/nt/kira_vm.c`, `src/runtime/nt/kira_com.c`, `src/runtime/nt/kira_csr.c` (coordinate with PR `#4`) | `KIRA_PAGE_SHIFT = 14` (16 KiB VPNs) + `KIRA_VAD_PLACEHOLDER` commit check; $O(1)$ `causality_mask` STA cycle rejection; `KIRA_ATOM_PER_PROC_CAP = 32` | `+9 KiB` / `0 B` |
| **Team 3 / 1** | **Fail-Closed Auth Watchdog, Paced TCP/IP Arena & Sealed Exec Env** (`Kira-GINA-AuthSession`, `Kira-TCPIP-PacingStack`, `Kira-DOS-CMD-ExecEnv`) | `141.1` (**93.5**), `141.3` (**94.5**), `141.5` (**94**) | `src/init/kira_auth.c`, `src/init/kira_net_policy_fd.c`, `src/ctl/kira_ctl.c` | Monotonic `sas_seq` + `kira_secure_zero()` on suspend; 511-slot 1 ms wheel + EDT `next_tx_ns` + SipHash SYN cookies; CRC32C out-of-band MCBs | `+8 KiB` / `0 B` |

---

## 3. Open PR Coordination & Kill List

1. **Multi-Head PR Coordination (`shubhamdwi110/KiraOS`):**
   - **PR `#2` (`rajusaidewala` / Head-3):** `lane/head-3/compositor-shell-suite` — keep Head-3 C/JS code edits isolated here; do **not** touch `src/runtime/nt/*` or `src/runtime/android/*` (Head-2 PRs `#3` and `#4`).
   - **PR `#4` (`CamByZ54` / Head-2):** `lane/head-2/runtime-core-upgrades` — directly targets `Studies 140–141` runtime upgrades; Head-3 will integrate `Kira-Shell-NamespaceTree` (`141.4`) and `R8` (`139`) cleanly on `shell/*` + `src/compositor/*`.
2. **Explicit Kill List (Do NOT Implement):**
   - Literal x86 `INT 2Eh` / `INT 21h` / NTVDM / inline MCB paragraph headers in user address space.
   - `UNALIGNED` `#pragma pack(1)` variable-length PIDL pointers or in-process untrusted `CLSCTX_INPROC_SERVER` shell bands.
   - Unbounded `ZeroMemory` on auth secrets (must use barriered `explicit_bzero` / `kira_secure_zero`), global `SequencePtr` atomic counters across cores, or new `.bss` globals.
   - Heavy Haswell blur shaders or wave-number jargon (`W45`, `W49`, `N230`) in new identifiers, UI strings, or docs.
