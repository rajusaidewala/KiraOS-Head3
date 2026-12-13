# Research Study 144: Linux 6.12+/7.0, Android 15–17 & Aluminium OS / Googlebook OS (10-Agent Live Cross-OS Synthesis)

- **Date:** 2026-12-13
- **Lane:** KiraOS Fleet Head-3 (`lane/head-3/rfc-synthesis-8b665ab`, 100% Local-First)
- **Scope:** 10 parallel live-internet studies (`142.1`–`142.10`) covering Linux 6.12+/7.0+, Android 15–17, ChromeOS / Aluminium OS (Googlebook OS), `crosvm`/pKVM, Binder/`memfd`/Waydroid, `io_uring`/verity, On-Device AI (`LiteRT` / `AVX2 INT8xINT8` + head-major KV), DRM-KMS/Vulkan explicit sync, and formal contracts/replayable fuzz gates.
- **10-Agent Mean Peer-Reward Score:** **94.10 / 100**
- **Architectural Invariants:** Pure ISO C11 (`-std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3 -Wvla`), `0 B` `.bss`, `0` stack frames `>= 64 KiB`, `2 MiB MADV_HUGEPAGE` (`include/kira_hugepage.h`), zero artificial `4 MiB` binary cap, zero wave-number jargon.

---

## 1. 10-Agent Scoreboard & Layer-3 KiraOS-First Inventions

| Study | Domain | Layer-3 C11 Invention | Score | Target Team / Path |
| :--- | :--- | :--- | :---: | :--- |
| `142.1` | Linux 6.12+/7.0 `sched_ext` (`scx_lavd`/`scx_bpfland`), MGLRU/PSI & `MADV_HUGEPAGE` | `kira_hp_sched_bridge` (PSI-coupled 2 MiB promotion vs. 4 KiB defer/shed) | **93** | Team 1 (`src/runtime/`) |
| `142.2` | Linux 7.0 Landlock ABI v5–v9 (`TSYNC`, `RESOLVE_UNIX`) & eBPF LSM | `kira_lsm_guard_eval` (0-float INT8 MAC syscall guard `< 10 us`, `< 128 B` stack) | **94** | Team 1 (`src/common/`) |
| `142.3` | ChromeOS Ash+Exo -> Aluminium OS / Googlebook OS (`SurfaceFlinger` + `skiavk`) | `KiraVK-Arena` (zero-browser 2 MiB `MADV_HUGEPAGE` Vulkan direct-scanout ring) | **94** | Team 2 / 6 (`src/compositor/`) |
| `142.4` | Android 15–17 16 KiB `PT_LOAD`/`RELRO`, ART Gen-CMC GC & MTE/HWASan | `kira_elf16k` (streamed 16 KiB ELF/APK validator, TBI-untagged, `<= 256 B` stack) | **95** | Team 3 (`src/runtime/`) |
| `142.5` | `crosvm`, Android AVF/`pKVM` (`EL2` stage-2) & `virtiofs`/`vhost-device-gpu` | `KiraVM` Dual-Gate Guard (`HOST`/`GUEST_PRIVATE`/`SHARED_DAX`/`SHARED_GPU` epoch FSM) | **93** | Team 5 (`src/vm/`) |
| `142.6` | Kernel `rust_binder`, `RpcSession` (`vsock`/TIPC), `ashmem`->`memfd` & Waydroid | `kira_capring` (monotonic sealed-capability zero-copy SPSC IPC ring, `0 B` `.bss`) | **94** | Team 1 / 3 (`src/common/`) |
| `142.7` | Linux 7.0 `io_uring` (`BPF_FILTER`, `IORING_OP_RECV_ZC` >4K) & `dm-verity`/`fs-verity` | `kzs_ring` (2 MiB `MADV_HUGEPAGE` verified slab ring, constant-time 32B digest check) | **95** | Team 7 (`src/pkg/`, `src/io/`) |
| `142.8` | Android AICore / LiteRT (replacing NNAPI) & Linux CPU `AVX2 INT8xINT8` | `Kira-KV8` (`vpmaddubsw+vpmaddwd` + contiguous head-major Q8_0 2 MiB KV arena) | **94** | Team 4 (`src/ai/kira_gemm.c`, `kira_kvcache.c`) |
| `142.9` | DRM-KMS Atomic, `linux-drm-syncobj-v1`, `commit-timing-v1` & SurfaceFlinger/HWC3 | `kira_pace_arbiter` (idle-gap target clamp + single-surface unsignaled `IN_FENCE_FD`) | **95** | Team 2 (`src/compositor/`) |
| `142.10` | Syzkaller LLM fuzzing, KUnit, Rust/C ABI (`Creusot`/`Verus`) & pKVM `CN` proofs | `kira_truss_gate` (`_Static_assert` ABI gate + 32-byte FNV-1a replayable witness ring) | **94** | Team 8 (`docs/contracts/`) |

---

## 2. Key Cross-OS Technical Findings & Adversarial Highlights

1. **Linux 6.12–7.0+ (`142.1`, `142.2`, `142.7`):**
   - `sched_ext` (`scx_lavd` / `scx_bpfland`) sits below `stop`/`dl`/`rt`/`fair`; `MADV_HUGEPAGE` + `defrag=madvise` can cause 20x startup stalls under buddy fragmentation, solved by PSI-gated promotion (`kira_hp_sched_bridge`) and one-shot `MADV_COLLAPSE`.
   - Landlock ABI v8 (`LANDLOCK_RESTRICT_SELF_TSYNC` in Linux 7.0) atomically closes the sibling-thread sandbox race, while ABI v9 (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`) closes pathname UNIX socket escapes.
   - `io_uring` 7.0 adds `IORING_REGISTER_BPF_FILTER` and >4 KiB `IORING_OP_RECV_ZC` buffers (+30% CPU efficiency); `dm-verity` disabled recursive FEC ($253^4$ CPU DoS) and fixed `decode_rs8` erasure bounds.
2. **Aluminium OS / Googlebook OS & Display Sync (`142.3`, `142.9`):**
   - Google merged ChromeOS and Android into Aluminium OS / Googlebook OS (shipped Oct 2026) using Android Kernel 6.x + `WindowManager`/`WM Shell` + `SurfaceFlinger`/`BLAST` + `RenderEngine` (`skiavk`), raising the floor to 8 GB RAM. KiraOS's zero-browser `KiraVK-Arena` avoids Binder/Zygote bloat via a 2 MiB `MADV_HUGEPAGE` direct-scanout ring.
   - Late-2026 Vulkan Wayland `commit-timing-v1` traces revealed multi-minute FIFO freezes when `wp_commit_timer_v1.set_timestamp` extrapolated across idle gaps; `kira_pace_arbiter` clamps targets to `[now, now + 4 * refresh_ns]` and restricts unsignaled `IN_FENCE_FD` latch to at most one ready primary plane.
3. **Android 15–17, Binder/`memfd` & `crosvm`/pKVM (`142.4`, `142.5`, `142.6`):**
   - Android 17 enforces 16 KiB `PT_LOAD` / `PT_GNU_RELRO` alignment fatally (`bionic.linker.16kb.app_compat.enabled fatal`), rolls out Generational CMC GC and `MemoryLimiter`, and unifies `-fsanitize=memtag`.
   - Mainline Linux 6.18 merged `rust_binder`, while Android's `ashmem`-to-`memfd` migration (`memfd_class` SEPolicy) removes out-of-tree `ashmem` dependencies for Waydroid.
   - `crosvm` decoupled `rutabaga_gfx` (`magma-gpu/rutabaga_gfx`), while `pKVM` enforces `EL2` stage-2 ownership and IOMMU reset invariants.
4. **On-Device AI & Formal Truss Contracts (`142.8`, `142.10`):**
   - Android deprecated NNAPI in favor of LiteRT / LiteRT-LM (CoW KV `Session`), while `llm.asm` proved Q8_0 weights + INT8 activations (`vpmaddubsw+vpmaddwd`) + contiguous head-major KV cache + 2 MiB huge pages (512x fewer TLB walks) deliver +35–54% decode speedups over scalar/FP32 paths. Directly informs `src/ai/kira_gemm.c` and `src/ai/kira_kvcache.c`.
   - `syzkaller` stateful namespace leaks (`net/sched`) and C/Rust FFI `SAFETY:` prose gaps motivate `kira_truss_gate` (`_Static_assert` ABI proofs + deterministic 32-byte FNV-1a witness ring feeding `docs/contracts/contract_proof.json`).

---

## 3. Verification & Next Synthesis Action

- **No repo C/JS source files were modified during this research schedule** (100% read-only research).
- **Direct Code Targets for Schedule #7 (`Synthesize KiraOS research to code`):**
  1. `src/ai/kira_gemm.c`: Add `AVX2 INT8xINT8` (`_mm256_maddubs_epi16` + `_mm256_madd_epi16`) fast path with ISO C11 fallback.
  2. `src/ai/kira_kvcache.c`: Migrate layout to head-major `[num_layers][n_kv_heads][block_size_tokens][head_dim]` backed by 2 MiB `MADV_HUGEPAGE`.
  3. `src/compositor/`: Integrate `kira_pace_arbiter` idle-gap target clamping into DRM-KMS/compositor pacing.
  4. `docs/contracts/contract_proof.json`: Record formal `kira_truss_gate` witness invariants.
