# KiraOS Clean-Room 10-Architect Research-to-Code Synthesis RFC (`v0.1.0-alpha`)

- **Date:** 2026-12-13
- **Baseline Commit:** `upstream/main` `8b665ab` (`feat(core,compositor,shell): ship Team 1 core subsystems, SIP gate fixes, Team 2 font atlas & HiDPI shell polish, and Studies 140-141`)
- **Synthesis Inputs:** `docs/research/QNA_INDEX.md` Studies `136`–`141` (`136`–`137` Cross-OS Live, `138`–`141` 2.4 GB Local Archive + Cross-OS Q&A) synthesized by **10 parallel architect subagents** across Teams 1–4.
- **Decision:** **CONDITIONAL GO** — Release `v0.1.0-alpha` is gated on resolving the **2 remaining `make qa` failures (`498/500` -> `500/500`)** via `shell/package.json` (`{"type": "module"}`, staged in PR `#6`) and enforcing the sequential PR merge order (`#6 -> #2`, `#3 -> #4 -> #5`) with zero new `.c` files and `0 B` new `.bss`.

---

## 1. Live Codebase & ELF Baseline (`upstream/main` `8b665ab`)

| Binary | `.text` (B) | `.data` (B) | `.bss` (B) | Stripped ELF (B) | Gate / Headroom |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `build/kira-init` | 357,529 | 2,568 | 3,816 | 408,488 | Clean (`-Werror -D_FORTIFY_SOURCE=3 -Wvla`) |
| `build/kira-run` | 486,778 | 6,112 | 1,160 | 548,080 | `.bss <= 4,096 B` (`2,936 B` headroom, Check 104b) |
| `build/kira-pkg` | 232,908 | 1,400 | 48 | 262,800 | Clean |
| `build/kira-ai` | 410,089 | 4,040 | 80 | 462,688 | `DT_NEEDED` locked to `libc.so.6,libm.so.6` (Check 103a) |
| `build/kira-compositor` | 283,187 | 5,024 | 32,768 | 325,008 | `.bss <= 52,000 B` (`19,232 B` headroom, Check 106b) |
| `build/kira-ctl` | 351,994 | 2,552 | 4,160 | 401,248 | Clean |
| **Total (6 Binaries)** | **2,122,485** | **21,696** | **42,032** | **2,408,312 (`2.297 MiB`)** | **`1.703 MiB` (42.6%) headroom under `4.000 MiB`** |

- **`make qa` Baseline:** **498 / 500 PASS** (`2` FAIL: `scripts/kira-security-gate.sh` & `node --check kira-shell JS` on `shell/public/js/*.js` ES modules under Node `v18.20.4`; resolved to **500/500** by `shell/package.json` `{"type": "module"}`).

---

## 2. 10-Architect In-Place C11 Synthesis Matrix (Zero New `.c` Files, `0 B` New `.bss`)

| Architect | Team / Lane | Target Files (In-Place Only) | Core Structs, APIs & Cross-OS Invariants | Est. `.text` / `.bss` | Parity & QA Gates |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | Team 1 Syscall ABI | `kira_fault_bridge.{h,c}`, `kira_proc_sandbox.{h,c}`, `kira_iouring.{h,c}`, `kira_boot_handoff.{h,c}` | `_Alignas(64) kira_trap_snapshot_t`, `kira_sud_gate_t`, starvation-free `kira_rwlock_t` (recursive-reader check), `kira_psb_bind_iouring()` epoch drain, `verified_boot.reserved` ABI flags | `+2.6–3.4 KiB` / `0 B` | Linux 7.0 SUD + `io_uring` drain, Win11 `KILL_ON_CLOSE`/CET, Darwin Jetsam + `audit_token` |
| **A2** | Team 1 Security & Trace | `kira_trace_ring.{h,c}`, `kira_sip_gate.{h,c}`, `kira_proc_sandbox.{h,c}` | `kira_trace_verify_record_bounds()` (SHM tamper guard), `kira_trace_emit_sec_event()`, `_Atomic uint32_t active_core_mask`, NFC path folding before `kira_sip_is_protected_normalized()`, `KIRA_PSB_FLAG_BREAKAWAY_FORBID` + `kira_psb_proc_signal_gated()` | `+2.8–4.2 KiB` / `0 B` | `kira_trace_ring_selftest()`, `kira_sip_gate_selftest()`, NFD smuggling & `BREAKAWAY_FORBID` tests |
| **A3** | Team 1 Storage & Net | `kira_blk_cache.{h,c}`, `kira_store.{h,c}`, `kira_net_policy_fd.{h,c}` | `kira_blk_cache_trim_clean()` + redacted `trace_ring` on `-EIO`/CRC; `kira_utf_fname_fold(..., KIRA_FNAME_POLICY_CROSS_OS)` in `kira_store` & `unix_path_is_safe()`; `kira_store_verify_manifest_pki()` (Ed25519/ML-DSA-65) | `+2.4–3.8 KiB` / `0 B` | `F_BARRIERFSYNC`/`F_FULLFSYNC`, `RWF_ATOMIC`, Landlock v6+ UNIX block, VU#604762 parity |
| **A4** | Team 1 Power, USB & PSI | `kira_mglru_psi.{h,c}`, `kira_power_tree.{h,c}`, `kira_usbc.{h,c}`, `kira_clock_sched.c`, `kira_dev_tree.c` | `kira_mglru_psi_ctx_t` (4-gen ring, `1500/1000 bp` Tiers 1–2, compositor/audio protected), `KIRA_PWR_VETO_USBC_ACTIVE`/`USB4_TUNNEL`, `kira_usbc_pm_port_t` monotonic `gen_epoch` + `KIRA_USBC_QUIRK_NO_RTD3` | `+4.5–6.5 KiB` / `0 B` | 4 GB RAM PSI ramp (`1500/1000 bp`), stale `gen_epoch` timer drop, USB4 `S0IX_SLEEP` veto |
| **A5** | Team 2 / Head-3 Shell | `shell/package.json`, `shell/public/js/{app_files.js,dock_topbar.js}`, `shell/server/kira_bridge.mjs` | `{"type": "module"}` in `shell/package.json`; `KiraPortalPicker` (scoped grants/TTL), `KiraReversibleTrie` + `KIRA_PRIVACY_MASK`, 60s-TTL RAM clipboard, `0 B` `.bss` `kira_ipc_codec.c` bridge alignment | `0 B` ELF / `0 B` | Fixes `node --check` on 10 ES-module JS files -> **`make qa` 500/500 PASS**; macOS/Win11/Aluminium parity |
| **A6** | Team 2 / Head-3 Compositor | `kira_sdf_gfx.{h,c}`, `kira_font_atlas.c`, `kira_compositor.c`, `kira_drm_atomic.c`, `kira_color_pipe.c` | Checked 28.4 `kira_fx28_4_t` (`±(1<<26)` clamp, `int64_t` deltas), 256 B stack `kira_path_arena_t`, `ksdf_raster_bezier_4x4()`, `wp_fractional_scale_v1` `1/120` atlas tiering, `VRR_ENABLED=0` desktop default + `DRM_MODE_ATOMIC_TEST_ONLY` 3-miss fallback, dynamic `edr_headroom` | `+4.5–6.2 KiB` / `0 B` | `ksdf_selftest()`, `kira_font_atlas_selftest()` (`1.0x–2.0x`), `kira_compositor_w39_selftest()`, `.bss == 32,768 B` |
| **A7** | Team 3 / Head-2 Sparse VM & CSR | `kira_proto_vm.{h,c}`, `kira_pe.{h,c}`, `kira_t3_run_wiring.c` (post-PR `#4/#5`) | `kira_pvm_vad_t` (`committed_bytes`, 16 KiB/64 KiB `gran_shift`, `KIRA_PVM_FLAG_SPARSE`), 8-way `max_gap_pages` index, `kira_pvm_reserve/commit/decommit` fail-closed quota, `kira_pe_csr_broker_t` (32-slot ring + `kira_obj_table_t`) | `+2.8–3.6 KiB` / `0 B` | Android 16 KiB `PT_LOAD`/`PT_GNU_RELRO` gate (`kira_art16_gate.c`), Win11 64 KiB `MEM_RESERVE` + W^X/`SEALED` |
| **A8** | Team 3 / Head-2 Apple & Exec | `kira_dyld4_fixups.c`, `kira_macho.c`, `kira_seclave_vault.c`, `kira_apfs_clone.c`, `kira_ipa.c`, `kira_mac_bundle.c`, `kira_ctl_main.c` | Stack `kira_fixup_ctx_t`, monotonic chained fixup strides + `__builtin_add_overflow`, `mseal()` `__DATA_CONST`, dual-`memfd` `MAP_JIT` W^X, `mlock`+`MADV_DONTDUMP` keybags (`kira_vault_shred_epoch()`), `.ipa` Central-Dir Zip-Slip & `cryptid==1` checks | `+8.5 KiB` / `0 B` | `kira_dyld4_fixups_bounds_selftest()`, `kira_ipa_loader_selftest()`, `kira-ctl apple-audit --json`, Win11 `KIPC` seal-on-send |
| **A9** | Team 4 KiraAI & NLS | `Makefile` (link `kira_utf_nls.c` & `kira_pki_trust.c` into `kira-ai`), `kira_arg_sanitize.c`, `kira_filtered_rag.c`, `kira_mcp_pin.c`, `kira_cap_delegate.c`, `kira_ai.c` | `kira_utf_cursor_t` (RFC 3629 DFA), `kira_utf_normalize()` (Devanagari nukta + UAX #15), `kira_utf_fname_fold()`, `kira_pki_verify_chain(KIRA_PKI_DOMAIN_IPC_SERVICE)`, 250 ms async Aluminium intent timeout (`< 2 ms` deterministic) | `+26–31 KiB` / `0 B` | `kira_utf_nls_selftest()`, `kira_pki_trust_selftest()`, VU#604762 parity, `kira-ai` `.bss == 80 B`, 4 GB RAM `<= 4 KiB` frames |
| **A10** | Release & PR Governance | `Makefile`, `scripts/kira-security-gate.sh` | Projected 6-binary ELF total: **`~2.46–2.47 MiB` (`<= 4.000 MiB`, `~1.53 MiB` headroom)**; `.bss` locked at **`42,032 B`**; sequential PR merge order (`#6 -> #2`, `#3 -> #4 -> #5`) with non-overlapping Check `107+` IDs | Budget Gate | `make all`, `make test`, `make audit-reachability`, `make qa` (`500/500`), Checks `103a/104b/106a/106b` |

---

## 3. PR Coordination & Hard Kill List

1. **Sequential Merge Order (`shubhamdwi110/KiraOS`):**
   - **Head-3 (`shell/*`, `src/compositor/*`):** Merge **PR `#6`** (`shell/package.json` ESM fix + research docs; resolve Study `140/141` filename numbering if needed against `8b665ab`) first, then rebase **PR `#2`** onto `upstream/main`.
   - **Head-2 (`src/runtime/*`):** Merge **PR `#3` -> PR `#4` -> PR `#5`** sequentially, assigning non-overlapping `scripts/kira-security-gate.sh` Check `107+` IDs and running `make qa` after each.
2. **Hard Kill List (Reject Immediately):**
   - Tagging `v0.1.0-alpha` with `< 100%` `make qa` (`498/500` is a **blocker**).
   - Any new standalone `src/**/w47_*.c` or `w48_*.c` files (Checks `102a/104a/105a`), `/working_dir/` paths (Check `1`), `v3.` strings (Check `2`), or gaming gimmicks in `shell/public/js/` (Checks `103b/106a`).
   - Any `.bss` increase (`> 42,032 B` total, `> 52,000 B` in `kira-compositor`, `> 4,096 B` in `kira-run`), extra `kira-ai` `DT_NEEDED` dependencies beyond `libc.so.6,libm.so.6`, or 6-binary ELF total `> 4.000 MiB`.
