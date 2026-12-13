# Study 148: KiraAI Self-Reward Research Cycle (`src/ai/` — 7 Researchers + 3 Adversarial Critics)

- **Schedule**: #9 (`58020521-5040-46a6-935c-f9811fcda210`)
- **Branch**: `lane/head-3/rfc-synthesis-8b665ab`
- **Scope**: `/working_dir/c_600cf50fe8199d26/KiraOS/src/ai/*.c` (**60 TUs, 55,230 LOC**, `462,688 B` `build/kira-ai`, `80 B` `.bss`, `0 B` static array `.bss`)
- **Researcher Proposal Mean**: **92.57 / 100** (`R1`–`R7`)
- **3-Critic Live Audit Mean**: **65.90 / 100** (`C1` Perf/Bloat, `C2` Security/Bounds, `C3` Consolidation/Determinism)

---

## 1. 3-Critic Live Codebase Scorecard (`0–100`)

| Domain | Critic C1 (Perf/Bloat) | Critic C2 (Security) | Critic C3 (Consolidation) | Domain Mean | Primary Action |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `SpecDecode` | 66 | 91 | 76 | **77.67** | Couple `kira_xgram_t` DFA to draft filter + `kira_sam_push` ring |
| `GEMM/Quant` | 48 | 95 | 74 | **72.33** | 4-row AVX2 INT8 matvec + vectorize `Q4_K`/`MXFP4`/`IQ4_NL` (`6 -> 2` quant TUs) |
| `GGUF/Tok` | 62 | 68 | 73 | **67.67** | Fix `F_SEAL_WRITE` (`P0`) + cumulative tensor overflow + merge `kira_tok.c`/`kira_bpe.c` |
| `RAG/Bi` | 49 | 78 | 69 | **65.33** | Add `scope_mask` to `kira_rag_index.c` (`P1`) + 1-bit RQ->INT8 rescore + Hinglish phonetic fold |
| `KV/Memory` | 58 | 74 | 62 | **64.67** | Add `ns_id` + `kvc_secure_zeroize` (`P1`), `Q4_0`/`Q8_0` head-major hugepage slab (`5 -> 2` KV TUs) |
| `Security` | 52 | 62 | 71 | **61.67** | Fix unkeyed `kira_w42_capgate_authorize` (`P0`), CaMeL PC taint stack, shared SHA-256 |
| `Daemon/UX` | 38 | 60 | 58 | **52.00** | Wire `kira_mcp_route_plain_tainted` (`P0`), break `~115 KiB` stack chain, `epoll(EPOLLRDHUP)` |

---

## 2. Adversarial Critic P0/P1 Findings (Must Fix Before Merge)

### P0 — Critical Security & Integrity Gaps (Critic C2)
1. **Live MCP Router Bypasses Taint/Origin/Receipt Guards (`kira_ai.c:2781-2830, 3165, 3323, 6112`)**: `kira_mcp_route()` calls `kira_mcp_route_plain()` directly instead of `kira_mcp_route_plain_tainted()` / `kira_mcp_origin_check_dispatch()` / `kira_mcp_route_with_receipt()`, and triggers `kira_execute` via substring matching (`2126-2135`).
2. **Forgable Capability Tokens (`kira_w42_capgate.c:5-11, 96-103, 206-236`)**: `nonce_tag` uses unkeyed SplitMix64 and `kira_w42_capgate_authorize()` only checks `tok->nonce_tag == 0ULL` with no MAC verification.
3. **Missing `F_SEAL_WRITE` / Seal Checks on GGUF `mmap` (`kira_gguf.c:1791-1852, 1871-1902`; `kira_ai.c:3283`)**: `kira_gguf_open_mmap_fd()` checks only `F_SEAL_SHRINK` (omitting `F_SEAL_WRITE`), and `kira_gguf_open_mmap()` skips `F_GET_SEALS` entirely (`SIGBUS` risk).

### P1 — High Security, Stack & Determinism Gaps (Critics C1, C2, C3)
4. **~115 KiB Concurrent Daemon Stack Chain (`kira_ai.c:3332, 2024`; `kira_undo_wal.c:488`)**: Single-function max is `< 64 KiB` (0 individual breaches), but `main` (~28 KiB) -> `kira_ai_run_daemon` (42.66 KiB) -> `kira_mcp_route_plain` (29.98 KiB) -> `kira_mcp_build_tool_result` (14.53 KiB) hits ~115 KiB; `kira_undo_wal_selftest` allocates 41.04 KiB on stack.
5. **Cross-Session KV & RAG Leaks (`kira_kvcache.c:22-47, 420-450, 553-592`; `kira_rag_index.c:436-470`)**: `kira_kvcache.c` lacks `ns_id` isolation in `kvc_hash_lookup()` and omits `kvc_secure_zeroize()` in `kvc_decref_block()`; `kira_rag_index.c` lacks `scope_mask` filtering.
6. **Stack Over-Read & Tripwire Blind Spot (`kira_barge_ux.c:181, 307-340`; `kira_tripwire.c:41-42, 70-77`)**: `sanitize_field()` can read past `char tmp[256]` when `dst_cap > 256 + KIRA_TRUNC_SUFFIX_LEN`; `kira_tripwire_ingest_read()` skips middle bytes of large reads and misses `< 24 B` secrets.
7. **Deterministic `libm` Leakage (`kira_ctx_compact.c:378-408`; `kira_moe_router.c:18-91`)**: `log1pf()`/`expf()`/`exp()` used in victim-selection and routing tie-breakers.

---

## 3. Researcher Proposals (`R1`–`R7`, Mean `92.57 / 100`)

| ID | Domain | Researcher Proposals (0 B `.bss`, `< 64 KiB` Stack) | Self-Reward | Verdict |
| :--- | :--- | :--- | :---: | :--- |
| `148.1` (`R1`) | `GEMM/Quant` | `kira_gemm_int8_matvec4_avx2` (4-row tiled activation reuse, -75% `x` loads) + 0-float AVX2 `vpshufb`/`vpmaddubsw` for `MXFP4`/`IQ4_NL`/`Q4_K` | **94 / 91** | **BUILD_NOW** |
| `148.2` (`R2`) | `KV/Memory` | Head-major `Q8_0`/`Q4_0` KV-slab + fused `kira_fa2_forward_paged_gqa_q8`/`_q4` + `pinned_sink`/`taint_ns` + `kira_rkv_slab_t` hugepage index | **94** | **BUILD_NOW** (merge P1 fixes) |
| `148.4` (`R4`) | `GGUF/Tok` | `kira_gguf_shard_win_slide` (`MADV_DONTNEED`/`WILLNEED` + `RWF_DONTCACHE`) + cumulative tensor span check + quarter-wave RoPE LUT + $O(1)$ BPE index list | **93** | **BUILD_NOW** (closes `CVE-2025-53630`) |
| `148.5` (`R5`) | `Security` | `kira_camel_pc_stack_t` (68 B implicit control-flow taint) + `kira_preexec_verify_arg_provenance` + `kira_mcp_scan_manifest_poisoning` + `kira_output_guard_ingest_to_camel` | **93** | **BUILD_NOW** (wire to live `kira_mcp_route`) |
| `148.7` (`R7`) | `Daemon/UX` | Per-stream `epoll(EPOLLRDHUP)` abort gate + AG-UI `run_error` abort framing + `kira_ai_sched_rebalance_thermal` P/E-core migration w/ hysteresis | **92** | **BUILD_NOW** (replaces global `g_kira_ai_abort_epoch`) |
| `148.3` (`R3`) | `SpecDecode` | `kira_sd_xgram_draft_filter` + 8 B `kira_grammar_dfa_snap_t` + chunked 512 B stack bitset + sliding `kira_sam_push` + cycle-safe `kira_sd_hybrid_propose` | **91** | **BUILD_NEXT** |
| `148.6` (`R6`) | `RAG/Bi` | Lazy `delta_dirty_words` + 3x oversampled 1-bit RQ->INT8 rescore (`kira_filtered_rag.c`) + `KIRA_FP_OBJ_VOL` up/down fix + `fp_phonetic_fold` post-taint | **91** | **BUILD_NEXT** (add `scope_mask` to `kira_rag_index.c`) |

---

## 4. TU Consolidation Roadmap (`60 -> 42` TUs, `-18` TUs)

- **Kill Wave-Bridge TUs (`-3`)**: Retire `kira_t4_ai_wiring.c`, `kira_t4_w42_wiring.c`, `kira_w45_t4_bridge.c` (move selftests to `tests/`).
- **Extract Inline Selftests & Deduplicate SHA-256**: Move ~2,273 lines (`kira_ai.c:3846-6119`) out to `tests/ai_selftest.c`; replace 8 duplicate `sha256_init` copies with `kira_crypto.h`.
- **Merge Fragmented Subsystems (`-15`)**:
  - KV (`-3`): fold `kira_turbo_kv.c` -> `kira_paged_kv_quant.c`; fold `kira_w45_mla_cache.c` + `kira_radix_sink_kv.c` -> `kira_kvcache.c` (with `2 MiB MADV_HUGEPAGE`).
  - Quant & LoRA (`-3`): merge `kira_w42_bitpack158.c` + `kira_w45_mxfp4_kernels.c`; merge `kira_quant_iq4.c` + `kira_quant_q4k.c`; fold `kira_lora_mux.c` -> `kira_lora.c`.
  - Security (`-3`): fold `kira_w42_capgate.c` -> `kira_cap_delegate.c`; `kira_quarantine.c` -> `kira_ifc.c`; `kira_tripwire.c` -> `kira_output_guard.c`.
  - SpecDecode/Schema/Tok/RAG/UX (`-6`): fold `kira_suffix_spec.c` -> `kira_spec_decode.c`; `kira_xgram_mask.c` -> `kira_schema.c`; `kira_tok.c` -> `kira_bpe.c`; `kira_w42_graph_bm25.c` -> `kira_search.c`; `kira_filtered_rag.c` -> `kira_rag_index.c`; `kira_w42_stream_ux.c` -> `kira_barge_ux.c`.
