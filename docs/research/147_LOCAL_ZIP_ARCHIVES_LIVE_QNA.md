# Study 147: Local ZIP Archives Cross-OS Live Q&A (`nt5src`, `nt3.5`, `MS-DOS`)

- **Schedule**: #8 (`3a42891-5cf8-420e-81ca-280a7929dd31`)
- **Branch**: `lane/head-3/rfc-synthesis-8b665ab`
- **Archives Inspected**: `/working_dir/gold_research/extracted/` (`nt5src-master.zip`, `windows_nt_3_5_source_code-master.zip`, `MS-DOS-main.zip`)
- **Architecture Constraints**: C11 (`-std=c11 -O2 -D_FORTIFY_SOURCE=3 -Wvla -Wall -Wextra -Werror`), `0 B` `.bss`, `2 MiB MADV_HUGEPAGE` slab support, `< 64 KiB` stack frames, `0-float` deterministic integer/fixed-point paths.
- **Mean Peer-Reward Score**: **94.40 / 100** (10/10 agents)

## Scoreboard

| Study | Subsystem / Invention | Archive Source | Score | Key Stack / Footprint Bound |
| :--- | :--- | :--- | :---: | :--- |
| `147.1` | `Kira-FAT-LongName-Cache` | `nt5src-master.zip` (`base/fs/fastfat/`) | 95/100 | `<= 640 B` stack, 4-way set-associative UTF-16LE + 8.3 cache |
| `147.2` | `Kira-PlugPlay-DevNode` | `nt5src-master.zip` (`base/ntos/io/pnpmgr/`) | 94/100 | `<= 512 B` stack, flat `KIRA_DEVNODE_ARENA` (`uint16_t` links) |
| `147.3` | `Kira-WOW32-ThunkBridge` | `windows_nt_3_5_source_code-master.zip` (`PRIVATE/MVDM/WOW32/`) | 93/100 | `<= 256 B` stack, 16-deep `KiraWowCbFrame`, `SelectorLimit` guard |
| `147.4` | `Kira-Win32k-GDI-Surface` | `nt5src-master.zip` (`windows/core/ntgdi/`, `ntuser/`) | 95/100 | `< 128 B` stack, `<= 4096` slot `KiraSurfTable` + timeline fences |
| `147.5` | `Kira-LSA-TokenAuth` | `nt5src-master.zip` (`ds/security/base/lsa/server/`) | 94/100 | `< 512 B` stack, ~3.2 KiB `KiraAuthTable`, `O(1)` epoch anti-replay |
| `147.6` | `Kira-CacheMgr-LazyWrite` | `nt5src-master.zip` (`base/ntos/cache/`) | 96/100 | `< 512 B` stack, `2 MiB MADV_HUGEPAGE` 256 KiB folio-ring |
| `147.7` | `Kira-Registry-HiveTx` | `nt5src-master.zip` (`base/ntos/config/`) | 94/100 | `< 128 B` stack, 2-level paged `HCELL_INDEX` + CRC32C WAL frames |
| `147.8` | `Kira-HAL-APIC-Timer` | `nt5src-master.zip` (`base/hals/`) | 94/100 | `< 256 B` stack, 2,112 B per-CPU `kira_timer_cpu_t` Q32.32 |
| `147.9` | `Kira-RPC-EndpointMapper` | `nt5src-master.zip` (`com/rpc/`) | 94/100 | `< 256 B` stack, 256-slot `kira_epm_table_t` + `KIRA_EPM_OWNER_QUOTA=16` |
| `147.10` | `Kira-DOS-Int21-ExecMem` | `MS-DOS-main.zip` (`v4.0/src/`) | 95/100 | `< 512 B` stack, out-of-band `kira_mcb_t` (`KIRA_MAX_MCBS=64`) |

---

## Detailed Findings & KiraOS Inventions

### 147.1 `Kira-FAT-LongName-Cache` (95/100)
- **Archive Grounding (`nt5src-master.zip`)**: `base/fs/fastfat/` (81 entries) — `allocsup.c` (5,040 lines, windowed `FAT_WINDOW` + `LARGE_MCB`), `dirsup.c` (3,642 lines, `CcPinRead` + `FatLocateDirent`), `namesup.c` (1,016 lines, 260-char LFN / 20x32 B `PACKED_LFN_DIRENT`, `0xE5->0x05`), `splaysup.c` (515 lines, 3 `RTL_SPLAY_LINKS` trees), `cachesup.c` (1,796 lines), `fatstruc.h` (1,605 lines), `lfn.h` (64 lines).
- **Cross-OS Comparison**: Linux 7.2 `exfat` `iomap` conversion (`CVE-2026-63808` UAF in `exfat_find_dir_entry`, `CVE-2026-99969` stale tail); macOS 26 `FSKit` (`com.apple.fskit.msdos.appex` `EPERM` cliff at 16,384-byte paths, APFS `VU#604762`); Windows 11 25H2/26H2 CLI FAT32 2 TiB format limit.
- **KiraOS Invention**: Zero-pointer-pinning, generation-bound 4-way set-associative UTF-16LE + 8.3 checksum cache (`<= 640 B` stack).

### 147.2 `Kira-PlugPlay-DevNode` (94/100)
- **Archive Grounding (`nt5src-master.zip`)**: `base/ntos/io/pnpmgr/` (62 files) — `pnpres.c` (8,961 lines, `IopRebalance` stop-the-world), `pnpenum.c` (7,180 lines), `pnpevent.c` (5,183 lines), `pnpirp.c` (2,618 lines), `pnpdel.c` (2,573 lines), `pnpiop.h` (2,327 lines, `DEVICE_NODE`), `pnprlist.c` (1,355 lines), `devnode.c` (1,293 lines).
- **Cross-OS Comparison**: Linux 6.12+/7.0 `pciehp` + `OF_DYNAMIC` Devicetree overlays (D3cold USB4/PCIe blocking); macOS `IORegistry` + `PCIDriverKit` (`IOUserServer`); Windows 11 PnP `CANCEL_STOP` bypass + USB/RDP `SYSTEM` escalation risk.
- **KiraOS Invention**: Flat index-addressed `KIRA_DEVNODE_ARENA` (`uint16_t` links, zero recursion, `<= 512 B` stack) + two-phase shadow BAR/IRQ lease commit.

### 147.3 `Kira-WOW32-ThunkBridge` (93/100)
- **Archive Grounding (`windows_nt_3_5_source_code-master.zip`)**: `PRIVATE/MVDM/WOW32/` (188 files) — `WOW32.C` (1,833 lines, `W32Dispatch`, `#if 0` disabled `SelectorLimit` check at L1343), `WOW32.H` (558 lines), `WOWTBL.C` (261 lines, `aw32WOW[]`), `WCALL16.C` (827 lines, `CBVDMFRAME`), `WALIAS.C` (608 lines), `WKGTHUNK.C` (502 lines, 32-arg cap), `I386/FASTWOW.ASM` (932 lines).
- **Cross-OS Comparison**: Windows 11 ARM64 Prism + ARM64EC/ARM64X; macOS Rosetta 2 (`oahd`, single-ISA per process); Linux Wine 9–11 WoW64 `unixlib` + FEX-Emu (`libwow64fex`).
- **KiraOS Invention**: Overflow-safe `kira_wow_translate_vp` enforcing `SelectorLimit`, bounded 16-deep `KiraWowCbFrame` stack (`<= 256 B`), generation-tagged handles.

### 147.4 `Kira-Win32k-GDI-Surface` (95/100)
- **Archive Grounding (`nt5src-master.zip`)**: `windows/core/ntgdi/` (1,124 files) & `ntuser/` (404 files) — `hmgshare.h` (1,195 lines), `hmgrapi.cxx` (3,773 lines, `HANDLELOCK`), `surfobj.cxx` (1,240 lines), `devlock.hxx` (338 lines, `DEVLOCKOBJ`/`SEMORDER_DEVLOCK`), `visrgn.c` (616 lines), `dc.c` (2,393 lines).
- **Cross-OS Comparison**: Windows 11 `win32kbase_rs.sys` (36k+ LOC Rust) + `WIN32K_SYSCALL_FILTER` (`CVE-2026-20811`, `CVE-2026-40403`); macOS `WindowServer` + `CAMetalLayer` `nextDrawable()`; Linux Wayland `DMA-BUF` + `wp_linux_drm_syncobj_v1`.
- **KiraOS Invention**: Generation-checked `KiraSurfTable` (`<= 4096` slots) with explicit `acquire_pt`/`completed_pt` timeline fencing and clamped `KiraRect16` dirty rects (`< 128 B` stack).

### 147.5 `Kira-LSA-TokenAuth` (94/100)
- **Archive Grounding (`nt5src-master.zip`)**: `ds/security/base/lsa/server/` — `spinit.cxx` (833 lines), `sesmgr.cxx` (2,036 lines, `SeTcbPrivilege` gate), `cfiles/aulogon.c` (2,630 lines), `cfiles/aufilter.c` (2,645 lines), `logons.cxx` (3,431 lines), `cfiles/lsarm.c` (791 lines, `\SeLsaCommandPort`), `cfiles/sepriv.c` (423 lines).
- **Cross-OS Comparison**: Windows 11 `RunAsPPL` + VBS Credential Guard (`LsaIso.exe`); macOS `authorizationd` + Secure Enclave `LARight`; Linux PAM + `polkitd` D-Bus actions.
- **KiraOS Invention**: Zero-heap `KiraAuthTable` (~3.2 KiB) minting `KiraSealedToken` with opaque `vault_handle`, polkit-style `action_mask`, and `O(1)` anti-replay `epoch` bump (`< 512 B` stack).

### 147.6 `Kira-CacheMgr-LazyWrite` (96/100)
- **Archive Grounding (`nt5src-master.zip`)**: `base/ntos/cache/` (15 files, 36,322 lines) — `prefetch.c` (9,133), `cachesub.c` (6,720), `fssup.c` (3,748), `vacbsup.c` (3,239, 256 KiB `VACB` + `ActiveVacb`), `copysup.c` (2,264, `CcCopyRead`/`CcCanIWrite`), `cc.h` (2,183), `pinsup.c` (1,333, `CcPinRead`), `lazyrite.c` (961, 1 s DPC `CcLazyWriteScan`).
- **Cross-OS Comparison**: Windows 11 24H2+ `MdlPagesAllocated` + CLFS bounds hardening; Linux 6.14–7.x `RWF_DONTCACHE` (`PG_dropbehind`) + MGLRU folios; macOS XNU `ubc_subr.c` (6,384 lines).
- **KiraOS Invention**: `2 MiB MADV_HUGEPAGE` slab-partitioned 256 KiB folio-ring (`KiraCacheCtx`, `0 B .bss`, `< 512 B` stack) with 70%/85% hysteresis backpressure and drop-behind sweep.

### 147.7 `Kira-Registry-HiveTx` (94/100)
- **Archive Grounding (`nt5src-master.zip`)**: `base/ntos/config/` (134 files) — `hive.h` (514), `hivemap.c` (1,031), `hivecell.c` (2,440, `HCELL_INDEX` `[31:vol][30..21:dir][20..12:tbl][11..0:off]`), `hivebin.c` (861), `hivesync.c` (3,942, 512 B `DirtyVector` + `.LOG` `Sequence1`/`Sequence2`), `hiveload.c` (2,601), `cmmapvw.c` (2,550).
- **Cross-OS Comparison**: Windows 11 CM Hive + VReg (`COW > package > native`); macOS `cfprefsd` XPC cache; Linux `dconf` GVDB (`rename()`) & SQLite WAL.
- **KiraOS Invention**: `Kira-Registry-HiveTx` combining 2-level paged `HCELL_INDEX` with append-only CRC32C WAL frames (`0 B .bss`, `< 128 B` stack).

### 147.8 `Kira-HAL-APIC-Timer` (94/100)
- **Archive Grounding (`nt5src-master.zip`)**: `base/hals/` — `pmapic.c` (865), `pmtimerc.c` (1,098, `WRMSR(TSC,0)` + 32-bit `TSCHz` + PIIX4 bug), `ixclock.c` (476), `mcirql.c` (419), `mpspin.c` (116, `HalpAcquireHighLevelLock`), `mpclockc.c` (254), `mpclock.asm` (1,098, `APIC_ICR_CLOCK`), `ixqspin.c` (625).
- **Cross-OS Comparison**: Linux 6.12+/7.0 `NO_HZ_IDLE`/`NO_HZ_FULL` + `TSC_DEADLINE` + `pvclock`; macOS XNU `timer_call` coalescing `leeway`; Windows 11 VBS/HVCI + Hyper-V `STIMER0..3` & `DirectMode`.
- **KiraOS Invention**: `kira_timer_cpu_t` (2,112 B per-CPU static array, Q32.32 fixed-point, coalesced one-shot arming, C11 `<stdatomic.h>` FIFO ticket lock, `< 256 B` stack).

### 147.9 `Kira-RPC-EndpointMapper` (94/100)
- **Archive Grounding (`nt5src-master.zip`)**: `com/rpc/` — `epmp.idl` (307), `epmap.c` (179), `eptypes.h` (221), `worker.c` (3,289), `epmapper.cxx` (843), `tower.cxx` (738), `lpcpack.hxx` (356), `lpcclnt.cxx` (6,183), `lpcsvr.cxx` (7,116), `cltcall.cxx` (1,125), `srvcall.cxx` (1,616), `mrshl.cxx` (3,677), `unmrshl.cxx` (5,266), `attack.cxx` (758).
- **Cross-OS Comparison**: Windows 11 RPC/ALPC (`CVE-2026-118737`, WSCSVC subscription DoS); macOS XPC (`audit_token_t`, `CVE-2025-31191`); Linux `dbus-broker` v37 + systemd 256–261 `varlinkctl`.
- **KiraOS Invention**: Zero-heap `kira_epm_table_t` (256 slots) binding `(if_uuid, obj_uuid, proto_id)` to `owner_cap_id`, `audit_gen`, and `KIRA_EPM_OWNER_QUOTA=16` (`< 256 B` stack).

### 147.10 `Kira-DOS-Int21-ExecMem` (95/100)
- **Archive Grounding (`MS-DOS-main.zip`)**: `v4.0/src/` (`DOS/` 86 files) — `INC/ARENA.INC` (30), `DOS/ALLOC.ASM` (392, 16 B MCB First/Best/Last-Fit), `INC/PDB.INC` (51), `DOS/PROC.ASM` (187), `INC/EXE.INC` (78), `DOS/EXEC.ASM` (931, `AL=0/1/3`, 32 KiB `0x7FFF` env scan, MZ reloc).
- **Cross-OS Comparison**: Linux 6.10–6.15+ PIE/ASLR + Landlock ABI v5–v7 (`LANDLOCK_SCOPE_SIGNAL`/abstract socket); macOS `posix_spawn` + AMFI Launch Constraints; Windows 11 `CreateProcess` `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (CFG/ACG/CET/XFG).
- **KiraOS Invention**: Out-of-band `kira_mcb_t` table (`KIRA_MAX_MCBS=64`), bounds-checked MZ relocations, atomic zero-leak rollback (`< 512 B` stack).
