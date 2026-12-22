# [MediaTek MT798x `mt_wifi` PiSKuit & Extended Audit Vulnerabilities — Neon HotPot 6-Tree Patch Suite (`v7.6.7.2` / `v7.6.7.3`)](https://tw641.github.io/MediaTek-MTK-PiSKuit-mt_wifi-Neon-HotPot-Patches/)

> [!IMPORTANT]
> **商務與技術合作洽談（僅限研發與商務合作）：** 如果您有樣機寄送、樣機實測、外部研發、開發協作、開箱測試、深入評測、業務合作、商業合作或夥伴關係等相關需求，可透過我於 GitHub 公開之 Email 聯絡我（組織：[https://github.com/TW641](https://github.com/TW641)｜個人：[https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)）。
>
> **Business & Technical Collaboration Inquiries (R&D & Commercial Only):** If you have needs related to hardware sample shipping, hands-on sample testing, external R&D, development collaboration, unboxing tests, in-depth technical reviews, business or commercial cooperation, or strategic partnerships, please reach out via the public email listed on my GitHub profiles (Organization: [https://github.com/TW641](https://github.com/TW641)｜Personal: [https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)).

**[English](#why-this-repository-exists)** | **[Naming Irony & Etymology](#decoding-the-naming-irony-saenguine-piskuit-and-neon-hotpot)** | **[6-Broth Matrix](#6-tree-6-broth-target-matrix)** | **[Neon HotPot Architecture](#neon-hotpot-zero-json-auto-sorting--dual-mode-architecture)** | **[GitHub Actions CI Workflow](#github-actions-ci-workflow-piskuit-neon-hotpot-hotfix-patch-suite-builder)** | **[CLI Reference (`HotPot.py`)](#quick-start--cli-reference-neonhotpotpy)** | **[繁體中文完整說明](#繁體中文完整說明)** | **[SAEnguine Base Bundles](https://github.com/TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches)** | **[GL-MT6000 Builder](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder)**

> **Patch-only, zero-JSON, filename-routed, strict `0-fuzz / 0-offset` modular security hotfix suite (`Neon/HotPot`)** addressing **PiSKuit** (DPP/OWE AKM-list WPA2/WPA3 auth bypasses, ECC `ecc_point_find_by_x` kernel infinite-loop freeze, SAE second-record hijack, cross-BSS PMF deauth, and `v7.6.7.2` residual memory-safety gaps) **plus newly discovered source-audited flaws & upstream regressions** across **all 6 major MT798x `mt_wifi` trees** (`hanwckf`, `Yuzhii0718`, `chasey-dev` × SDK `v7.6.7.2` & `v7.6.7.3`, Linux Kernels `5.4` & `6.12`).

---

## Why This Repository Exists

Following the December 18, 2026 **[PiSKuit](https://subjective.work/blog/piskuit/en.html)** follow-up disclosure targeting MediaTek's closed-source `mt_wifi` driver (tested on GL.iNet `v4.11.5` and evaluated against community repositories), critical gaps remained across both vendor and community trees:

1. **New PiSKuit Auth Bypasses & Kernel Freeze (`P1`–`P8`)**:
   - **Root Cause (`P1` — `WPACheckAKM` contamination)**: Listing `{PSK, X}` in an AssocReq RSN IE writes *all* client-advertised AKMs into the station's `AKMMap` as long as any single AKM matches the BSS.
   - **DPP & OWE Zero-Key / DH Bypasses (`P2`–`P5`)**: Advertising DPP (`--akm dpp`) or OWE without a DH IE (`--akm owe`) skips PMK copying and completes a zero-key 4-way handshake (or triggers a NULL-dereference kernel reboot with `MFPC` set, `--akm owe-mfpc`). Worse, advertising `{PSK, OWE}` with a valid Group-19 DH IE (`--akm owe-dh`) forces a full OWE DH exchange on a password-protected network—producing a **non-zero** PMK that bypasses zero-PMK guards as long as `P1` remains unfixed.
   - **Kernel Infinite-Loop Freeze (`P6` — `--akm owe-badx`)**: Sending an off-curve `x` coordinate traps `while (peer_pub_point->y == NULL) ecc_point_find_by_x(...)` forever inside the kernel, freezing management and networking until power-cycled.
   - **SAE Slot Hijack & Cross-BSS PMF Kick (`P7`–`P8`)**: Premature `break` in `delete_saeinstance_entry()` combined with unprotected cross-BSS AssocReq station removal forms an end-to-end WPA3-only hijack chain.
2. **`v7.6.7.2` Residual Gaps & Newly Discovered Source-Audited Flaws**:
   - Drivers remaining on `v7.6.7.1`/`v7.6.7.2` miss four memory-safety fixes that MediaTek added in `v7.6.7.3` (HT Operation length, oversized first fragment, RSN count bounds, FT sub-elements) alongside unfixed protocol/boundary flaws (unauthenticated EAPOL-Key requests, refused re-assoc key wiping, A-MSDU/TWT/WPS/FT edge cases).
   - Line-by-line 6-tree auditing further uncovered **numerous previously unreported vulnerabilities and tree-specific regressions**—including `cmm_wpa.c` `WpaEAPOLKeyAction` missing `!ap_role` enforcement on `KeyAck=0`, `rsnxe_ie_len` `UCHAR` 256-wrap overflow, `WARP_512_SUPPORT` pre-PMF WCID reassignment, `sae.c` cross-BSS instance deletion regressions on `c73`, `WTBL_TDD` NULL dereference paths, and old-kernel `<crypto/utils.h>` build incompatibilities.

---

### Decoding the Naming Irony: `SAEnguine`, `PiSKuit`, and `Neon HotPot`

Both original vulnerability disclosures employ sharp, triple-layered wordplay—combining a Wi-Fi protocol term, a phonetic pun, and biting sarcasm—which our project directly answers:

- **`SAEnguine` (`SAE` + *Sanguine*)**: *Sanguine* means rosy and optimistic—yet the closed-source `mt_wifi` WPA3-SAE and management-frame stack proved anything **but** optimistic.
- **`PiSKuit` (`PSK` + *Biscuit*)**: Sounds appetizing like a *biscuit*, yet WPA2/WPA3 `PSK` enforcement after first-generation patches is neither sweet nor solid—like a dry biscuit, **it is brittle and crumbles at the slightest touch** (two frames to bypass a password, one off-curve coordinate to freeze the kernel).
- **`Neon` (Ancient Greek *néon* / `νέον` = "New")**:
  - Named after the Ancient Greek *néon* (neuter singular of *néos*, meaning **"new"**—the same PIE root `*newo-` behind English *new*), chosen by William Ramsay and Morris Travers in 1898 for the newly discovered noble gas and later immortalized by Georges Claude's glowing neon lamps in the 1910s.
  - Here, **Neon** signifies **new discoveries**—shining a bright light on dozens of newly uncovered flaws, boundary overflows, and cross-tree regressions that even the original disclosures never caught.
- **`HotPot` (`HP` / *Hotfix Patches*)**:
  - Mirrors our **6-tree ("6-broth") patch pipeline** (`h72`, `y72`, `c72`, `h73`, `y73`, `c73`): using exact-anchor Scheme B generation (`--mode split` for strict per-module debugging and 6-point auditing; `--mode combined` for snapshot-merged single-file release output) paired with zero-JSON filename routing via `Neon/HotPot.py`, each tree receives only the exact `0-fuzz / 0-offset` hotfixes its baseline requires.

---

## 6-Tree ("6-Broth") Target Matrix

| Broth ID | Upstream Tree | Branch | Pinned Baseline Commit | Linux Kernel | `mt_wifi` SDK | Base Patch Stack Before HotPot | Drop-In Output Dir |
|---|---|---|---|---|---|---|---|
| **`h72`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256 verified) | `patches-7673/` *(21.02 shell)* |
| **`y72`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256 verified) | `patches-7673/` *(21.02 shell)* |
| **`c72`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256 verified) | `patches-7672/` |
| **`h73`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |
| **`y73`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |
| **`c73`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |

> **Why do `h72` and `y72` output to `patches-7673/`?** On ImmortalWrt `openwrt-21.02` (`hanwckf` / `Yuzhii0718`), `mt_wifi/Makefile` always reads patches from `patches-7673/` even when swapped to the `v7.6.7.2` driver tarball (`mt79xx_20231229-4012a0.tar.xz`). On ImmortalWrt `25.12` (`chasey-dev`), `v7.6.7.2` has its own dedicated `patches-7672/` directory.

---

## Audit Module Scope (`M1` – `M7`)

> *Status: Framework initialized — individual module patch counts and CI `0-fuzz / 0-offset` verification digests will be populated upon final bundle pass.*

| Module | Security Domain / Coverage Summary | Status |
|---|---|---|
| **`M1`** | *(TBD: Core RX / Fragmentation / A-MSDU Frame Parsing Hardening)* | In Progress |
| **`M2`** | *(TBD: RSN / FT / QoS / HT / Vendor IE Memory Safety)* | In Progress |
| **`M3`** | *(TBD: EAPOL / Key Request MIC / Replay Enforcement)* | In Progress |
| **`M4`** | *(TBD: Management / Broadcast TWT / WPS / Radar / Misc DoS Hardening)* | In Progress |
| **`M5`** | **WPA/AKM (`P1`–`P8`: `DPP`/`OWE`), `ecc.c` Infinite Loop, `sae.c` State/Cross-BSS, `ap_mgmt_assoc.c` (`WARP_512`/PMF SAQ/`RSNXE`/`Disassoc`), `ap_mgmt_auth.c`, `cmm_wpa.c` (`W01`/`KeyAck=0 !ap_role`)** — 37 audited anchors finalized | Audited / Packing |
| **`M6`** | *(TBD: Auth / MLME Edge Cases & Kernel 5.4 / 6.12 Compatibility)* | In Progress |
| **`M7`** | *(TBD: Cross-Tree Parity & Final Regression Guards)* | In Progress |

---

## Neon HotPot Zero-JSON Auto-Sorting & Dual-Mode Architecture

```text
Neon/
├── HotPot.py      # Standalone Python 3 sorter, auto-numberer, split/combined exporter & 0-fuzz verifier
└── HotPot.zip     # Modular unified-diff archive (or loose .patch/.diff files organized as M1/..M7/ under Neon/)

```

### Filename Routing Convention (No `.json` Required)

Every `.patch` / `.diff` file inside `Neon/HotPot.zip` (or recursively under `Neon/`) declares its target broths directly in its filename (delimited by `_`, `-`, `.`, or `+`):

* **Auto-number placeholder**: Start filenames with `XYZ_` or `XYZ-` (e.g., `XYZ_M51a_h72_y72_c72.patch`). `HotPot.py` inspects the existing maximum patch number in each destination directory (e.g., `064`) and replaces `XYZ` sequentially (`065`, `066`, ...).
* **Broth tokens**: `h72`, `y72`, `c72`, `h73`, `y73`, `c73`
* **Group shorthands**: `all` / `all6` / `6tree`, `all72` / `t72`, `all73` / `t73`, `hy72` (`h72+y72`), `hy73` (`h73+y73`), `hy` (`h72+y72+h73+y73`)
* **Exclusions**: `noh72`, `noy72`, `noc72`, `noh73`, `noy73`, `noc73` (e.g., `XYZ_M52_all_noc73.patch`)
* **Dual Output Modes (Scheme B)**:
* `--mode split` *(default)*: Emits individually numbered modular patches for step-by-step auditing, `quilt` inspection, and 6-point review. When `--verify-tree` is enabled, destination directories are written **only if** every sequential `0-fuzz` check passes.
* `--mode combined`: Produces a single auto-numbered release patch per broth (`<NNN>-neon-hotpot-<broth>-combined.patch`). When paired with `--verify-tree`, builds a **true snapshot-merged unified diff**, self-verifies the single merged patch at `--fuzz=0`, and asserts **byte-for-byte tree equivalence** against the sequentially patched tree.


* **Strict safety checks**: Untagged `.patch` files fail immediately; overlapping target files in `--mode combined` without `--verify-tree` fail fast to prevent malformed multi-stage diffs.

---

## GitHub Actions CI Workflow (`PiSKuit Neon HotPot Hotfix Patch Suite Builder`)

The repository includes an end-to-end 5-stage GitHub Actions pipeline (`workflow_dispatch`) that orchestrates `Neon/HotPot.py`, OpenWrt-standard `dry quilt refresh`, optional real OpenWrt compilation, and automated GitHub Releases publishing. All custom workflow variables use a strict `HP_` prefix to guarantee zero collision with OpenWrt Make variables.

### 5-Stage Pipeline Architecture

1. **Stage 1 — `plan-and-hotpot` (Prep 6-Tree Baselines, HotPot Sort & Forensic 0-Fuzz Verify)**:
* Resolves `run_profile`, target broths, and patch source (`Neon/HotPot.zip` or `Neon/` directory, plus optional `patch_filter`).
* Fetches upstream trees (`pinned` verified commits or `latest` branch HEAD), parses exact Linux kernel versions (`include/kernel-5.4` or `target/linux/generic/kernel-6.12`), pulls & dual-layer SHA256-verifies `7.6.7.2` SAEnguine base bundles, and acquires read-only `mt_wifi` tarballs (`mt79xx_20231229-4012a0.tar.xz` / `mt79xx_20250408-705eb4.tar.xz`).
* Applies baseline patches (+ `package/mtk/drivers/mt_wifi/src` overlay matching real OpenWrt `Build/Prepare`) to build clean post-baseline trees, then invokes `Neon/HotPot.py` in non-fatal capture mode.
* Evaluates per-broth pass/fail status. Passing broths proceed to Stage 2; **any failed broth automatically triggers the Non-Stop Forensic Conflict Analyzer**.


2. **Stage 2 — `quilt-refresh-and-bundle` (Parallel Per-Broth Quilt Refresh & 4-Layer Strict Verify)**:
* Runs in parallel for every passing broth from Stage 1 and performs a **4-layer verification**:
* **`[1/4]` Baseline Reference Tree**: Applies unrefreshed patches with OpenWrt's `--fuzz=2` (`-p1`) as the ground-truth source tree.
* **`[2/4]` OpenWrt Standard `dry quilt refresh`**: Replays all patches with `quilt push` + `quilt refresh -p ab --no-timestamps --no-index`. In `release_*` profiles, any `quilt refresh` warning on a newly added HotPot patch immediately aborts the job.
* **`[3/4]` Strict `0-Fuzz / 0-Offset` & Byte-Identical Check**: Re-applies **every** refreshed patch from scratch with `patch --fuzz=0 -p1`, rejects any fuzz/offset/warning, and runs `diff -ruN` against `[1/4]` to prove 100% byte-for-byte C-source equivalence.
* **`[4/4]` C-Source Baseline Integrity Audit**: Audits key `7.6.7.2` SAEnguine security anchors (reporting `[INTACT]` or `[NOTICE: MODIFIED BY HOTPOT]` for intentional upgrades).


* Packages the drop-in `.tar.gz`, full audit `-full.zip`, verification reports, baseline diff, dual-layer `sha256sum.txt`, and auto-generated `release_notes.md`.


3. **Stage 3 — `compile-gate` (Optional Real OpenWrt Compile Gate)**:
* Runs only when `compile_verify != none`, all broths pass Stage 1, and Stage 2 succeeds.
* Clones each target OpenWrt repo at the exact verified commit, verifies the newly built patch bundle with dual-layer SHA256, configures GL.iNet `glinet_gl-mt6000` (MT7986 AX6000), and compiles either `mt_wifi` alone (`mt_wifi_only`) or a full firmware image (`full_firmware`).


4. **Stage 4 — `publish-releases` (GitHub Releases & Auto-Pruning)**:
* Runs only in `release_split` or `release_combined` when **all** active broths pass Stages 1–3.
* Publishes per-broth releases tagged `v<driver_dot>-<dev_id>-k<kernel_version>-<short_sha>` (e.g., `v7.6.7.2-hanwckf-k5.4.284-07a9d298`) and automatically prunes older releases per broth prefix, retaining the newest **3** (`HP_KEEP_RELEASES=3`).


5. **Stage 5 — `final-verdict` (Final Suite Verdict Gate)**:
* Always runs to print a consolidated Markdown verdict table into the GitHub Actions Step Summary and enforces a strict non-zero exit if any stage or broth failed.



### Workflow Dispatch Input Parameters (All 9 Inputs)

| Input Parameter | Type | Default | Options / Format | Behavior & Mapping to `Neon/HotPot.py` |
| --- | --- | --- | --- | --- |
| **`run_profile`** | `choice` | `debug_verify` | `debug_verify`<br>

<br>`release_split`<br>

<br>`release_combined` | • `debug_verify`: Test & upload artifacts only (never publishes GitHub Releases); defaults `HotPot.py` to `--mode split`.<br>

<br>• `release_split`: Publish per-module split bundles (`--mode split`).<br>

<br>• `release_combined`: Publish single merged patch bundles (`--mode combined`).<br>

<br>*Note: Both `release_*` profiles share the same predictable tag per baseline (`v<ver>-<dev>-k<kernel>-<sha>`) and enforce strict release safety gates.* |
| **`target_trees`** | `choice` | `all_6` | `all_6`, `all_7672`, `all_7673`,<br>

<br>`h72`, `y72`, `c72`, `h73`, `y73`, `c73` | Selects which broth trees are fetched, passed to `HotPot.py --dst / --verify-tree`, refreshed, and bundled. Use a single broth (e.g., `c73`) for rapid iteration. |
| **`ref_mode`** | `choice` | `pinned` | `pinned`<br>

<br>`latest` | • `pinned`: Checks out exact verified baseline SHAs and requires exact SAEnguine `7.6.7.2` tag matches.<br>

<br>• `latest`: Fetches upstream branch HEAD; for `7.6.7.2` broths, falls back to the newest matching `v7.6.7.2-<dev>-*` SAEnguine release if an exact commit tag does not yet exist. |
| **`source_mode`** | `choice` | `auto` | `auto`<br>

<br>`zip_only`<br>

<br>`neon_dir_only` | Controls how patches are staged into `HotPot.py --source`:<br>

<br>• `auto`: Uses `Neon/HotPot.zip` if present, otherwise scans `Neon/` recursively.<br>

<br>• `zip_only`: Requires `Neon/HotPot.zip`.<br>

<br>• `neon_dir_only`: Ignores `.zip` and scans loose `.patch`/`.diff` files under `Neon/`. |
| **`patch_filter`** | `string` | `""` *(empty)* | Comma-separated substrings (e.g., `M51b` or `M5,M6`) | **Debug-only subset filter** (case-insensitive substring match against relative patch paths). Useful for isolating a single module or hunk during debugging.<br>

<br>**Safety Block:** Explicitly rejected in `release_split` and `release_combined` to prevent accidental partial releases. |
| **`prefix_mode`** | `choice` | `mt_wifi` | `mt_wifi`<br>

<br>`keep`<br>

<br>`strip-mt_wifi` | Passed directly to `HotPot.py --prefix-mode`.<br>

<br>**Important:** Keep `mt_wifi` for OpenWrt bundles—Stage 2 (`quilt refresh` & `-p1` verification) expects `a/mt_wifi/...` and `b/mt_wifi/...` paths. |
| **`strict_zero_offset`** | `boolean` | `false` | `true` / `false` | When `true`, appends `--strict-zero-offset` to `HotPot.py`, failing Stage 1 if GNU `patch` reports any line offset *before* Stage 2 `quilt refresh`. (Stage 2 `[3/4]` always enforces strict `0-fuzz / 0-offset` *after* `quilt refresh` regardless of this toggle.) |
| **`compile_verify`** | `choice` | `none` | `none`<br>

<br>`mt_wifi_only`<br>

<br>`full_firmware` | Controls Stage 3 (`compile-gate`):<br>

<br>• `none`: Fast patch & 4-layer `quilt` verification only.<br>

<br>• `mt_wifi_only`: Builds OpenWrt tools/toolchain/kernel + `package/mtk/drivers/mt_wifi/compile`.<br>

<br>• `full_firmware`: Builds full `glinet_gl-mt6000` firmware image. |
| **`hotpot_mode_override`** | `choice` | `auto_by_profile` | `auto_by_profile`<br>

<br>`split`<br>

<br>`combined` | Overrides `HotPot.py --mode`. Use `combined` with `run_profile=debug_verify` to dry-run and inspect snapshot-merged single-file bundles without publishing a Release. |

### Recommended Workflow Presets

* **Fast Single-Module Debug**: `run_profile=debug_verify`, `target_trees=c73` (or `all_6`), `source_mode=auto`, `patch_filter=M51b`, `compile_verify=none`
* **Pre-Release Combined Dry Run (No Publish)**: `run_profile=debug_verify`, `target_trees=all_6`, `hotpot_mode_override=combined`, `strict_zero_offset=false`, `compile_verify=mt_wifi_only`
* **Official 6-Broth Split or Combined Release**: `run_profile=release_split` (or `release_combined`), `target_trees=all_6`, `ref_mode=pinned`, `patch_filter=""`, `prefix_mode=mt_wifi`, `compile_verify=mt_wifi_only` (or `none`)

### Smart Forensic Conflict Analyzer & Downloadable Artifacts

Whenever any broth fails Stage 1 (`all_broths_passed != 'true'`), the workflow **does not stop at the first broken hunk**. Instead, it replays the entire planned patch queue for every failed broth, classifies each failure, and uploads `debug-conflicts-run<N>` containing:

```text
work/debug_conflicts/
├── CONFLICT_SUMMARY.md                              # Also mirrored to GitHub Actions Step Summary
└── <broth>/
    └── <idx>_<VERDICT>_<planned_patch_name>/
        ├── 00_diagnosis.txt                         # Verdict, prior patches touching same files, GNU patch output,
        │                                            # reverse-apply (-R) check & smart hunk anchor context locator
        ├── 01_failed_patch_exact.patch              # Exact normalized patch bytes fed to GNU patch (+ SHA256)
        ├── 02_rejects/                              # Real GNU patch *.rej files from isolated replay
        └── 03_current_source_full/                  # Exact C source file at failure point + *.numbered.txt

```

* **Automated Failure Verdicts**:
* `ALREADY_APPLIED_OR_DUPLICATE`: `patch -R` (reverse-apply at `--fuzz=0` or `--fuzz=2`) succeeded—this fix is already present in baseline or duplicated by an earlier HotPot patch.
* `CONTEXT_DRIFT_FUZZ2_OK`: Fails `--fuzz=0` but passes `--fuzz=2`—surrounding context lines shifted; check `00_diagnosis.txt` anchor slice and refresh context.
* `OFFSET_REJECTED`: Passed `--fuzz=0` with line offset while `strict_zero_offset=true`.
* `HARD_CONFLICT`: Hunk mismatches even at `--fuzz=2` (or follows a skipped patch on the same file, flagged as cascading).



| Artifact Name | Upload Condition | Contents |
| --- | --- | --- |
| `hotpot-verify-report-run<N>` | Always | `hotpot_verify_report.txt`, `hotpot_console.log`, `staged_inventory.txt`, `work/meta/*.json` |
| `debug-conflicts-run<N>` | Any broth fails Stage 1 | Full Forensic Conflict Bundle (`CONFLICT_SUMMARY.md`, `00_diagnosis.txt`, exact `.patch`, `.rej`, full current C sources) |
| `hotpot-bundle-<broth>-k<kernel>-<sha>` | Per passing broth in Stage 2 | Drop-in `.tar.gz`, audit `-full.zip`, `verify_report.txt`, `hotpot_verify_report.txt`, `diff_hotpot_vs_baseline.txt`, `sha256sum.txt`, `bundle_meta.json`, `release_notes.md` |
| `debug-quilt-rejects-<broth>-run<N>` | Stage 2 fails | `rejects/`, `verify_report.txt`, `apply_orig.log` |
| `debug-compile-<broth>-run<N>` | Stage 3 fails | `openwrt/build.log`, `openwrt/build_dir/**/*.rej` |

---

## Quick Start & CLI Reference: `Neon/HotPot.py`

`Neon/HotPot.py` can be run locally without GitHub Actions for inventory checks, local sorting, or standalone verification.

### CLI Parameter Reference

| Argument | Required / Default | Description |
| --- | --- | --- |
| `--source <PATH>` | **Required** | Path to `Neon/HotPot.zip` or a directory (e.g., `Neon/`) containing filename-tagged `.patch`/`.diff` files. Running with `--source` alone performs a **read-only 6-broth inventory inspection**. |
| `--mode <split|combined>` | Default: `split` | `split` emits individually auto-numbered patches per broth; `combined` merges all patches for each broth into a single release patch (`<NNN>-neon-hotpot-<broth>-combined.patch`, requires `--verify-tree` when patches touch overlapping files). |
| `--prefix-mode <mt_wifi|keep|strip-mt_wifi>` | Default: `mt_wifi` *(in CI)* | Normalizes diff path prefixes (`a/...`, `b/...`):<br>

<br>• `mt_wifi`: Ensures `a/mt_wifi/...` & `b/mt_wifi/...` (required for OpenWrt `PKG_BUILD_DIR -p1` and `quilt refresh`).<br>

<br>• `keep`: Preserves original diff paths unchanged.<br>

<br>• `strip-mt_wifi`: Strips a leading `mt_wifi/` component for trees unpacked directly inside `mt_wifi/`. |
| `--strict-zero-offset` | Flag *(default: off)* | Rejects any patch where GNU `patch --fuzz=0` succeeds only by shifting line numbers (`offset ±N lines`). |
| `--dst <broth>=<DIR>` | Repeatable | Destination patch directory for a specific broth (`h72`, `y72`, `c72`, `h73`, `y73`, `c73`). `HotPot.py` scans existing numbered patches in `<DIR>` to auto-increment `XYZ_` placeholders. |
| `--verify-tree <broth>=<DIR>` | Repeatable | Path to the post-baseline extracted source tree for that broth. Enables sequential `patch --fuzz=0` dry/live replay (atomic write: `<dst>` is written only if verification passes) and enables snapshot-merged unified diff generation + byte-for-byte self-check in `--mode combined`. |
| `--report <FILE>` | Optional | Writes a structured per-broth sorting, numbering, SHA256, and verification report (parsed by CI Stage 1). |

### 1. Inspect 6-Broth Inventory (Read-Only)

```bash
python3 Neon/HotPot.py --source Neon/HotPot.zip

```

*(Also works against an unpacked directory: `python3 Neon/HotPot.py --source Neon/`)*

### 2. Split Mode (`--mode split`) — Modular Sorting, Auto-Numbering & Strict `0-Fuzz / 0-Offset` Verify

```bash
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode split \
  --prefix-mode mt_wifi \
  --strict-zero-offset \
  --dst h72=work/hotpot_dst/h72 \
  --dst y72=work/hotpot_dst/y72 \
  --dst c72=work/hotpot_dst/c72 \
  --dst h73=work/hotpot_dst/h73 \
  --dst y73=work/hotpot_dst/y73 \
  --dst c73=work/hotpot_dst/c73 \
  --verify-tree h72=work/patched/h72 \
  --verify-tree y72=work/patched/y72 \
  --verify-tree c72=work/patched/c72 \
  --verify-tree h73=work/patched/h73 \
  --verify-tree y73=work/patched/y73 \
  --verify-tree c73=work/patched/c73 \
  --report work/out/hotpot_split_report.txt

```

### 3. Combined Release Mode (`--mode combined`) — Snapshot-Merged Single Patch + Byte-for-Byte Self-Check

```bash
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode combined \
  --prefix-mode mt_wifi \
  --strict-zero-offset \
  --dst h72=work/release/h72 \
  --dst y72=work/release/y72 \
  --dst c72=work/release/c72 \
  --dst h73=work/release/h73 \
  --dst y73=work/release/y73 \
  --dst c73=work/release/c73 \
  --verify-tree h72=work/patched/h72 \
  --verify-tree y72=work/patched/y72 \
  --verify-tree c72=work/patched/c72 \
  --verify-tree h73=work/patched/h73 \
  --verify-tree y73=work/patched/y73 \
  --verify-tree c73=work/patched/c73 \
  --report work/out/hotpot_combined_report.txt

```

---

## Related Repositories & References

* **First-Generation SAEnguine Modular Backports**: [TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches](https://github.com/TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches)
* **Automated GL-MT6000 (Flint 2) Firmware Builder**: [TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder)
* **Public Disclosures**: [SAEnguine (2026-12-12)](https://subjective.work/blog/saenguine/en.html) | [PiSKuit (2026-12-18)](https://subjective.work/blog/piskuit/en.html)
* **Upstream Trees**: [`hanwckf`](https://github.com/hanwckf/immortalwrt-mt798x) | [`Yuzhii0718`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf) | [`chasey-dev`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)

---

## Legal & Patch-Only Redistribution Notice

This repository **does not host or redistribute MediaTek's proprietary SDK tarballs** (`mt79xx_20231229-4012a0.tar.xz` / `mt79xx_20250408-705eb4.tar.xz` / `warp_*.tar.xz`), nor does it host third-party exploit/PoC scripts or mirrored articles. Only defensive unified diff `.patch` files, automation scripts, verification logs, and SHA256 checksums are published.

---

## 繁體中文完整說明

### 專案背景與修補範疇

繼 2026 年 12 月 12 日 `SAEnguine` 漏洞與 12 月 18 日後續揭露的 **`PiSKuit`** 報告後，MediaTek MT798x 閉源無線驅動 `mt_wifi` 在廠商與社群初代修補之後仍存在多項致命缺陷：

* **`PiSKuit` 核心漏洞（P1–P8）**：包含 `WPACheckAKM` 狀態污染（P1）、DPP／OWE AKM 清單繞過密碼驗證（P2–P4）、在密碼網路上直接完成 OWE DH 交換並繞過全零 PMK 防護（P5）、非法橢圓曲線座標觸發 `ecc_point_find_by_x` 核心無窮迴圈凍結路由器（P6），以及 `delete_saeinstance_entry` 過早 `break` 結合跨 BSS AssocReq 踢除的 WPA3 劫持鏈（P7–P8）。
* **`v7.6.7.2` 殘存缺口與大量新發現漏洞**：除補齊 `v7.6.7.2` 缺失之 4 項官方 `v7.6.7.3` 記憶體安全修復與未修協議缺陷外，本專案針對 **`hanwckf`、`Yuzhii0718`、`chasey-dev`** 三大上游各自的 **`v7.6.7.2` 與 `v7.6.7.3` 全六樹** 進行逐行源碼實證，一併封堵原作者未提及的大量額外漏洞與上游修補回歸（如 `cmm_wpa.c` `KeyAck=0` 漏擋 `!ap_role`、`rsnxe_ie_len` `UCHAR` 256 歸零溢寫、`WARP_512_SUPPORT` 前置篡改、`c73` 跨 BSS 誤刪 SAE 實例、`WTBL_TDD` 空指標解參考與舊版 Kernel `<crypto/utils.h>` 相容性問題）。

### 拆解命名裡的諧音梗、詞源與反諷：`SAEnguine`、`PiSKuit` 與 `Neon HotPot`

原作者在兩波披露的命名中皆藏有「**諧音 × 漏洞對應 × 反諷隱喻**」三重雙關，而本專案的命名也與其正面呼應：

* **`SAEnguine`（`SAE` 諧音 *Sanguine*，樂觀的）**：表面聽起來像是「樂觀美好」，實則狠狠反諷 MediaTek 閉源 `mt_wifi` 在 WPA3-SAE 與管理幀驗證上千瘡百孔，現實**一點都不像「樂觀」那樣美好**。
* **`PiSKuit`（`PSK` 諧音 *Biscuit*，餅乾）**：針對 WPA2/WPA3 預共用金鑰（PSK）驗證繞過與初代修補回歸，表面聽起來像餅乾，但實際安全性既**不像餅乾一樣好吃**，反而更像乾硬的餅乾——**餅乾很脆、一碰就碎**（只需兩幀即可繞過密碼、一個不在曲線上的 `x` 座標就能讓路由器核心死機凍結）。
* **`Neon`（古希臘文 *néon* / `νέον`，原意為「新的」）**：
* 源自古希臘形容詞 *néos*（`νέος`，意為「新的」，與英文 *new* 同屬印歐語系字根 `*newo-`）。1898 年英國化學家威廉·拉姆齊（William Ramsay）與莫里斯·特拉弗斯（Morris Travers）分離出這種全新惰性氣體後，依其 13 歲兒子提議改採更順口的希臘文 *neon* 命名；1910 年代再經喬治·克洛德（Georges Claude）發明霓虹燈而延伸出鮮明發光之意。
* 在本專案中，**`Neon` 直指「新發現」**——代表在原作者揭露範圍之外，從六棵驅動樹原始碼中全新揪出並點亮的大量未公開漏洞與回歸缺陷。


* **`HotPot`（`HP` 同步呼應 *Hotfix Patches*）**：
* 呼應本次龐大的模組化修補群，將六棵目標樹（`h72 / y72 / c72 / h73 / y73 / c73`）比喻為**六種不同火鍋湯頭**。採「**方案 B 嚴格唯一錨點生成（`--mode split` 逐模組除錯與 6 項強制審查 / `--mode combined` 快照合併單檔發布）＋ 零 `.json` 檔名自動分揀（`Neon/HotPot.py`）**」，經 CI `patch --fuzz=0` 與位元組級一致性自驗後匯出最終靜態 `0-fuzz / 0-offset` 補丁包。



---

### GitHub Actions 自動化建置與除錯流程（YAML × `Neon/HotPot.py` 協作指南）

本倉庫內建 5 階段自動化 Workflow（`PiSKuit Neon HotPot Hotfix Patch Suite Builder`），可透過 GitHub Actions 手動觸發（`workflow_dispatch`）完成從基準拉取、`Neon/HotPot.py` 自動分揀驗證、OpenWrt 標準四層 `quilt refresh`、選配實機編譯驗證到 GitHub Releases 發布的完整閉環：

1. **Stage 1（`plan-and-hotpot`）**：自動拉取目標上游倉庫（`pinned` 鎖定 commit 或 `latest` 最新 HEAD）、解析核心版本、雙層 SHA256 校驗 `7.6.7.2` SAEnguine 基準包、套用基準補丁與 `src/` 覆寫層，接著呼叫 `Neon/HotPot.py` 執行 0-fuzz 驗證。**若有任一湯頭失敗，會立即啟動 Non-Stop 法醫級衝突分析器**，掃描整條補丁佇列並輸出衝突包 `debug-conflicts-run<N>`（含 `CONFLICT_SUMMARY.md`、`00_diagnosis.txt`、精確 `.patch`、真實 `.rej` 與當下帶行號完整 C 原始碼）。
2. **Stage 2（`quilt-refresh-and-bundle`）**：針對 Stage 1 通過的湯頭平行執行 **四層嚴格驗證**：
* `[1/4]` 以 OpenWrt 預設 `--fuzz=2` 建立未整理基準對照樹；
* `[2/4]` 執行標準 OpenWrt `dry quilt refresh`（`release_*` 模式下禁止新增 HotPot 補丁出現任何 warning）；
* `[3/4]` 全量重跑 `patch --fuzz=0 -p1`，要求 **0 fuzz、0 offset、0 異常警告**，並以 `diff -ruN` 證明與 `[1/4]` 最終 C 原始碼 **100% 位元組一致**；
* `[4/4]` 對 `7.6.7.2` 執行 SAEnguine 關鍵安全錨點健檢，並打包可直接套用的 `.tar.gz`、完整審計 `-full.zip`、基準差異檔與雙層 `sha256sum.txt`。


3. **Stage 3（`compile-gate`，選配）**：當 `compile_verify` 設為 `mt_wifi_only` 或 `full_firmware` 且全數湯頭通過前兩階段時，會下載剛打包的補丁包並以雙層 SHA256 驗證後，實際以 GL-MT6000（MT7986）組態執行 OpenWrt 實編驗證。
4. **Stage 4（`publish-releases`）**：僅於 `release_split` / `release_combined` 且全數前置階段通過時，依湯頭發布至 GitHub Releases（Tag 格式：`v<驅動版本>-<開發者>-k<核心版本>-<短SHA>`），並針對各湯頭前綴自動保留最新 3 版（`HP_KEEP_RELEASES=3`）。
5. **Stage 5（`final-verdict`）**：不論成敗必定執行，於 Step Summary 產出五階段總結表並做最終守門判定。

#### Workflow 觸發參數完整說明

| 參數名稱 | 預設值 | 可選項目與用途說明 |
| --- | --- | --- |
| **`run_profile`** | `debug_verify` | `debug_verify`（僅測試與上傳 Artifacts，不發布 Release；預設 `split`）、`release_split`（發布分模組補丁包）、`release_combined`（發布快照合併單檔補丁包）。 |
| **`target_trees`** | `all_6` | 選擇目標湯頭：`all_6`、`all_7672`、`all_7673`，或單獨指定 `h72` / `y72` / `c72` / `h73` / `y73` / `c73` 以加速單樹除錯。 |
| **`ref_mode`** | `pinned` | `pinned` 使用已驗證的鎖定 commit；`latest` 追蹤上游分支最新 HEAD（`7.6.7.2` 找不到同 SHA 基準包時會自動回退至最新對應 SAEnguine Release）。 |
| **`source_mode`** | `auto` | 決定 `HotPot.py --source` 來源：`auto`（有 `Neon/HotPot.zip` 優先用 zip，否則掃描 `Neon/` 目錄）、`zip_only`、`neon_dir_only`。 |
| **`patch_filter`** | *(空)* | 除錯用子字串篩選（以逗號分隔，如 `M51b` 或 `M5,M6`），可只測試特定模組補丁。**安全防呆：`release_*` 模式下禁止填寫。** |
| **`prefix_mode`** | `mt_wifi` | 透傳給 `HotPot.py --prefix-mode`（`mt_wifi` / `keep` / `strip-mt_wifi`）。因 Stage 2 採 OpenWrt 標準 `-p1` 與 `quilt refresh`，**正式驗證與打包務必維持 `mt_wifi`**。 |
| **`strict_zero_offset`** | `false` | 設為 `true` 時會加上 `HotPot.py --strict-zero-offset`，在進入 Stage 2 `quilt refresh` 前就要求零行號偏移（Stage 2 完成 refresh 後一律強制 `0-fuzz / 0-offset`）。 |
| **`compile_verify`** | `none` | Stage 3 實編閘門：`none`（快速補丁＋Quilt 驗證）、`mt_wifi_only`（編譯 `mt_wifi` 驅動）、`full_firmware`（完整 GL-MT6000 韌體編譯）。 |
| **`hotpot_mode_override`** | `auto_by_profile` | 手動覆寫 `HotPot.py --mode`（`split` / `combined`）。例如在 `debug_verify` 下設為 `combined`，即可只試跑合併單檔驗證而不發布 Release。 |

#### 單獨執行 `Neon/HotPot.py` 參數速查

若要在本地直接執行 `Neon/HotPot.py` 進行盤點、分揀或合併，常用參數對應如下：

* `--source <ZIP或目錄>`：指定 `Neon/HotPot.zip` 或 `Neon/` 目錄；**僅傳入此參數時為唯讀盤點模式**，列出六樹各自命中的補丁清單。
* `--mode <split|combined>`：`split` 依序輸出各模組編號補丁；`combined` 搭配 `--verify-tree` 在暫存快照上合併為單一補丁並執行反向 `0-fuzz` 與位元組級等價自驗。
* `--prefix-mode <mt_wifi|keep|strip-mt_wifi>`：統一規範化補丁路徑前綴（OpenWrt 套件編譯環境建議使用 `mt_wifi`）。
* `--strict-zero-offset`：啟用後只要 GNU `patch` 回報 `offset ±N lines` 即視為失敗。
* `--dst <湯頭>=<目標目錄>`（可重複指定）：自動偵測該目錄現有最大編號（如 `064`），將 `XYZ_` 依序遞增改名為 `065_...`、`066_...`；搭配 `--verify-tree` 時僅於驗證全數通過後才寫入。
* `--verify-tree <湯頭>=<已套用基準的源碼樹>`（可重複指定）：啟用逐支 `patch --fuzz=0` 驗證與 `combined` 快照合併自驗。
* `--report <路徑>`：將各湯頭分揀結果、SHA256 與驗證明細輸出至文字報表。

> **法律與純補丁聲明**：本倉庫採純防禦性 `.patch` 發布模式，**不託管 MediaTek 閉源驅動壓縮包、第三方攻擊驗證腳本（PoC）或轉載原文**。
