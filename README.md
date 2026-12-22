# [MediaTek MT798x `mt_wifi` PiSKuit & Extended Audit Vulnerabilities — Neon HotPot 6-Tree Patch Suite (`v7.6.7.2` / `v7.6.7.3`)](https://tw641.github.io/MediaTek-MTK-PiSKuit-mt_wifi-Neon-HotPot-Patches/)

> [!IMPORTANT]
> **商務與技術合作洽談（僅限研發與商務合作）：** 如果您有樣機寄送、樣機實測、外部研發、開發協作、開箱測試、深入評測、業務合作、商業合作或夥伴關係等相關需求，可透過我於 GitHub 公開之 Email 聯絡我（組織：[https://github.com/TW641](https://github.com/TW641)｜個人：[https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)）。
>
> **Business & Technical Collaboration Inquiries (R&D & Commercial Only):** If you have needs related to hardware sample shipping, hands-on sample testing, external R&D, development collaboration, unboxing tests, in-depth technical reviews, business or commercial cooperation, or strategic partnerships, please reach out via the public email listed on my GitHub profiles (Organization: [https://github.com/TW641](https://github.com/TW641)｜Personal: [https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)).

**[English](#why-this-repository-exists)** | **[Naming Irony & Etymology](#decoding-the-naming-irony-saenguine-piskuit-and-neon-hotpot)** | **[6-Broth Matrix](#6-tree-6-broth-target-matrix)** | **[Neon HotPot Architecture](#neon-hotpot-zero-json-auto-sorting--dual-mode-architecture)** | **[GitHub Actions Guide](#github-actions-automated-pipeline-yaml-workflow-guide)** | **[`HotPot.py` CLI Reference](#standalone-local-usage--full-cli-reference-neonhotpotpy)** | **[繁體中文完整說明](#繁體中文完整說明)** | **[SAEnguine Base Bundles](https://github.com/TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches)** | **[GL-MT6000 Builder](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder)**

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
| **`h72`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256) | `patches-7673/` *(21.02 shell)* |
| **`y72`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256) | `patches-7673/` *(21.02 shell)* |
| **`c72`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle (dual-layer SHA256) | `patches-7672/` |
| **`h73`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |
| **`y73`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |
| **`c73`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.3` | Upstream native `patches-7673/` | `patches-7673/` |

> **Why do `h72` and `y72` output to `patches-7673/`?** On ImmortalWrt `openwrt-21.02` (`hanwckf` / `Yuzhii0718`), `mt_wifi/Makefile` always loads patches from `patches-7673/` even when swapped to the `v7.6.7.2` SDK tarball (`mt79xx_20231229-4012a0.tar.xz`). On ImmortalWrt `25.12` (`chasey-dev`), `v7.6.7.2` has its own dedicated `patches-7672/` folder.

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
└── HotPot.zip     # Modular unified-diff archive (flat or organized as M1/..M7/)
                   # — OR place loose .patch / .diff files directly under Neon/ (e.g., Neon/M5/*.patch)
```

### Filename Routing Rules (No `.json` Manifest Needed)

Every `.patch` or `.diff` file inside `Neon/HotPot.zip` (or recursively under `Neon/`) routes itself purely through tokens in its filename (split by `_`, `-`, `.`, `+`, spaces, parentheses, or brackets; `__MACOSX` and dotfiles are automatically ignored):

| Token Category | Recognized Tokens | Resolves To |
|---|---|---|
| **Exact Broths** | `h72`, `y72`, `c72`, `h73`, `y73`, `c73` | That specific tree only |
| **All-6 Shorthands** | `all`, `all6`, `6tree` | `h72`, `y72`, `c72`, `h73`, `y73`, `c73` |
| **SDK Shorthands** | `all72` / `t72` and `all73` / `t73` | All `v7.6.7.2` trees (`h72, y72, c72`) or all `v7.6.7.3` trees (`h73, y73, c73`) |
| **21.02 Shorthands** | `hy72`, `hy73`, `hy` | `h72+y72`, `h73+y73`, or all four `hanwckf`+`Yuzhii0718` trees (`h72, y72, h73, y73`) |
| **Exclusions** | `noh72`, `noy72`, `noc72`, `noh73`, `noy73`, `noc73` | Removes that tree from any matched shorthand (e.g., `XYZ_M51b_all_noc73.patch` → all 5 trees except `c73`) |

- **Auto-Numbering (`XYZ_` / `XYZ-`)**: Start filenames with `XYZ_` or `XYZ-` (case-insensitive). `HotPot.py` scans existing numbered patches in each destination folder (e.g., max `064`, auto-detecting digit width ≥ 3), preserves the separator (`_` or `-`), and replaces `XYZ` sequentially (`065_...`, `066_...`).
- **Deterministic Natural Sorting**: Patches are sorted naturally by `(parent_folder, clean_stem, filename)` so `M2` always comes before `M10` and `M51a` before `M51b` before `M52`.
- **Dual Output Modes (Scheme B)**:
  - `--mode split` *(default)*: Emits individually numbered modular patches for step-by-step auditing, `quilt` review, and 6-point verification. When `--verify-tree` is enabled, destination directories are written **atomically** only if every patch passes `--fuzz=0`.
  - `--mode combined`: Produces one single auto-numbered release patch per broth (default `<NNN>-neon-hotpot-<broth>-combined.patch`). When paired with `--verify-tree`, builds a **true snapshot-merged unified diff** via GNU `diff -u` (preserving exact CRLF/LF and `\ No newline at end of file`), self-verifies it on a clean copy at `--fuzz=0`, and asserts **byte-for-byte tree equivalence** against the sequentially patched tree.
- **Built-In Safety Guards**:
  - Untagged `.patch`/`.diff` files fail immediately with exit code `2` (unless `--ignore-untagged` is set).
  - In `--mode combined` without `--verify-tree`, overlapping target files fail fast to prevent broken multi-stage diffs (unless `--allow-concat-overlap` is explicitly forced).
  - Line endings (`CRLF`/`LF`) are preserved untouched by default so MediaTek SDK CRLF hunks never break.

---

## GitHub Actions Automated Pipeline (YAML Workflow Guide)

The repository ships with a 5-stage GitHub Actions workflow (**`PiSKuit Neon HotPot Hotfix Patch Suite Builder`**) triggered manually via **Actions → Run workflow (`workflow_dispatch`)**. It automates baseline checkout, `Neon/HotPot.py` execution, forensic conflict debugging, OpenWrt 4-layer `quilt refresh`, optional real OpenWrt compilation, and GitHub Releases publishing. All custom env vars are prefixed with `HP_` so they never collide with OpenWrt Make variables.

### How the 5 Stages Work

1. **Stage 1 — `plan-and-hotpot` (Prep Baselines, `HotPot.py` Sort & Forensic 0-Fuzz Verify)**
   - Stages patches from `Neon/HotPot.zip` or `Neon/` (with optional `patch_filter` subsetting).
   - Fetches upstream repos (`pinned` commits or `latest` HEAD), parses kernel versions (`include/kernel-5.4` or `target/linux/generic/kernel-6.12`), pulls & dual-layer SHA256-verifies `7.6.7.2` SAEnguine base bundles, downloads read-only `mt_wifi` SDK tarballs, overlays `package/mtk/drivers/mt_wifi/src`, and applies baseline patches.
   - Runs `Neon/HotPot.py` across all active broths. Passing broths move to Stage 2; **any failed broth triggers the Non-Stop Forensic Conflict Analyzer**.
2. **Stage 2 — `quilt-refresh-and-bundle` (Parallel Per-Broth 4-Layer Quilt Verification & Packaging)**
   - Runs in parallel for each passing broth:
     - **`[1/4]` Ground-Truth Reference Tree**: Applies unrefreshed patches with OpenWrt's `--fuzz=2 -p1`.
     - **`[2/4]` OpenWrt Standard `dry quilt refresh`**: Replays every patch through `quilt push` + `quilt refresh -p ab --no-timestamps --no-index`. In `release_*` profiles, **any warning on a new HotPot patch aborts the release**.
     - **`[3/4]` Strict `0-Fuzz / 0-Offset` & Byte-Identical Check**: Re-applies **100% of refreshed patches** from scratch with `patch --fuzz=0 -p1`, rejects any fuzz/offset/warning, and runs `diff -ruN` against `[1/4]` to guarantee zero semantic drift.
     - **`[4/4]` C-Source Baseline Integrity Audit**: Checks core `7.6.7.2` SAEnguine security anchors (`[INTACT]` vs `[NOTICE: MODIFIED BY HOTPOT]`).
   - Packages the drop-in `.tar.gz`, full audit `-full.zip`, reports, `diff_hotpot_vs_baseline.txt`, dual-layer `sha256sum.txt`, and `release_notes.md`.
3. **Stage 3 — `compile-gate` (Optional Real OpenWrt Compile Verification)**
   - Runs only if `compile_verify != none` and Stages 1–2 succeed for all broths.
   - Clones each target OpenWrt repo at the exact verified SHA, verifies the generated bundle with dual-layer SHA256, configures `glinet_gl-mt6000` (MT7986 AX6000), and compiles either `mt_wifi` (`mt_wifi_only`) or a full image (`full_firmware`).
4. **Stage 4 — `publish-releases` (GitHub Releases & Auto-Pruning)**
   - Runs only in `release_split` / `release_combined` when **every** active broth passes Stages 1–3.
   - Publishes per-broth releases (`v<driver_dot>-<dev_id>-k<kernel>-<short_sha>`) and prunes older releases per broth prefix, keeping the newest **3** (`HP_KEEP_RELEASES=3`).
5. **Stage 5 — `final-verdict` (Consolidated Gate)**
   - Always runs to publish a 5-stage summary table in GitHub Step Summary and fails the run if any stage or broth did not pass.

### All 9 `workflow_dispatch` Input Parameters

| Parameter | Default | Options | Plain-English Explanation & How It Drives `HotPot.py` |
|---|---|---|---|
| **`run_profile`** | `debug_verify` | `debug_verify`<br>`release_split`<br>`release_combined` | • `debug_verify`: Test, run forensic diagnostics, and upload Artifacts only (**never** publishes GitHub Releases); defaults `HotPot.py` to `--mode split`.<br>• `release_split`: Publishes modular per-file bundles (`--mode split`).<br>• `release_combined`: Publishes snapshot-merged single-patch bundles (`--mode combined`). |
| **`target_trees`** | `all_6` | `all_6`, `all_7672`, `all_7673`,<br>`h72`, `y72`, `c72`, `h73`, `y73`, `c73` | Chooses which broths are built and passed to `HotPot.py --dst` and `--verify-tree`. Pick a single broth (e.g., `c73`) when iterating quickly on one tree. |
| **`ref_mode`** | `pinned` | `pinned`<br>`latest` | • `pinned`: Uses verified locked commits and requires exact `7.6.7.2` SAEnguine tag matches.<br>• `latest`: Tracks upstream branch HEAD (for `7.6.7.2`, automatically falls back to the newest matching SAEnguine release tag if an exact commit bundle does not yet exist). |
| **`source_mode`** | `auto` | `auto`<br>`zip_only`<br>`neon_dir_only` | Selects what gets passed to `HotPot.py --source`:<br>• `auto`: Uses `Neon/HotPot.zip` if present, otherwise scans `Neon/` recursively.<br>• `zip_only`: Strictly requires `Neon/HotPot.zip`.<br>• `neon_dir_only`: Ignores `.zip` and loads loose `.patch`/`.diff` files under `Neon/`. |
| **`patch_filter`** | `""` *(empty)* | Comma-separated substrings (e.g., `M51b` or `M5,M6`) | **Debug-only filter**: Stages only patches whose relative path matches any listed substring (case-insensitive).<br>**Safety block:** Automatically rejected in `release_split` and `release_combined` so partial bundles can never be published by mistake. |
| **`prefix_mode`** | `mt_wifi` | `mt_wifi`<br>`keep`<br>`strip-mt_wifi` | Passed directly to `HotPot.py --prefix-mode`.<br>**Keep `mt_wifi` for CI & OpenWrt**: Stage 2 (`quilt refresh` & `-p1` strict verify) requires `a/mt_wifi/...` and `b/mt_wifi/...` headers. |
| **`strict_zero_offset`** | `false` | `true` / `false` | Appends `--strict-zero-offset` to `HotPot.py`, rejecting any line offset *before* Stage 2 `quilt refresh`. (Note: Stage 2 `[3/4]` **always** enforces strict `0-fuzz / 0-offset` *after* `quilt refresh`.) |
| **`compile_verify`** | `none` | `none`<br>`mt_wifi_only`<br>`full_firmware` | Controls Stage 3:<br>• `none`: Fast patch + 4-layer `quilt` verification only.<br>• `mt_wifi_only`: Compiles OpenWrt toolchain, kernel, and `package/mtk/drivers/mt_wifi`.<br>• `full_firmware`: Full `glinet_gl-mt6000` firmware build. |
| **`hotpot_mode_override`** | `auto_by_profile` | `auto_by_profile`<br>`split`<br>`combined` | Overrides `HotPot.py --mode`. Handy for setting `run_profile=debug_verify` + `hotpot_mode_override=combined` to dry-run combined single-file builds without publishing a Release. |

### Common One-Click Workflow Presets

1. **Quickly debug one module on one tree**:
   - `run_profile=debug_verify`, `target_trees=c73`, `source_mode=auto`, `patch_filter=M51b`, `compile_verify=none`
2. **Test all 6 trees in combined mode without publishing**:
   - `run_profile=debug_verify`, `target_trees=all_6`, `hotpot_mode_override=combined`, `prefix_mode=mt_wifi`, `compile_verify=mt_wifi_only`
3. **Official 6-tree Release (Split or Combined)**:
   - `run_profile=release_split` *(or `release_combined`)*, `target_trees=all_6`, `ref_mode=pinned`, `patch_filter=""`, `prefix_mode=mt_wifi`, `compile_verify=mt_wifi_only` *(or `none`)*

### Reading the Forensic Conflict Bundle (`debug-conflicts-run<N>`)

If any broth fails Stage 1, the workflow **does not stop at the first error**—it scans the entire patch queue for every failed broth, classifies each failure, and uploads `debug-conflicts-run<N>`:

```text
work/debug_conflicts/
├── CONFLICT_SUMMARY.md                              # Also shown directly in GitHub Actions Step Summary
└── <broth>/
    └── <idx>_<VERDICT>_<planned_patch_name>/
        ├── 00_diagnosis.txt                         # Verdict, prior patches on same file, GNU patch log,
        │                                            # reverse-apply (-R) check & smart hunk anchor line slices
        ├── 01_failed_patch_exact.patch              # Exact normalized patch bytes fed to GNU patch (+ SHA256)
        ├── 02_rejects/                              # Real GNU patch *.rej files from isolated replay
        └── 03_current_source_full/                  # Exact C source file at failure point + *.numbered.txt
```

- **`ALREADY_APPLIED_OR_DUPLICATE`**: Reverse-apply (`patch -R`) succeeded — the fix is already present in baseline or duplicated by an earlier HotPot patch.
- **`CONTEXT_DRIFT_FUZZ2_OK`**: Fails `--fuzz=0` but passes `--fuzz=2` — surrounding lines shifted; open `00_diagnosis.txt` to grab the exact anchor lines and refresh context.
- **`OFFSET_REJECTED`**: Passed `--fuzz=0` with a line offset while `strict_zero_offset=true`.
- **`HARD_CONFLICT`**: Hunk mismatches even at `--fuzz=2` (or cascades from an earlier skipped patch on the same file).

| Uploaded Artifact | When Uploaded | What's Inside |
|---|---|---|
| `hotpot-verify-report-run<N>` | Always | `hotpot_verify_report.txt`, `hotpot_console.log`, `staged_inventory.txt`, `work/meta/*.json` |
| `debug-conflicts-run<N>` | Any broth fails Stage 1 | Full Forensic Conflict Bundle (`.patch`, `.rej`, `00_diagnosis.txt`, full numbered C sources) |
| `hotpot-bundle-<broth>-k<kernel>-<sha>` | Per passing broth (Stage 2) | Drop-in `.tar.gz`, audit `-full.zip`, verification logs, baseline diff, `sha256sum.txt`, `bundle_meta.json`, `release_notes.md` |
| `debug-quilt-rejects-<broth>-run<N>` | Stage 2 fails | `rejects/`, `verify_report.txt`, `apply_orig.log` |
| `debug-compile-<broth>-run<N>` | Stage 3 fails | `openwrt/build.log`, `openwrt/build_dir/**/*.rej` |

---

## Standalone Local Usage & Full CLI Reference (`Neon/HotPot.py`)

`Neon/HotPot.py` has **zero external Python dependencies** (standard library + GNU `patch` and optional GNU `diff`) and can be run directly on your machine for inventory checks, local sorting, verification, or merged release generation.

### Complete CLI Arguments Table (All 16 Flags)

| Flag | Type / Choices | Default | What It Does |
|---|---|---|---|
| `--source <PATH>` | Path (`.zip` or dir) | `Neon/HotPot.zip` | Input `.zip` archive or unpacked directory (scanned recursively for `.patch`/`.diff`). Running with `--source` alone (no `--dst`, `--out-root`, or `--verify-tree`) runs **read-only inventory mode**. |
| `--mode` | `split` \| `combined` | `split` | `split` outputs individual numbered patches per broth; `combined` merges all patches for each broth into one release patch. |
| `--combined-name <TPL>` | String template | `neon-hotpot-{broth}-combined.patch` | Filename suffix (after `<NNN><sep>`) used in `--mode combined`. Supports `{broth}` placeholder. |
| `--allow-concat-overlap` | Boolean flag | `False` | Only applies to `--mode combined` **without** `--verify-tree`: forces raw concatenation even when multiple sub-patches edit the same C file (otherwise fails fast to prevent malformed diffs). |
| `--dst BROTH=DIR` | Repeatable | *(none)* | Maps a specific broth (`h72`, `y72`, `c72`, `h73`, `y73`, `c73`) to its destination patch folder. Scans existing patches in `DIR` to detect the highest current number. |
| `--out-root <DIR>` | Directory path | *(none)* | Convenience shorthand that auto-maps all 6 broths into `<DIR>/h72/`, `<DIR>/y72/`, ..., `<DIR>/c73/` (explicit `--dst` flags take precedence). |
| `--verify-tree BROTH=SRCDIR` | Repeatable | *(none)* | Runs sequential GNU `patch --fuzz=0` verification on a temporary copy of `SRCDIR` (auto-detecting `-p1/-p0/-p2`). In `--mode split`, prevents writing to `--dst` on failure; in `--mode combined`, enables **true snapshot-merged unified diff + byte-for-byte self-check**. |
| `--apply-in-place` | Boolean flag | `False` | After all verification checks pass, applies the verified patch(es) directly onto the real `--verify-tree` `SRCDIR`. |
| `--strict-zero-offset` | Boolean flag | `False` | Fails verification if GNU `patch` reports any line number shift (`offset ±N lines`) even when `--fuzz=0` succeeds. |
| `--prefix-mode` | `keep` \| `mt_wifi` \| `strip-mt_wifi` | `keep` *(CI uses `mt_wifi`)* | Normalizes diff headers (`---`, `+++`, `diff --git`):<br>• `keep`: Leaves original paths untouched.<br>• `mt_wifi`: Rewrites `a/embedded/...` → `a/mt_wifi/embedded/...` across all 13 `mt_wifi` subdirs (required for OpenWrt `PKG_BUILD_DIR -p1` & `quilt`).<br>• `strip-mt_wifi`: Strips `mt_wifi/` (`a/mt_wifi/...` → `a/...`) for trees unpacked directly inside `mt_wifi/`. |
| `--sep` | `auto` \| `-` \| `_` | `auto` | Separator placed after the auto-generated patch number. `auto` preserves each file's original `XYZ_` or `XYZ-` separator in `split` mode and uses `-` in `combined` mode. |
| `--start-num <INT>` | Integer | *(auto: max + 1)* | Overrides the starting patch number instead of auto-detecting `max_existing + 1` in `--dst`. |
| `--normalize-lf` | Boolean flag | `False` | Converts `CRLF` to `LF` while loading patches. **Off by default** to preserve MediaTek SDK files that contain CRLF line endings. |
| `--dry-run` | Boolean flag | `False` | Runs full sorting, numbering, and `--verify-tree` checks without writing any `.patch` files to `--dst` / `--out-root`. |
| `--ignore-untagged` | Boolean flag | `False` | Emits a warning instead of exiting with code `2` when a `.patch` file lacks a recognized broth token. |
| `--report <FILE>` | File path | *(none)* | Saves the complete sorting, SHA256, and verification report as plain text. |

### Practical Local Recipes

#### 1. Read-Only 6-Broth Inventory Check (No Files Written)

```bash
python3 Neon/HotPot.py --source Neon/HotPot.zip
# Or scan an unpacked folder directly:
python3 Neon/HotPot.py --source Neon/
```

#### 2. Quick Local Sort into `<out-root>/<broth>/` (Dry-Run Preview First)

```bash
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --prefix-mode mt_wifi \
  --out-root work/sorted_preview \
  --dry-run
```

*(Remove `--dry-run` to write the sorted & auto-numbered patches into `work/sorted_preview/{h72,y72,c72,h73,y73,c73}/`.)*

#### 3. Split Mode (`--mode split`) — Auto-Numbering & Strict `0-Fuzz / 0-Offset` Verify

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

#### 4. Combined Release Mode (`--mode combined`) — Snapshot-Merged Single Patch + Byte-for-Byte Self-Check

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

- **First-Generation SAEnguine Modular Backports**: [TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches](https://github.com/TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches)
- **Automated GL-MT6000 (Flint 2) Firmware Builder**: [TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder)
- **Public Disclosures**: [SAEnguine (2026-12-12)](https://subjective.work/blog/saenguine/en.html) | [PiSKuit (2026-12-18)](https://subjective.work/blog/piskuit/en.html)
- **Upstream Trees**: [`hanwckf`](https://github.com/hanwckf/immortalwrt-mt798x) | [`Yuzhii0718`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf) | [`chasey-dev`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)

---

## Legal & Patch-Only Redistribution Notice

This repository **does not host or redistribute MediaTek's proprietary SDK tarballs** (`mt79xx_20231229-4012a0.tar.xz` / `mt79xx_20250408-705eb4.tar.xz` / `warp_*.tar.xz`), nor does it host third-party exploit/PoC scripts or mirrored articles. Only defensive unified diff `.patch` files, automation scripts, verification logs, and SHA256 checksums are published.

---

## 繁體中文完整說明

### 專案背景與修補範疇

繼 2026 年 12 月 12 日 `SAEnguine` 漏洞與 12 月 18 日後續揭露的 **`PiSKuit`** 報告後，MediaTek MT798x 閉源無線驅動 `mt_wifi` 在廠商與社群初代修補之後仍存在多項致命缺陷：

- **`PiSKuit` 核心漏洞（P1–P8）**：包含 `WPACheckAKM` 狀態污染（P1）、DPP／OWE AKM 清單繞過密碼驗證（P2–P4）、在密碼網路上直接完成 OWE DH 交換並繞過全零 PMK 防護（P5）、非法橢圓曲線座標觸發 `ecc_point_find_by_x` 核心無窮迴圈凍結路由器（P6），以及 `delete_saeinstance_entry` 過早 `break` 結合跨 BSS AssocReq 踢除的 WPA3 劫持鏈（P7–P8）。
- **`v7.6.7.2` 殘存缺口與大量新發現漏洞**：除補齊 `v7.6.7.2` 缺失之 4 項官方 `v7.6.7.3` 記憶體安全修復與未修協議缺陷外，本專案針對 **`hanwckf`、`Yuzhii0718`、`chasey-dev`** 三大上游各自的 **`v7.6.7.2` 與 `v7.6.7.3` 全六樹** 進行逐行源碼實證，一併封堵原作者未提及的大量額外漏洞與上游修補回歸（如 `cmm_wpa.c` `KeyAck=0` 漏擋 `!ap_role`、`rsnxe_ie_len` `UCHAR` 256 歸零溢寫、`WARP_512_SUPPORT` 前置篡改、`c73` 跨 BSS 誤刪 SAE 實例、`WTBL_TDD` 空指標解參考與舊版 Kernel `<crypto/utils.h>` 相容性問題）。

### 拆解命名裡的諧音梗、詞源與反諷：`SAEnguine`、`PiSKuit` 與 `Neon HotPot`

原作者在兩波披露的命名中皆藏有「**諧音 × 漏洞對應 × 反諷隱喻**」三重雙關，而本專案的命名也與其正面呼應：

- **`SAEnguine`（`SAE` 諧音 *Sanguine*，樂觀的）**：表面聽起來像是「樂觀美好」，實則狠狠反諷 MediaTek 閉源 `mt_wifi` 在 WPA3-SAE 與管理幀驗證上千瘡百孔，現實**一點都不像「樂觀」那樣美好**。
- **`PiSKuit`（`PSK` 諧音 *Biscuit*，餅乾）**：針對 WPA2/WPA3 預共用金鑰（PSK）驗證繞過與初代修補回歸，表面聽起來像餅乾，但實際安全性既**不像餅乾一樣好吃**，反而更像乾硬的餅乾——**餅乾很脆、一碰就碎**（只需兩幀即可繞過密碼、一個不在曲線上的 `x` 座標就能讓路由器核心死機凍結）。
- **`Neon`（古希臘文 *néon* / `νέον`，原意為「新的」）**：
  - 源自古希臘形容詞 *néos*（`νέος`，意為「新的」，與英文 *new* 同屬印歐語系字根 `*newo-`）。1898 年英國化學家威廉·拉姆齊（William Ramsay）與莫里斯·特拉弗斯（Morris Travers）分離出這種全新惰性氣體後，依其 13 歲兒子提議改採更順口的希臘文 *neon* 命名；1910 年代再經喬治·克洛德（Georges Claude）發明霓虹燈而延伸出鮮明發光之意。
  - 在本專案中，**`Neon` 直指「新發現」**——代表在原作者揭露範圍之外，從六棵驅動樹原始碼中全新揪出並點亮的大量未公開漏洞與回歸缺陷。
- **`HotPot`（`HP` 同步呼應 *Hotfix Patches*）**：
  - 呼應本次龐大的模組化修補群，將六棵目標樹（`h72 / y72 / c72 / h73 / y73 / c73`）比喻為**六種不同火鍋湯頭**。採「**方案 B 嚴格唯一錨點生成（`--mode split` 逐模組除錯與 6 項強制審查 / `--mode combined` 快照合併單檔發布）＋ 零 `.json` 檔名自動分揀（`Neon/HotPot.py`）**」，經 CI `patch --fuzz=0` 與位元組級一致性自驗後匯出最終靜態 `0-fuzz / 0-offset` 補丁包。

---

### 怎麼用？三步驟看懂「零 JSON 檔名路由」

不需要撰寫任何 `manifest.json`，只要把補丁放進 `Neon/HotPot.zip`（或直接放在 `Neon/` 子資料夾如 `Neon/M5/`），依檔名關鍵字就會自動分發到對應的樹：

1. **開頭編號佔位符**：檔名以 `XYZ_` 或 `XYZ-` 開頭（例如 `XYZ_M51b_all_noc73.patch`），`HotPot.py` 會自動檢查目標目錄現有的最大編號（例如 `064`），依序接續改名為 `065_...`、`066_...`。
2. **湯頭目標標籤**（以 `_`、`-`、`.`、`+` 等符號分隔）：
   - **單樹指定**：`h72`、`y72`、`c72`、`h73`、`y73`、`c73`
   - **群組簡寫**：`all` / `all6` / `6tree`（全六樹）、`all72` / `t72`（全 7.6.7.2）、`all73` / `t73`（全 7.6.7.3）、`hy72`（`h72+y72`）、`hy73`（`h73+y73`）、`hy`（`h72+y72+h73+y73`）
   - **排除標籤**：`noh72`、`noy72`、`noc72`、`noh73`、`noy73`、`noc73`（例如 `all_noc73` 代表除 `c73` 外的五棵樹）
3. **自動自然排序**：依「資料夾名稱 → 去除 `XYZ` 後的檔名」自然排序（確保 `M2` 排在 `M10` 前面、`M51a` 排在 `M51b` 前面），並且預設保留原始換行格式（不亂動 MTK SDK 的 CRLF）。

---

### 操作方式一：使用 GitHub Actions 自動化 Workflow（推薦）

到本倉庫的 **Actions → `PiSKuit Neon HotPot Hotfix Patch Suite Builder` → Run workflow**，選擇下方參數即可一鍵執行 5 階段自動化流程（`1. 基準準備＋HotPot 0-fuzz 驗證` → `2. OpenWrt 四層 Quilt Refresh 與打包` → `3. 選配實編驗證` → `4. 發布 GitHub Releases` → `5. 最終總結守門`）。

#### Workflow 9 個觸發參數白話對照表

| 參數 | 預設值 | 怎麼選？白話說明 |
|---|---|---|
| **`run_profile`** | `debug_verify` | • `debug_verify`：**純測試／除錯模式**，只會上傳驗證報告與衝突包，絕不發布 Release（預設呼叫 `HotPot.py --mode split`）。<br>• `release_split`：**正式發布分模組補丁包**（`--mode split`）。<br>• `release_combined`：**正式發布合併單檔補丁包**（`--mode combined`）。 |
| **`target_trees`** | `all_6` | 要跑哪幾棵樹：`all_6`（全六樹）、`all_7672`、`all_7673`，或單選 `h72` / `y72` / `c72` / `h73` / `y73` / `c73`（修單一衝突時只跑一棵最快）。 |
| **`ref_mode`** | `pinned` | `pinned` 使用已驗證鎖定的上游 commit；`latest` 改拉上游分支最新 HEAD（`7.6.7.2` 若還沒有同 commit 基準包會自動改抓最新對應的 SAEnguine Release）。 |
| **`source_mode`** | `auto` | `auto`（有 `Neon/HotPot.zip` 就用 zip，沒有就掃描 `Neon/` 目錄）、`zip_only`（只認 zip）、`neon_dir_only`（忽略 zip 直接讀 `Neon/` 內散裝補丁）。 |
| **`patch_filter`** | *(留空)* | **除錯專用過濾器**：填逗號分隔關鍵字（如 `M51b` 或 `M5,M6`）只測試部分補丁。**防呆機制：在 `release_*` 模式下填寫會直接阻斷，避免誤發布不完整補丁包。** |
| **`prefix_mode`** | `mt_wifi` | 傳給 `HotPot.py --prefix-mode`。<br>**重要：在 CI 務必保持 `mt_wifi`**，因為 Stage 2 的 OpenWrt `quilt refresh` 與 `-p1` 驗證需要 `a/mt_wifi/...` 路徑前綴。 |
| **`strict_zero_offset`** | `false` | 勾選 `true` 會在 Stage 1 就開啟 `HotPot.py --strict-zero-offset`（連行號偏移都不允許）；未勾選也沒關係，Stage 2 完成 `quilt refresh` 後仍會強制 100% `0-fuzz / 0-offset` 驗證。 |
| **`compile_verify`** | `none` | Stage 3 實編閘門：`none`（最快，只做補丁與四層 Quilt 驗證）、`mt_wifi_only`（只編譯 `mt_wifi` 驅動）、`full_firmware`（完整編譯 GL-MT6000 韌體）。 |
| **`hotpot_mode_override`** | `auto_by_profile` | 手動覆寫 `HotPot.py --mode`（`split` 或 `combined`）。例如在 `debug_verify` 下把這項改成 `combined`，就能先試跑單檔合併與打包，確認沒問題再切換成 `release_combined` 發布。 |

#### 衝突時怎麼看診斷包？（法醫級除錯指南）

只要 Stage 1 有任何一棵樹失敗，Workflow **不會卡在第一支錯誤就停下**，而是會把整條佇列跑完並上傳 **`debug-conflicts-run<編號>`**，下載解壓後直接看這幾個檔案就能秒速修正：

- `CONFLICT_SUMMARY.md`（同步顯示在 Actions 摘要頁）：一眼看清每支補丁的判定結果：
  - `ALREADY_APPLIED_OR_DUPLICATE`：反向套用（`patch -R`）成功，代表該修補已在基準樹裡或重複了。
  - `CONTEXT_DRIFT_FUZZ2_OK`：`--fuzz=0` 失敗但 `--fuzz=2` 會過，只是上下文行微移，刷新 context 即可。
  - `OFFSET_REJECTED`：有開啟 `strict_zero_offset` 且回報行號偏移。
  - `HARD_CONFLICT`：連 `--fuzz=2` 都對不上（或因前面同檔案補丁失敗造成連鎖影響）。
- `<湯頭>/<序號>_<判定>_<補丁名>/`：
  - `00_diagnosis.txt`：列出前面哪些補丁動過同一支 C 檔、GNU `patch` 錯誤輸出，以及**自動定位出的目前 C 檔最接近錨點行號片段**。
  - `01_failed_patch_exact.patch`：實際送進 `patch` 的精確位元組（附 SHA256）。
  - `02_rejects/`：真實 `.rej` 拒絕檔。
  - `03_current_source_full/`：失敗當下那支 C 檔案的完整內容與帶行號版本（`*.numbered.txt`）。

---

### 操作方式二：本機單獨執行 `Neon/HotPot.py`（全 16 個參數速查）

`Neon/HotPot.py` 僅使用 Python 3 標準函式庫（驗證模式需系統有 GNU `patch`），不需要啟動 GitHub Actions 就能在本機盤點、分揀、驗證或合併補丁。

| CLI 參數 | 預設值 | 白話用途說明 |
|---|---|---|
| `--source <路徑>` | `Neon/HotPot.zip` | 指定 `.zip` 或散裝補丁資料夾。**只給這個參數（不給 `--dst`/`--out-root`/`--verify-tree`）就是「唯讀盤點模式」**，只印出六樹各自會收到哪些補丁。 |
| `--mode <split\|combined>` | `split` | `split` 輸出逐支編號補丁；`combined` 每棵樹合併輸出為單一補丁檔。 |
| `--combined-name <範本>` | `neon-hotpot-{broth}-combined.patch` | `--mode combined` 輸出檔名的後半段範本（自動接在 `<編號>-` 後面）。 |
| `--allow-concat-overlap` | 關閉 | 僅在「`--mode combined` 且沒給 `--verify-tree`」時生效：強制允許直接串接動到同一支 C 檔的多個補丁（預設會直接報錯保護，建議一律搭配 `--verify-tree` 做快照合併）。 |
| `--dst <湯頭>=<目錄>` | *(可重複指定)* | 指定各湯頭（`h72`～`c73`）的輸出補丁目錄，並自動掃描該目錄現有最大編號。 |
| `--out-root <目錄>` | *(選填)* | 懶人輸出參數：自動把六棵樹對應輸出到 `<目錄>/h72/` ～ `<目錄>/c73/`。 |
| `--verify-tree <湯頭>=<源碼樹>` | *(可重複指定)* | 指定已套用完基準補丁的 `mt_wifi` 源碼樹，啟用逐支 `patch --fuzz=0` 驗證（失敗就不會寫入 `--dst`）；在 `--mode combined` 下會自動以快照計算真正乾淨的合併 Unified Diff 並做位元組等價自驗。 |
| `--apply-in-place` | 關閉 | 當 `--verify-tree` 全部驗證通過後，順便把補丁實際套用到該源碼樹目錄。 |
| `--strict-zero-offset` | 關閉 | 只要 GNU `patch` 回報 `offset ±N lines` 就直接判定失敗。 |
| `--prefix-mode <模式>` | `keep` *(CI 傳入 `mt_wifi`)* | 規範化 diff 路徑標頭：`keep`（原樣保留）、`mt_wifi`（補上 `a/mt_wifi/...`，**OpenWrt 套件編譯必用**）、`strip-mt_wifi`（移除 `mt_wifi/` 前綴）。 |
| `--sep <auto\|-\|_>` | `auto` | 自動編號後的分隔符號：`auto` 在 `split` 模式保留原檔的 `XYZ_` 或 `XYZ-`，在 `combined` 模式固定用 `-`。 |
| `--start-num <數字>` | 自動偵測最大值 + 1 | 手動強制指定起始編號（例如 `--start-num 100`）。 |
| `--normalize-lf` | 關閉 | 讀取時把 `CRLF` 轉成 `LF`（預設關閉，避免破壞 MediaTek SDK 原本的 CRLF 檔案）。 |
| `--dry-run` | 關閉 | 試跑分揀、編號與驗證，但**不實際寫入任何檔案**到 `--dst` / `--out-root`。 |
| `--ignore-untagged` | 關閉 | 遇到檔名漏寫湯頭標籤的 `.patch` 時改為警告而非直接報錯（exit code `2`）。 |
| `--report <檔案>` | *(選填)* | 把完整分揀結果、SHA256 與驗證日誌另存為文字檔。 |

#### 本機常用指令範例

```bash
# 1. 唯讀盤點：只看 Neon/HotPot.zip（或 Neon/）分到六棵樹的清單
python3 Neon/HotPot.py --source Neon/HotPot.zip

# 2. 預覽分揀結果（不寫入檔案），順便統一補上 OpenWrt 需要的 mt_wifi/ 前綴
python3 Neon/HotPot.py --source Neon/HotPot.zip --prefix-mode mt_wifi --out-root work/preview --dry-run

# 3. 單獨針對 c73 做 split 驗證與輸出（需先準備好已套用基準補丁的 work/patched/c73）
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode split \
  --prefix-mode mt_wifi \
  --strict-zero-offset \
  --dst c73=work/hotpot_dst/c73 \
  --verify-tree c73=work/patched/c73 \
  --report work/out/c73_report.txt

# 4. 針對 c73 產生快照合併單檔補丁並自動做位元組級 0-fuzz 反向自驗
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode combined \
  --prefix-mode mt_wifi \
  --dst c73=work/release/c73 \
  --verify-tree c73=work/patched/c73 \
  --report work/out/c73_combined_report.txt
```

> **法律與純補丁聲明**：本倉庫採純防禦性 `.patch` 發布模式，**不託管 MediaTek 閉源驅動壓縮包、第三方攻擊驗證腳本（PoC）或轉載原文**。
