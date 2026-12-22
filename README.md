# [MediaTek MT798x `mt_wifi` PiSKuit & Extended Audit Vulnerabilities — Neon HotPot 6-Tree Patch Suite (`v7.6.7.2` / `v7.6.7.3`)](https://tw641.github.io/MediaTek-MTK-PiSKuit-mt_wifi-Neon-HotPot-Patches/)

> [!IMPORTANT]
> **商務與技術合作洽談（僅限研發與商務合作）：** 如果您有樣機寄送、樣機實測、外部研發、開發協作、開箱測試、深入評測、業務合作、商業合作或夥伴關係等相關需求，可透過我於 GitHub 公開之 Email 聯絡我（組織：[https://github.com/TW641](https://github.com/TW641)｜個人：[https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)）。
>
> **Business & Technical Collaboration Inquiries (R&D & Commercial Only):** If you have needs related to hardware sample shipping, hands-on sample testing, external R&D, development collaboration, unboxing tests, in-depth technical reviews, business or commercial cooperation, or strategic partnerships, please reach out via the public email listed on my GitHub profiles (Organization: [https://github.com/TW641](https://github.com/TW641)｜Personal: [https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)).

**[English](#why-this-repository-exists)** | **[Naming Irony & Etymology](#decoding-the-naming-irony-saenguine-piskuit-and-neon-hotpot)** | **[6-Broth Matrix](#6-tree-6-broth-target-matrix)** | **[Neon HotPot Architecture](#neon-hotpot-zero-json-auto-sorting--dual-mode-architecture)** | **[繁體中文完整說明](#繁體中文完整說明)** | **[SAEnguine Base Bundles](https://github.com/TW641/MediaTek-MTK-SAEnguine-mt_wifi-Backport-Patches)** | **[GL-MT6000 Builder](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-ImmortalWrt-Builder)**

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

| Broth ID | Upstream Tree | Branch | Baseline Commit | Linux Kernel | `mt_wifi` SDK | Base Patch Stack Before HotPot |
|---|---|---|---|---|---|---|
| **`h72`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle |
| **`y72`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle |
| **`c72`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.2` | TW641 SAEnguine `7.6.7.2` bundle |
| **`h73`** | **[hanwckf/immortalwrt-mt798x](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | `v7.6.7.3` | Upstream `patches-7673/` |
| **`y73`** | **[Yuzhii0718/immortalwrt-mt798x-hanwckf](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | `v7.6.7.3` | Upstream `patches-7673/` |
| **`c73`** | **[chasey-dev/immortalwrt-mt798x-rebase](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | `v7.6.7.3` | Upstream `patches-7673/` |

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

```

### Filename Routing Convention (No `.json` Required)

Every `.patch` file inside `Neon/HotPot.zip` declares its target broths directly in its filename (delimited by `_`, `-`, `.`, or `+`):

* **Auto-number placeholder**: Start filenames with `XYZ_` or `XYZ-` (e.g., `XYZ_M51a_h72_y72_c72.patch`). `HotPot.py` inspects the existing maximum patch number in each destination directory (e.g., `064`) and replaces `XYZ` sequentially (`065`, `066`, ...).
* **Broth tokens**: `h72`, `y72`, `c72`, `h73`, `y73`, `c73`
* **Group shorthands**: `all` / `all6` / `6tree`, `all72` / `t72`, `all73` / `t73`, `hy72` (`h72+y72`), `hy73` (`h73+y73`), `hy` (`h72+y72+h73+y73`)
* **Exclusions**: `noh72`, `noy72`, `noc72`, `noh73`, `noy73`, `noc73` (e.g., `XYZ_M52_all_noc73.patch`)
* **Dual Output Modes (Scheme B)**:
* `--mode split` *(default)*: Emits individually numbered modular patches for step-by-step auditing, `quilt` inspection, and 6-point review. When `--verify-tree` is enabled, destination directories are written **only if** every sequential `0-fuzz` check passes.
* `--mode combined`: Produces a single auto-numbered release patch per broth (`<NNN>-neon-hotpot-<broth>-combined.patch`). When paired with `--verify-tree`, builds a **true snapshot-merged unified diff**, self-verifies the single merged patch at `--fuzz=0`, and asserts **byte-for-byte tree equivalence** against the sequentially patched tree.


* **Strict safety checks**: Untagged `.patch` files fail immediately; overlapping target files in `--mode combined` without `--verify-tree` fail fast to prevent malformed multi-stage diffs.

---

## Quick Start: Using `Neon/HotPot.py`

### 1. Inspect 6-Broth Inventory (Read-Only)

```bash
python3 Neon/HotPot.py --source Neon/HotPot.zip

```

### 2. Split Mode (`--mode split`) — Modular Sorting, Auto-Numbering & Strict `0-Fuzz / 0-Offset` Verify

```bash
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode split \
  --prefix-mode mt_wifi \
  --strict-zero-offset \
  --dst h72=work/bundles/hanwckf/patches-7672 \
  --dst y72=work/bundles/yuzhii0718/patches-7672 \
  --dst c72=work/bundles/chasey-dev/patches-7672 \
  --dst h73=work/repos/hanwckf/package/mtk/drivers/mt_wifi/patches-7673 \
  --dst y73=work/repos/yuzhii0718/package/mtk/drivers/mt_wifi/patches-7673 \
  --dst c73=work/repos/chasey-dev/package/mtk/drivers/mt_wifi/patches-7673 \
  --verify-tree h72=work/patched/hanwckf_7672 \
  --verify-tree y72=work/patched/yuzhii0718_7672 \
  --verify-tree c72=work/patched/chasey_7672 \
  --verify-tree h73=work/patched/hanwckf_7673 \
  --verify-tree y73=work/patched/yuzhii0718_7673 \
  --verify-tree c73=work/patched/chasey_7673 \
  --report work/out/hotpot_split_report.txt

```

### 3. Combined Release Mode (`--mode combined`) — Snapshot-Merged Single Patch + Byte-for-Byte Self-Check

```bash
python3 Neon/HotPot.py \
  --source Neon/HotPot.zip \
  --mode combined \
  --prefix-mode mt_wifi \
  --strict-zero-offset \
  --dst h72=work/release/hanwckf/patches-7672 \
  --dst y72=work/release/yuzhii0718/patches-7672 \
  --dst c72=work/release/chasey-dev/patches-7672 \
  --dst h73=work/release/hanwckf/patches-7673 \
  --dst y73=work/release/yuzhii0718/patches-7673 \
  --dst c73=work/release/chasey-dev/patches-7673 \
  --verify-tree h72=work/patched/hanwckf_7672 \
  --verify-tree y72=work/patched/yuzhii0718_7672 \
  --verify-tree c72=work/patched/chasey_7672 \
  --verify-tree h73=work/patched/hanwckf_7673 \
  --verify-tree y73=work/patched/yuzhii0718_7673 \
  --verify-tree c73=work/patched/chasey_7673 \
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



### 快速運作邏輯

1. 將模組化補丁打包為 `Neon/HotPot.zip`（可依 `M1/`～`M7/` 分資料夾，檔名以 `XYZ_` 開頭並標註湯頭標籤如 `h72`、`all72`、`all_noc73`）。
2. **除錯與審查（`--mode split`）**：`Neon/HotPot.py` 自動偵測各目標目錄現有最大編號（如 `064`），依自然排序改名為 `065_...`、`066_...`，並在驗證全數 `0-fuzz` 通過後才原子寫入目標目錄。
3. **正式合併發布（`--mode combined`）**：搭配 `--verify-tree` 自動在暫存快照上依序套用所有子補丁、計算單一乾淨的合併 Unified Diff，並重新對乾淨源碼樹執行 `0-fuzz` 反向自驗與位元組比對，確保單檔補丁與逐支套用結果 100% 等價。

> **法律與純補丁聲明**：本倉庫採純防禦性 `.patch` 發布模式，**不託管 MediaTek 閉源驅動壓縮包、第三方攻擊驗證腳本（PoC）或轉載原文**。
