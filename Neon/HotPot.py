#!/usr/bin/env python3
"""
Neon/HotPot.py — Filename-Driven 6-Tree Patch Sorter, Auto-Numberer,
                 Dual-Mode Exporter (--mode split / --mode combined) & 0-Fuzz Verifier
Repository: TW641/MediaTek-MTK-PiSKuit-mt_wifi-Neon-HotPot-Patches

Zero-JSON Architecture ("HotPot" / 六湯頭自動分揀):
  - No manifest.json required: every .patch/.diff file inside Neon/HotPot.zip (flat or
    organized under M1/..M7/) routes itself purely via filename tokens:
      Exact broths : h72, y72, c72, h73, y73, c73
      Shorthands   : all / all6 / 6tree (all 6 trees)
                     all72 / t72        (h72, y72, c72)
                     all73 / t73        (h73, y73, c73)
                     hy72               (h72, y72)
                     hy73               (h73, y73)
                     hy                 (h72, y72, h73, y73)
      Exclusions   : noh72, noy72, noc72, noh73, noy73, noc73
                     (e.g. XYZ_M51b_all_noc73.patch -> all except c73)
  - Leading placeholder "XYZ_" or "XYZ-" is replaced automatically with the next sequential
    number detected from each destination patch directory (e.g. max 064 -> 065, 066, ...).
  - Dual output modes (Scheme B):
      --mode split    : Output individual auto-numbered modular patches (default, for debugging/audit).
      --mode combined : Output one single auto-numbered release patch per broth.
                        When --verify-tree is supplied, builds a true snapshot-merged unified diff
                        after sequential 0-fuzz apply, self-verifies the merged patch at 0-fuzz,
                        and confirms byte-for-byte tree equivalence.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

BROTHS: Tuple[str, ...] = ("h72", "y72", "c72", "h73", "y73", "c73")

TREE_ALIASES: Dict[str, Tuple[str, ...]] = {
    "h72": ("h72",),
    "y72": ("y72",),
    "c72": ("c72",),
    "h73": ("h73",),
    "y73": ("y73",),
    "c73": ("c73",),
    "all": BROTHS,
    "all6": BROTHS,
    "6tree": BROTHS,
    "all72": ("h72", "y72", "c72"),
    "t72": ("h72", "y72", "c72"),
    "all73": ("h73", "y73", "c73"),
    "t73": ("h73", "y73", "c73"),
    "hy72": ("h72", "y72"),
    "hy73": ("h73", "y73"),
    "hy": ("h72", "y72", "h73", "y73"),
}

EXCLUDE_ALIASES: Dict[str, str] = {f"no{b}": b for b in BROTHS}

MT_WIFI_SUBDIRS: Tuple[str, ...] = (
    "embedded/",
    "os/",
    "hw_ctrl/",
    "chips/",
    "mac/",
    "phy/",
    "rate_ctrl/",
    "mcu/",
    "wlan_service/",
    "ate/",
    "protocol/",
    "txbf/",
    "include/",
)

XYZ_PREFIX_RE = re.compile(r"^(?:xyz)([_\-]+)", re.IGNORECASE)
LEADING_NUM_RE = re.compile(r"^(\d+)[_\-]")
TOKEN_SPLIT_RE = re.compile(r"[_\-\.\+\s\(\)\[\]]+")


@dataclass
class PatchItem:
    rel_path: str
    filename: str
    clean_stem: str
    xyz_sep: str          # Original separator after XYZ ('_' or '-'), or '-' if no XYZ prefix
    ext: str
    targets: Tuple[str, ...]
    content: bytes
    sha256: str


@dataclass
class PlannedPatch:
    src: PatchItem
    seq_num: int
    out_filename: str
    out_path: Path
    content: bytes
    sha256: str


def natural_sort_key(text: str) -> List[object]:
    """Natural sort key so M2 < M10 and M51a < M51b < M52."""
    parts = re.split(r"(\d+)", text.lower())
    return [int(p) if p.isdigit() else p for p in parts]


def parse_targets_from_filename(filename: str) -> Tuple[str, ...]:
    """Parse broth target tokens from filename stem."""
    stem = Path(filename).stem
    tokens = [t.lower() for t in TOKEN_SPLIT_RE.split(stem) if t]

    included: Set[str] = set()
    excluded: Set[str] = set()

    for tok in tokens:
        if tok in TREE_ALIASES:
            included.update(TREE_ALIASES[tok])
        elif tok in EXCLUDE_ALIASES:
            excluded.add(EXCLUDE_ALIASES[tok])

    return tuple(b for b in BROTHS if b in included and b not in excluded)


def parse_xyz_stem(filename: str) -> Tuple[str, str, str]:
    """Return (clean_stem, xyz_sep, ext)."""
    p = Path(filename)
    stem, ext = p.stem, p.suffix
    m = XYZ_PREFIX_RE.match(stem)
    if m:
        sep = m.group(1)[0]
        clean = stem[m.end():]
        return clean, sep, ext
    return stem, "-", ext


def normalize_patch_prefix(content: bytes, mode: str) -> bytes:
    """
    Normalize unified-diff path headers:
      - keep          : untouched bytes
      - mt_wifi       : a/embedded/... -> a/mt_wifi/embedded/... (OpenWrt PKG_BUILD_DIR -p1)
      - strip-mt_wifi : a/mt_wifi/embedded/... -> a/embedded/... (direct mt_wifi/ -p1)
    """
    if mode == "keep":
        return content

    text = content.decode("utf-8", errors="surrogateescape")
    out_lines: List[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith(("--- ", "+++ ", "diff --git ")):
            if mode == "mt_wifi":
                for sub in MT_WIFI_SUBDIRS:
                    line = re.sub(
                        rf"(?<=[\s])([ab])/{re.escape(sub)}",
                        rf"\1/mt_wifi/{sub}",
                        line,
                    )
            elif mode == "strip-mt_wifi":
                line = re.sub(r"(?<=[\s])([ab])/mt_wifi/", r"\1/", line)
        out_lines.append(line)
    return "".join(out_lines).encode("utf-8", errors="surrogateescape")


def extract_touched_paths(patch_bytes: bytes) -> List[str]:
    """Extract normalized target file paths touched by a unified diff."""
    text = patch_bytes.decode("utf-8", errors="replace")
    paths: List[str] = []
    seen: Set[str] = set()
    for line in text.splitlines():
        if line.startswith(("+++ ", "--- ")):
            raw = line[4:].strip().split("\t")[0].split(" ")[0]
            if not raw or raw == "/dev/null":
                continue
            norm = re.sub(r"/+", "/", raw)
            if norm.startswith(("a/", "b/")):
                norm = norm[2:]
            if norm not in seen:
                seen.add(norm)
                paths.append(norm)
    return paths


def load_patches(
    source_path: Path,
    ignore_untagged: bool = False,
    normalize_lf: bool = False,
) -> Tuple[List[PatchItem], List[str]]:
    """Load all .patch / .diff entries from a .zip file or an extracted directory."""
    raw_entries: List[Tuple[str, bytes]] = []

    if source_path.is_file() and zipfile.is_zipfile(source_path):
        with zipfile.ZipFile(source_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = info.filename.replace("\\", "/")
                parts = [p for p in rel.split("/") if p]
                if not parts or any(p == "__MACOSX" or p.startswith(".") for p in parts):
                    continue
                if not rel.lower().endswith((".patch", ".diff")):
                    continue
                raw_entries.append((rel, zf.read(info)))
    elif source_path.is_dir():
        for p in sorted(source_path.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(source_path).as_posix()
            parts = [part for part in rel.split("/") if part]
            if any(part == "__MACOSX" or part.startswith(".") for part in parts):
                continue
            if not rel.lower().endswith((".patch", ".diff")):
                continue
            raw_entries.append((rel, p.read_bytes()))
    else:
        raise FileNotFoundError(f"Source not found or unsupported format: {source_path}")

    items: List[PatchItem] = []
    untagged: List[str] = []

    for rel, data in raw_entries:
        if normalize_lf:
            data = data.replace(b"\r\n", b"\n")
        fname = rel.rsplit("/", 1)[-1]
        targets = parse_targets_from_filename(fname)
        if not targets:
            untagged.append(rel)
            if not ignore_untagged:
                continue
        clean_stem, xyz_sep, ext = parse_xyz_stem(fname)
        items.append(
            PatchItem(
                rel_path=rel,
                filename=fname,
                clean_stem=clean_stem,
                xyz_sep=xyz_sep,
                ext=ext,
                targets=targets,
                content=data,
                sha256=hashlib.sha256(data).hexdigest(),
            )
        )

    def sort_key(it: PatchItem) -> Tuple[List[object], List[object], List[object]]:
        parent = it.rel_path.rsplit("/", 1)[0] if "/" in it.rel_path else ""
        return (natural_sort_key(parent), natural_sort_key(it.clean_stem), natural_sort_key(it.filename))

    items.sort(key=sort_key)
    return items, untagged


def detect_max_patch_number(patch_dir: Path) -> Tuple[int, int]:
    """Scan existing *.patch / *.diff files in patch_dir -> (max_num, digit_width >= 3)."""
    if not patch_dir.exists():
        return (0, 3)

    max_num = 0
    max_width = 3
    for entry in patch_dir.iterdir():
        if not entry.is_file() or not entry.name.lower().endswith((".patch", ".diff")):
            continue
        m = LEADING_NUM_RE.match(entry.name)
        if m:
            num_str = m.group(1)
            val = int(num_str)
            if val > max_num:
                max_num = val
            if len(num_str) > max_width:
                max_width = len(num_str)
    return (max_num, max_width)


def build_plan_for_tree(
    broth: str,
    all_items: Sequence[PatchItem],
    dst_dir: Path,
    sep_mode: str = "auto",
    min_width: int = 3,
    start_override: Optional[int] = None,
    prefix_mode: str = "keep",
) -> Tuple[int, int, List[PlannedPatch]]:
    """Build deterministic auto-numbered split patch plan for one broth -> (max_existing, width, planned)."""
    max_existing, detected_width = detect_max_patch_number(dst_dir)
    width = max(min_width, detected_width)
    next_num = start_override if start_override is not None else (max_existing + 1)

    matched = [it for it in all_items if broth in it.targets]
    planned: List[PlannedPatch] = []

    for it in matched:
        data = normalize_patch_prefix(it.content, prefix_mode)
        sep = it.xyz_sep if sep_mode == "auto" else sep_mode
        out_name = f"{next_num:0{width}d}{sep}{it.clean_stem}{it.ext}"
        planned.append(
            PlannedPatch(
                src=it,
                seq_num=next_num,
                out_filename=out_name,
                out_path=dst_dir / out_name,
                content=data,
                sha256=hashlib.sha256(data).hexdigest(),
            )
        )
        next_num += 1

    return max_existing, width, planned


def detect_strip_level(patch_bytes: bytes, work_dir: Path) -> int:
    """Auto-detect GNU patch -p strip level (1, 0, or 2) against work_dir."""
    text = patch_bytes.decode("utf-8", errors="replace")
    paths: List[str] = []
    for line in text.splitlines():
        if line.startswith(("+++ ", "--- ")):
            raw = line[4:].strip().split("\t")[0].split(" ")[0]
            if raw and raw != "/dev/null":
                paths.append(raw)
    for p in (1, 0, 2):
        hits = 0
        for raw in paths:
            parts = [seg for seg in re.sub(r"/+", "/", raw).split("/") if seg]
            rel = "/".join(parts[p:]) if len(parts) > p else ""
            if rel and (work_dir / rel).exists():
                hits += 1
        if hits > 0:
            return p
    return 1


def run_gnu_patch(
    patch_bin: str,
    patch_bytes: bytes,
    work_dir: Path,
    fuzz: int = 0,
) -> Tuple[int, int, str]:
    """Run GNU patch on work_dir -> (returncode, strip_level, combined_output)."""
    strip = detect_strip_level(patch_bytes, work_dir)
    cmd = [
        patch_bin,
        f"-p{strip}",
        "--batch",
        "--forward",
        f"--fuzz={fuzz}",
        "--no-backup-if-mismatch",
    ]
    proc = subprocess.run(
        cmd,
        input=patch_bytes,
        cwd=str(work_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_txt = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
    return proc.returncode, strip, out_txt


def generate_unified_diff_bytes(orig_bytes: Optional[bytes], new_bytes: Optional[bytes], rel_path: str) -> bytes:
    """
    Generate a clean POSIX unified diff for a single file using GNU `diff -u` when available
    (preserving exact original line endings and '\\ No newline at end of file'), falling back
    to Python difflib if GNU diff is unavailable.
    """
    from_label = "/dev/null" if orig_bytes is None else f"a/{rel_path}"
    to_label = "/dev/null" if new_bytes is None else f"b/{rel_path}"

    diff_bin = shutil.which("diff")
    if diff_bin:
        with tempfile.TemporaryDirectory(prefix="hotpot_diff_") as td:
            td_path = Path(td)
            f_orig = td_path / "orig"
            f_new = td_path / "new"
            f_orig.write_bytes(b"" if orig_bytes is None else orig_bytes)
            f_new.write_bytes(b"" if new_bytes is None else new_bytes)
            proc = subprocess.run(
                [diff_bin, "-u", "--label", from_label, "--label", to_label, str(f_orig), str(f_new)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if proc.returncode in (0, 1):
                return proc.stdout

    # Fallback pure-Python unified diff (handles missing trailing newlines accurately)
    orig_lines = [] if orig_bytes is None else orig_bytes.decode("utf-8", errors="surrogateescape").splitlines(keepends=True)
    new_lines = [] if new_bytes is None else new_bytes.decode("utf-8", errors="surrogateescape").splitlines(keepends=True)

    raw_diff = list(
        difflib.unified_diff(
            orig_lines,
            new_lines,
            fromfile=from_label,
            tofile=to_label,
            n=3,
        )
    )
    fixed: List[str] = []
    for line in raw_diff:
        if line.startswith(("--- ", "+++ ", "@@ ")):
            fixed.append(line if line.endswith("\n") else line + "\n")
        else:
            if line.endswith("\n"):
                fixed.append(line)
            else:
                fixed.append(line + "\n")
                fixed.append("\\ No newline at end of file\n")
    return "".join(fixed).encode("utf-8", errors="surrogateescape")


def diff_trees_to_unified_patch(
    orig_dir: Path,
    work_dir: Path,
    prefix_mode: str,
) -> Tuple[bytes, List[str]]:
    """Compute a deterministic single-pass unified diff from orig_dir -> work_dir."""
    orig_files: Dict[str, Path] = {}
    work_files: Dict[str, Path] = {}

    for root, _, files in os.walk(orig_dir):
        for fn in files:
            p = Path(root) / fn
            orig_files[p.relative_to(orig_dir).as_posix()] = p

    for root, _, files in os.walk(work_dir):
        for fn in files:
            p = Path(root) / fn
            work_files[p.relative_to(work_dir).as_posix()] = p

    all_rels = sorted(set(orig_files.keys()) | set(work_files.keys()))
    chunks: List[bytes] = []
    changed_files: List[str] = []

    for rel in all_rels:
        ob = orig_files[rel].read_bytes() if rel in orig_files else None
        nb = work_files[rel].read_bytes() if rel in work_files else None
        if ob == nb:
            continue
        changed_files.append(rel)
        chunk = generate_unified_diff_bytes(ob, nb, rel)
        chunk = normalize_patch_prefix(chunk, prefix_mode)
        chunks.append(chunk)

    return b"".join(chunks), changed_files


def trees_are_equal(dir_a: Path, dir_b: Path) -> Tuple[bool, List[str]]:
    """Verify two directory trees are byte-for-byte identical."""
    files_a = {p.relative_to(dir_a).as_posix(): p for p in dir_a.rglob("*") if p.is_file()}
    files_b = {p.relative_to(dir_b).as_posix(): p for p in dir_b.rglob("*") if p.is_file()}
    diffs: List[str] = []
    for rel in sorted(set(files_a) | set(files_b)):
        if rel not in files_a:
            diffs.append(f"only in re-applied tree: {rel}")
        elif rel not in files_b:
            diffs.append(f"missing in re-applied tree: {rel}")
        elif files_a[rel].read_bytes() != files_b[rel].read_bytes():
            diffs.append(f"content mismatch: {rel}")
    return (len(diffs) == 0), diffs


def build_combined_banner(broth: str, planned: Sequence[PlannedPatch], method: str) -> bytes:
    """Build an informative header comment prepended to a combined release patch."""
    lines = [
        f"Subject: [Neon/HotPot] Combined 6-Broth Security Patch ({broth})",
        f"X-HotPot-Broth: {broth}",
        f"X-HotPot-Merge-Method: {method}",
        f"X-HotPot-Included-Count: {len(planned)}",
        "",
        "Included modular patches (in exact applied order):",
    ]
    for idx, pp in enumerate(planned, 1):
        lines.append(f"  {idx:03d}. {pp.src.rel_path} (sha256: {pp.src.sha256[:16]})")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("")
    return "\n".join(lines).encode("utf-8")


def concat_patches_without_tree(
    broth: str,
    planned: Sequence[PlannedPatch],
    allow_overlap: bool = False,
) -> Tuple[bool, bytes, List[str]]:
    """
    Combine patches directly when --verify-tree is not supplied.
    Fails fast on overlapping target files unless --allow-concat-overlap is set.
    """
    file_to_patches: Dict[str, List[str]] = {}
    for pp in planned:
        for path in extract_touched_paths(pp.content):
            file_to_patches.setdefault(path, []).append(pp.src.rel_path)

    overlaps = {f: plist for f, plist in file_to_patches.items() if len(plist) > 1}
    if overlaps and not allow_overlap:
        errs = [
            f"  [ERROR] Cannot safely merge overlapping files in --mode combined without --verify-tree {broth}=<SRCDIR>:",
        ]
        for f, plist in sorted(overlaps.items()):
            errs.append(f"      * {f}  <=  {', '.join(plist)}")
        errs.append(
            f"  [HINT] Supply --verify-tree {broth}=<SRCDIR> for true snapshot-merged unified diffing, "
            "or pass --allow-concat-overlap to force sequential raw concatenation."
        )
        return False, b"", errs

    banner = build_combined_banner(
        broth,
        planned,
        method="direct-concat-overlap" if overlaps else "direct-concat-disjoint",
    )
    parts: List[bytes] = [banner]
    for pp in planned:
        seg_hdr = f"# === [{pp.src.rel_path}] ===\n".encode("utf-8")
        body = pp.content if pp.content.endswith(b"\n") else (pp.content + b"\n")
        parts.append(seg_hdr + body + b"\n")
    return True, b"".join(parts), []


def verify_and_optionally_combine(
    broth: str,
    planned: Sequence[PlannedPatch],
    tree_dir: Path,
    mode: str,
    prefix_mode: str,
    apply_in_place: bool = False,
    fuzz: int = 0,
    strict_zero_offset: bool = False,
) -> Tuple[bool, Optional[bytes], List[str]]:
    """
    Sequentially verify patches on tree_dir with GNU patch --fuzz=0.
    In --mode combined, produces a true snapshot-merged unified diff, self-verifies it on a
    fresh copy of tree_dir at --fuzz=0, and verifies byte-for-byte tree equivalence.
    """
    patch_bin = shutil.which("patch")
    if not patch_bin:
        return False, None, ["  [ERROR] GNU `patch` binary not found in PATH (install via `apt-get install patch`)."]
    if not tree_dir.is_dir():
        return False, None, [f"  [ERROR] Target source tree not found: {tree_dir}"]

    logs: List[str] = []
    ok_all = True
    combined_bytes: Optional[bytes] = None

    with tempfile.TemporaryDirectory(prefix="hotpot_verify_") as tmp:
        tmp_path = Path(tmp)
        orig_dir = tmp_path / "orig"
        work_dir = tmp_path / "work"
        shutil.copytree(tree_dir, orig_dir, symlinks=True)
        shutil.copytree(tree_dir, work_dir, symlinks=True)

        # Stage 1: Sequential 0-fuzz apply of every modular patch
        for pp in planned:
            rc, strip, out_txt = run_gnu_patch(patch_bin, pp.content, work_dir, fuzz=fuzz)
            has_offset = "offset" in out_txt.lower()
            if rc == 0 and not (strict_zero_offset and has_offset):
                tag = "PASS (OFFSET)" if has_offset else "PASS (0-FUZZ/0-OFFSET)"
                logs.append(f"  [{tag}] {pp.out_filename} (-p{strip}) <- {pp.src.rel_path}")
            else:
                ok_all = False
                reason = "OFFSET_REJECTED" if (rc == 0 and has_offset) else f"rc={rc}"
                logs.append(f"  [FAIL {reason}] {pp.out_filename} (-p{strip}) <- {pp.src.rel_path}")
                for line in out_txt.splitlines()[:12]:
                    logs.append(f"      | {line}")
                break

        # Stage 2: If --mode combined and Stage 1 passed, build & self-verify snapshot diff
        if ok_all and mode == "combined":
            diff_body, changed_files = diff_trees_to_unified_patch(orig_dir, work_dir, prefix_mode)
            banner = build_combined_banner(broth, planned, method="snapshot-merged-unified-diff")
            combined_bytes = banner + diff_body
            logs.append(
                f"  [MERGE] Generated snapshot-merged unified diff ({len(changed_files)} file(s) changed, "
                f"{len(combined_bytes)} bytes)"
            )

            recheck_dir = tmp_path / "recheck"
            shutil.copytree(orig_dir, recheck_dir, symlinks=True)
            rc2, strip2, out2 = run_gnu_patch(patch_bin, combined_bytes, recheck_dir, fuzz=fuzz)
            has_off2 = "offset" in out2.lower()
            if rc2 != 0 or (strict_zero_offset and has_off2):
                ok_all = False
                reason2 = "OFFSET_REJECTED" if (rc2 == 0 and has_off2) else f"rc={rc2}"
                logs.append(f"  [FAIL COMBINED SELF-CHECK {reason2}] (-p{strip2})")
                for line in out2.splitlines()[:12]:
                    logs.append(f"      | {line}")
            else:
                eq, eq_diffs = trees_are_equal(work_dir, recheck_dir)
                if eq:
                    tag2 = "PASS (OFFSET)" if has_off2 else "PASS (0-FUZZ/0-OFFSET)"
                    logs.append(f"  [SELF-CHECK {tag2}] Combined patch reproduces identical tree byte-for-byte (-p{strip2})")
                else:
                    ok_all = False
                    logs.append("  [FAIL COMBINED EQUIVALENCE] Re-applied tree differs from sequential tree:")
                    for d in eq_diffs[:10]:
                        logs.append(f"      | {d}")

        # Stage 3: Optional in-place apply onto real tree_dir (only after full pass)
        if ok_all and apply_in_place:
            if mode == "combined" and combined_bytes is not None:
                rc_ip, strip_ip, out_ip = run_gnu_patch(patch_bin, combined_bytes, tree_dir, fuzz=fuzz)
                if rc_ip != 0:
                    ok_all = False
                    logs.append(f"  [FAIL IN-PLACE COMBINED rc={rc_ip}] (-p{strip_ip}) {out_ip}")
                else:
                    logs.append(f"  [APPLIED IN-PLACE] Combined patch written to {tree_dir} (-p{strip_ip})")
            else:
                for pp in planned:
                    rc_ip, strip_ip, out_ip = run_gnu_patch(patch_bin, pp.content, tree_dir, fuzz=fuzz)
                    if rc_ip != 0:
                        ok_all = False
                        logs.append(f"  [FAIL IN-PLACE rc={rc_ip}] {pp.out_filename} (-p{strip_ip}) {out_ip}")
                        break
                if ok_all:
                    logs.append(f"  [APPLIED IN-PLACE] All {len(planned)} split patch(es) applied to {tree_dir}")

    return ok_all, combined_bytes, logs


def parse_tree_dir_args(pairs: Optional[Sequence[str]]) -> Dict[str, Path]:
    """Parse repeated BROTH=PATH CLI arguments."""
    result: Dict[str, Path] = {}
    if not pairs:
        return result
    for raw in pairs:
        if "=" not in raw:
            raise ValueError(f"Expected BROTH=PATH format, got: {raw}")
        broth, path_str = raw.split("=", 1)
        broth = broth.strip().lower()
        if broth not in BROTHS:
            raise ValueError(f"Unknown broth '{broth}'. Valid: {', '.join(BROTHS)}")
        result[broth] = Path(path_str.strip())
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Neon/HotPot.py — Filename-driven 6-tree patch sorter, auto-numberer, split/combined exporter & 0-fuzz verifier."
    )
    parser.add_argument(
        "--source",
        default="Neon/HotPot.zip",
        help="Path to HotPot.zip OR an already-extracted directory (default: Neon/HotPot.zip)",
    )
    parser.add_argument(
        "--mode",
        choices=("split", "combined"),
        default="split",
        help="Output mode: 'split' (modular numbered patches, default) or 'combined' (single merged release patch per broth)",
    )
    parser.add_argument(
        "--combined-name",
        default="neon-hotpot-{broth}-combined.patch",
        help="Filename template (after auto-number prefix) for --mode combined (default: neon-hotpot-{broth}-combined.patch)",
    )
    parser.add_argument(
        "--allow-concat-overlap",
        action="store_true",
        help="In --mode combined without --verify-tree, allow raw concatenation even if sub-patches touch the same file",
    )
    parser.add_argument(
        "--dst",
        action="append",
        metavar="BROTH=DIR",
        help="Destination patch directory per broth, e.g. --dst h72=work/bundles/hanwckf/patches-7672",
    )
    parser.add_argument(
        "--out-root",
        type=Path,
        help="Auto-map all 6 broths into <out-root>/<broth>/",
    )
    parser.add_argument(
        "--verify-tree",
        action="append",
        metavar="BROTH=SRCDIR",
        help="Run sequential 0-fuzz apply verification (and true snapshot merging in --mode combined) against unpacked source tree",
    )
    parser.add_argument(
        "--apply-in-place",
        action="store_true",
        help="After full verification passes, apply patches directly into --verify-tree SRCDIR",
    )
    parser.add_argument(
        "--strict-zero-offset",
        action="store_true",
        help="Fail verification if GNU patch reports any line offset even with --fuzz=0",
    )
    parser.add_argument(
        "--prefix-mode",
        choices=("keep", "mt_wifi", "strip-mt_wifi"),
        default="keep",
        help="Normalize diff path headers: keep (default), mt_wifi, or strip-mt_wifi",
    )
    parser.add_argument(
        "--sep",
        default="auto",
        choices=("auto", "-", "_"),
        help="Separator after auto-generated patch number (default: auto, preserves XYZ_ or XYZ-)",
    )
    parser.add_argument(
        "--start-num",
        type=int,
        default=None,
        help="Override starting sequence number instead of auto-detecting max existing number + 1",
    )
    parser.add_argument(
        "--normalize-lf",
        action="store_true",
        help="Convert CRLF to LF when loading patches (off by default to preserve MTK SDK CRLF contexts)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sorting, numbering & verification without writing output patch files to --dst / --out-root",
    )
    parser.add_argument(
        "--ignore-untagged",
        action="store_true",
        help="Warn instead of failing when a .patch file has no recognized broth token",
    )
    parser.add_argument(
        "--report",
        type=Path,
        help="Optional path to save plain-text sorting, verification & SHA256 report",
    )

    args = parser.parse_args(argv)
    source_path = Path(args.source)

    items, untagged = load_patches(
        source_path,
        ignore_untagged=args.ignore_untagged,
        normalize_lf=args.normalize_lf,
    )
    if untagged:
        msg = "Untagged patch files (missing h72/y72/c72/h73/y73/c73/all* token):\n  - " + "\n  - ".join(untagged)
        if not args.ignore_untagged:
            print(f"ERROR: {msg}", file=sys.stderr)
            return 2
        print(f"WARNING: {msg}", file=sys.stderr)

    dst_map = parse_tree_dir_args(args.dst)
    if args.out_root:
        for b in BROTHS:
            dst_map.setdefault(b, args.out_root / b)

    verify_map = parse_tree_dir_args(args.verify_tree)

    report_lines: List[str] = [
        "=== Neon/HotPot.py 6-Broth Sorting & Verification Report ===",
        f"Source      : {source_path}",
        f"Mode        : {args.mode} | Prefix: {args.prefix_mode} | Sep: {args.sep} | Dry-run write: {args.dry_run}",
        f"Loaded      : {len(items)} tagged patch(es)",
        "",
    ]

    # Inventory-only mode if neither --dst nor --verify-tree was passed
    if not dst_map and not verify_map:
        for b in BROTHS:
            matched = [it for it in items if b in it.targets]
            report_lines.append(f"[{b}] {len(matched)} patch(es):")
            for idx, it in enumerate(matched, 1):
                report_lines.append(f"  {idx:03d}. {it.rel_path} -> clean='{it.clean_stem}{it.ext}' sha256={it.sha256[:12]}")
        out_str = "\n".join(report_lines)
        print(out_str)
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(out_str + "\n", encoding="utf-8")
        return 0

    overall_ok = True
    active_broths = [b for b in BROTHS if b in dst_map or b in verify_map]

    for b in active_broths:
        dst_dir = dst_map.get(b, Path(f"_virtual_{b}"))
        max_existing, width, planned = build_plan_for_tree(
            broth=b,
            all_items=items,
            dst_dir=dst_dir,
            sep_mode=args.sep,
            start_override=args.start_num,
            prefix_mode=args.prefix_mode,
        )

        if not planned:
            report_lines.append(f"[{b}] existing max={max_existing:0{width}d} -> 0 matching patches (skipped)\n")
            continue

        start_num = planned[0].seq_num
        end_num = planned[-1].seq_num

        if args.mode == "split":
            report_lines.append(
                f"[{b}] mode=split | existing max={max_existing:0{width}d} -> appending {len(planned)} patch(es) "
                f"({start_num:0{width}d}..{end_num:0{width}d}) into {dst_dir}"
            )
            broth_ok = True
            if b in verify_map:
                report_lines.append(f"  -- Strict 0-Fuzz Sequential Verify on {verify_map[b]} --")
                broth_ok, _, vlogs = verify_and_optionally_combine(
                    broth=b,
                    planned=planned,
                    tree_dir=verify_map[b],
                    mode="split",
                    prefix_mode=args.prefix_mode,
                    apply_in_place=args.apply_in_place,
                    fuzz=0,
                    strict_zero_offset=args.strict_zero_offset,
                )
                report_lines.extend(vlogs)
                if not broth_ok:
                    overall_ok = False

            if broth_ok:
                if b in dst_map and not args.dry_run:
                    dst_dir.mkdir(parents=True, exist_ok=True)
                for pp in planned:
                    if b in dst_map and not args.dry_run:
                        pp.out_path.write_bytes(pp.content)
                    report_lines.append(
                        f"  {pp.out_filename}  <=  {pp.src.rel_path}  (sha256:{pp.sha256[:12]})"
                    )
            else:
                report_lines.append(f"  [SKIPPED WRITE] Verification failed; {dst_dir} left untouched.")
        else:
            # --mode combined
            comb_sep = "-" if args.sep == "auto" else args.sep
            comb_suffix = args.combined_name.format(broth=b)
            comb_filename = f"{start_num:0{width}d}{comb_sep}{comb_suffix}"
            comb_path = dst_dir / comb_filename

            report_lines.append(
                f"[{b}] mode=combined | existing max={max_existing:0{width}d} -> merging {len(planned)} patch(es) "
                f"into {comb_filename} ({dst_dir})"
            )
            for pp in planned:
                report_lines.append(f"  + {pp.src.rel_path}  (sha256:{pp.sha256[:12]})")

            combined_bytes: Optional[bytes] = None
            broth_ok = True

            if b in verify_map:
                report_lines.append(f"  -- Strict 0-Fuzz Snapshot Merge & Self-Verify on {verify_map[b]} --")
                broth_ok, combined_bytes, vlogs = verify_and_optionally_combine(
                    broth=b,
                    planned=planned,
                    tree_dir=verify_map[b],
                    mode="combined",
                    prefix_mode=args.prefix_mode,
                    apply_in_place=args.apply_in_place,
                    fuzz=0,
                    strict_zero_offset=args.strict_zero_offset,
                )
                report_lines.extend(vlogs)
            else:
                broth_ok, combined_bytes, clogs = concat_patches_without_tree(
                    broth=b,
                    planned=planned,
                    allow_overlap=args.allow_concat_overlap,
                )
                report_lines.extend(clogs)

            if not broth_ok or combined_bytes is None:
                overall_ok = False
            else:
                comb_sha = hashlib.sha256(combined_bytes).hexdigest()
                if b in dst_map and not args.dry_run:
                    dst_dir.mkdir(parents=True, exist_ok=True)
                    comb_path.write_bytes(combined_bytes)
                report_lines.append(f"  => {comb_filename}  (sha256:{comb_sha[:12]}, {len(combined_bytes)} bytes)")

        report_lines.append("")

    out_str = "\n".join(report_lines)
    print(out_str)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(out_str + "\n", encoding="utf-8")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
