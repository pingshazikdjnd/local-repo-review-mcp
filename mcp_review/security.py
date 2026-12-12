"""Single source of truth for path sandboxing, ignore rules, sensitive files, and secret redaction."""

from __future__ import annotations

import fnmatch
import functools
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

import pathspec

MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MB hard limit
BINARY_CHECK_BYTES = 8192
DEFAULT_MAX_ANSWER_CHARS = 20000
HARD_MAX_ANSWER_CHARS = 40000
MIN_MAX_ANSWER_CHARS = 500
MAX_SINGLE_LINE_CHARS = 2000

# Forced-ignored directory names (pruned BEFORE descending)
FORCED_IGNORE_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
})

# Lock files and generated/minified artifacts
FORCED_IGNORE_EXACT_FILES: frozenset[str] = frozenset({
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "cargo.lock",
    "composer.lock",
    "gemfile.lock",
})

FORCED_IGNORE_FILE_SUFFIXES: tuple[str, ...] = (
    ".lock",
    ".min.js",
    ".min.css",
    ".map",
    ".wasm",
)

# Binary & media file extensions
BINARY_AND_MEDIA_EXTS: frozenset[str] = frozenset({
    # Images
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff",
    ".psd", ".avif", ".heic", ".heif",
    # Audio / Video
    ".mp3", ".mp4", ".wav", ".flac", ".ogg", ".avi", ".mkv", ".mov", ".webm",
    ".m4a", ".m4v", ".aac", ".wmv",
    # Archives & documents
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".lz4",
    # Binaries / compiled artifacts
    ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".o", ".a", ".lib", ".pdb",
    ".class", ".jar", ".war", ".ear", ".pyc", ".pyo", ".pyd", ".whl", ".egg",
    # Fonts
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    # Databases / serialized ML / binary data
    ".db", ".sqlite", ".sqlite3", ".parquet", ".pickle", ".pkl", ".npy", ".npz",
    ".pt", ".pth", ".onnx", ".safetensors", ".h5", ".hdf5", ".pb",
})

# Allowed .env template basenames
ALLOWED_ENV_TEMPLATES: frozenset[str] = frozenset({
    ".env.example",
    ".env.sample",
    ".env.template",
})

# Sensitive extensions
SENSITIVE_EXTS: frozenset[str] = frozenset({
    ".pem", ".key", ".p12", ".pfx",
})

# Windows reserved device names (case-insensitive, with or without extension)
WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})

# High-confidence secret redaction regexes (PEM multiline incl. PGP + inline API/cloud tokens)
_PEM_BLOCK_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)"
)
_INLINE_SECRET_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9])sk-(?:proj|ant|live|test|svcacct)-[A-Za-z0-9_-]{20,}"
    r"|(?<![A-Za-z0-9])sk-[A-Za-z0-9]{24,}"
)
_SECRET_PATTERN = re.compile(
    _PEM_BLOCK_PATTERN.pattern + r"|" + _INLINE_SECRET_PATTERN.pattern
)

REDACTED_PLACEHOLDER = "[REDACTED_SECRET]"


def count_redacted_placeholders(text: str) -> int:
    """Count occurrences of REDACTED_PLACEHOLDER in rendered output text."""
    return text.count(REDACTED_PLACEHOLDER) if text else 0


def mask_pem_preserving_lines(lf_text: str) -> tuple[str, int]:
    """
    Replace multiline/inline PEM private key blocks with [REDACTED_SECRET] while preserving
    the exact number of newline characters so 1-based AST line numbers remain 100% intact.
    Returns (masked_text, pem_block_count).
    """
    if not lf_text or "PRIVATE KEY" not in lf_text:
        return lf_text, 0
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        nl_count = match.group(0).count("\n")
        return REDACTED_PLACEHOLDER + ("\n" * nl_count)

    masked = _PEM_BLOCK_PATTERN.sub(_repl, lf_text)
    return masked, count


def clamp_max_answer_chars(value: int | None) -> int:
    if value is None or value <= 0:
        return DEFAULT_MAX_ANSWER_CHARS
    return max(MIN_MAX_ANSWER_CHARS, min(int(value), HARD_MAX_ANSWER_CHARS))


def redact_secrets(text: str) -> tuple[str, int]:
    """Replace high-confidence secrets with [REDACTED_SECRET] and return (text, count)."""
    if not text:
        return text, 0
    return _SECRET_PATTERN.subn(REDACTED_PLACEHOLDER, text)


def find_pem_line_spans(lf_text: str) -> list[tuple[int, int, int, int]]:
    """
    Locate all PEM private key blocks in LF-normalized text.
    Returns list of 1-based (start_line, end_line, start_col, end_col) tuples.
    """
    if not lf_text or "PRIVATE KEY" not in lf_text:
        return []
    import bisect

    line_starts = [0]
    idx = lf_text.find("\n")
    while idx != -1:
        line_starts.append(idx + 1)
        idx = lf_text.find("\n", idx + 1)

    spans: list[tuple[int, int, int, int]] = []
    for m in _PEM_BLOCK_PATTERN.finditer(lf_text):
        s_idx = bisect.bisect_right(line_starts, m.start()) - 1
        e_pos = max(m.start(), m.end() - 1) if m.end() > m.start() else m.start()
        e_idx = bisect.bisect_right(line_starts, e_pos) - 1
        start_col = m.start() - line_starts[s_idx]
        end_col = m.end() - line_starts[e_idx]
        spans.append((s_idx + 1, e_idx + 1, start_col, end_col))
    return spans


def redact_selected_lines(
    full_lf_text: str | None,
    items: list[tuple[int, str, object]],
) -> tuple[list[tuple[int, str, object]], int]:
    """
    Redact secrets across selected (line_no_1based, raw_text, meta) items with full-file
    multiline PEM awareness so neither mid-PEM slices nor search context lines can leak key bodies.
    Preserves exact line numbers for all surviving lines and counts 1 per redacted PEM block.
    """
    if not items:
        return [], 0

    pem_spans = find_pem_line_spans(full_lf_text) if full_lf_text else []
    if not pem_spans:
        # Fast path: join-free per-line redaction + multiline check on contiguous lines
        out: list[tuple[int, str, object]] = []
        total_cnt = 0
        # Still guard against multiline PEM if full_lf_text was not provided
        if full_lf_text is None and any("PRIVATE KEY" in raw for _, raw, _ in items):
            joined_raw = "\n".join(raw for _, raw, _ in items)
            pem_spans = find_pem_line_spans(joined_raw)
            if pem_spans:
                # Remap synthetic 1..N line numbers to real line numbers
                remapped = [
                    (items[ps - 1][0], items[pe - 1][0], scol, ecol)
                    for ps, pe, scol, ecol in pem_spans
                ]
                pem_spans = remapped
        if not pem_spans:
            for ln, raw, meta in items:
                red, cnt = redact_secrets(raw)
                total_cnt += cnt
                out.append((ln, red, meta))
            return out, total_cnt

    # Full PEM-aware pass
    out = []
    total_cnt = 0
    emitted_spans: set[int] = set()
    # Track if any item inside a span had meta == True (e.g. search match flag)
    span_has_truthy_meta: dict[int, bool] = {}
    for ln, _raw, meta in items:
        for s_idx, (ps, pe, _scol, _ecol) in enumerate(pem_spans):
            if ps <= ln <= pe and bool(meta):
                span_has_truthy_meta[s_idx] = True

    for ln, raw, meta in items:
        # Find all PEM spans overlapping this line (ordered by start column)
        overlapping = [
            (s_idx, ps, pe, scol, ecol)
            for s_idx, (ps, pe, scol, ecol) in enumerate(pem_spans)
            if ps <= ln <= pe
        ]
        if not overlapping:
            red, cnt = redact_secrets(raw)
            total_cnt += cnt
            out.append((ln, red, meta))
            continue

        # Handle single-line PEM(s) contained completely on this line directly via redact_secrets
        if all(ps == ln and pe == ln for _s, ps, pe, _sc, _ec in overlapping):
            red, cnt = redact_secrets(raw)
            total_cnt += cnt
            out.append((ln, red, meta))
            continue

        # Build column intervals on this line for all overlapping PEM spans (sorted by col start)
        intervals: list[tuple[int, int, int]] = []
        for s_idx, ps, pe, scol, ecol in overlapping:
            c_start = scol if ln == ps else 0
            c_end = ecol if ln == pe else len(raw)
            c_start = max(0, min(c_start, len(raw)))
            c_end = max(c_start, min(c_end, len(raw)))
            intervals.append((c_start, c_end, s_idx))
        intervals.sort(key=lambda t: (t[0], t[1]))

        parts: list[str] = []
        cursor = 0
        emitted_any_span_on_line = False
        eff_meta: object = meta

        for c_start, c_end, s_idx in intervals:
            if c_start > cursor:
                seg = raw[cursor:c_start]
                seg_red, seg_cnt = redact_secrets(seg)
                total_cnt += seg_cnt
                parts.append(seg_red)
            if s_idx not in emitted_spans:
                emitted_spans.add(s_idx)
                total_cnt += 1
                parts.append(REDACTED_PLACEHOLDER)
                emitted_any_span_on_line = True
                if isinstance(eff_meta, bool) and span_has_truthy_meta.get(s_idx):
                    eff_meta = True
            cursor = max(cursor, c_end)

        if cursor < len(raw):
            tail = raw[cursor:]
            tail_red, tail_cnt = redact_secrets(tail)
            total_cnt += tail_cnt
            parts.append(tail_red)

        rendered = "".join(parts)
        if rendered or emitted_any_span_on_line:
            out.append((ln, rendered, eff_meta))

    return out, total_cnt


def has_control_chars(s: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in s)


def _strip_extended_win_prefix(p: str) -> str:
    if os.name != "nt":
        return p
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def normalize_windows_real_path(path: str | Path) -> str:
    """Resolve realpath and normalize Windows drive letter to uppercase (UNC-safe)."""
    real = os.path.realpath(os.fspath(path))
    real = _strip_extended_win_prefix(real)
    if os.name == "nt" and len(real) >= 2 and real[1] == ":" and real[0].isalpha():
        real = real[0].upper() + real[1:]
    return os.path.normpath(real)


def _is_within_root(root_real: str, target_real: str) -> bool:
    """Check strictly that target_real is equal to or inside root_real (sibling-dir safe)."""
    norm_root = os.path.normcase(normalize_windows_real_path(root_real))
    norm_target = os.path.normcase(normalize_windows_real_path(target_real))
    try:
        rel = os.path.relpath(norm_target, norm_root)
    except ValueError:
        # Different Windows drives (e.g. C: vs D:)
        return False
    if rel == ".":
        return True
    if os.path.isabs(rel):
        return False
    if rel == ".." or rel.startswith(".." + os.sep):
        return False
    try:
        return os.path.commonpath([norm_root, norm_target]) == norm_root
    except ValueError:
        return False


def _has_reserved_windows_segment(path_str: str) -> bool:
    parts = re.split(r"[\\/]+", path_str)
    for part in parts:
        if not part or part in (".", ".."):
            continue
        # Windows strips trailing dots and spaces before checking device names
        cleaned = part.rstrip(" .")
        stem = cleaned.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            return True
    return False


def _resolve_missing_preserving_symlinks(root_real: str, joined_raw: str) -> str:
    """Resolve realpath of the deepest existing ancestor, then append remaining segments."""
    candidate = os.path.normpath(joined_raw)
    missing_parts: list[str] = []
    cur = candidate
    while not os.path.exists(cur):
        parent, tail = os.path.split(cur)
        if not tail or parent == cur:
            break
        missing_parts.append(tail)
        cur = parent
    base_real = normalize_windows_real_path(cur)
    if missing_parts:
        missing_parts.reverse()
        combined = os.path.normpath(os.path.join(base_real, *missing_parts))
    else:
        combined = base_real
    if os.name == "nt" and len(combined) >= 2 and combined[1] == ":" and combined[0].isalpha():
        combined = combined[0].upper() + combined[1:]
    return combined


@dataclass(frozen=True)
class ValidatedPath:
    real_path: str
    rel_posix: str
    exists: bool
    is_file: bool
    is_dir: bool
    size: int
    mtime_ms: int
    mtime_ns: int = 0


class PathValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def validate_path(
    repo_root: str | Path,
    raw_path: str,
    *,
    allow_missing: bool = False,
    allow_dir: bool = False,
    allow_root: bool = False,
) -> ValidatedPath:
    """
    Validate a user-supplied path against repo_root and return canonical real_path.
    Downstream filesystem operations MUST exclusively use the returned real_path.
    """
    if not isinstance(raw_path, str):
        raise PathValidationError("invalid_path", "Path must be a string.")

    # Reject control characters immediately (NEVER sanitize and open raw)
    if has_control_chars(raw_path):
        raise PathValidationError("invalid_path", "Path contains illegal control characters.")

    # Reject leading or trailing quotes immediately
    if raw_path and (raw_path[0] in ('"', "'") or raw_path[-1] in ('"', "'")):
        raise PathValidationError("invalid_path", "Path must not have leading or trailing quotes.")

    # Reject leading/trailing whitespace-only wrapping quotes as well
    stripped = raw_path.strip()
    if stripped and (stripped[0] in ('"', "'") or stripped[-1] in ('"', "'")):
        raise PathValidationError("invalid_path", "Path must not have leading or trailing quotes.")

    root_real = normalize_windows_real_path(repo_root)
    if not os.path.isdir(root_real):
        raise PathValidationError("workspace_not_found", f"Repository root does not exist: {root_real}")

    if raw_path == "" or raw_path == ".":
        if not allow_root and not allow_dir:
            raise PathValidationError("invalid_path", "Empty path is not allowed for file operations.")
        if not allow_root:
            raise PathValidationError("invalid_path", "Repository root path is not allowed for this operation.")
        st = os.stat(root_real)
        return ValidatedPath(
            real_path=root_real,
            rel_posix="",
            exists=True,
            is_file=False,
            is_dir=True,
            size=0,
            mtime_ms=int(st.st_mtime * 1000),
            mtime_ns=st.st_mtime_ns,
        )

    if not stripped:
        raise PathValidationError("invalid_path", "Whitespace-only path is not allowed.")

    # Check Windows reserved device names on input segments
    if _has_reserved_windows_segment(raw_path):
        raise PathValidationError("reserved_device_name", f"Reserved Windows device name is blocked: {raw_path}")

    # Reject NTFS Alternate Data Streams (colon anywhere except Windows drive letter X:)
    has_drive_prefix = len(raw_path) >= 2 and raw_path[0].isalpha() and raw_path[1] == ":"
    is_abs_input = os.path.isabs(raw_path) or has_drive_prefix
    if has_drive_prefix:
        # Reject drive-relative paths like "D:foo.txt" and ADS like "D:\repo\a.txt::$DATA"
        if len(raw_path) < 3 or raw_path[2] not in ("\\", "/"):
            raise PathValidationError("invalid_path", f"Drive-relative path is not allowed: {raw_path}")
        if ":" in raw_path[2:]:
            raise PathValidationError("invalid_path", f"NTFS Alternate Data Stream colon is not allowed: {raw_path}")
    elif ":" in raw_path:
        raise PathValidationError("invalid_path", f"Colon is not allowed in path: {raw_path}")

    if is_abs_input:
        joined = raw_path
    else:
        joined = os.path.join(root_real, raw_path)

    # First check lexical path for obvious escape before touching disk, then realpath check
    exists = os.path.lexists(joined) or os.path.exists(joined)
    if exists:
        target_real = normalize_windows_real_path(joined)
    else:
        target_real = _resolve_missing_preserving_symlinks(root_real, joined)

    if not _is_within_root(root_real, target_real):
        raise PathValidationError("path_out_of_bounds", f"Path escapes workspace sandbox: {raw_path}")

    # Check reserved device names again on resolved relative path
    rel_os = os.path.relpath(target_real, root_real)
    rel_posix = "" if rel_os == "." else rel_os.replace("\\", "/")
    if rel_posix == "" and not allow_root:
        raise PathValidationError("invalid_path", f"Path resolves to repository root which is not allowed: {raw_path}")
    if rel_posix and _has_reserved_windows_segment(rel_posix):
        raise PathValidationError("reserved_device_name", f"Reserved Windows device name is blocked: {raw_path}")

    if not os.path.exists(target_real):
        if allow_missing:
            return ValidatedPath(
                real_path=target_real,
                rel_posix=rel_posix,
                exists=False,
                is_file=False,
                is_dir=False,
                size=0,
                mtime_ms=0,
            )
        raise PathValidationError("file_not_found", f"Path does not exist: {rel_posix or raw_path}")

    try:
        st = os.stat(target_real)
    except OSError as exc:
        raise PathValidationError("stat_failed", f"Cannot stat path: {exc}") from exc

    is_reg = stat.S_ISREG(st.st_mode)
    is_dir = stat.S_ISDIR(st.st_mode)

    if not is_reg and not is_dir:
        raise PathValidationError("special_file_blocked", f"Special file (FIFO/socket/device) is blocked: {rel_posix}")

    if is_dir and not allow_dir:
        raise PathValidationError("is_directory", f"Expected a file, got directory: {rel_posix}")

    return ValidatedPath(
        real_path=target_real,
        rel_posix=rel_posix,
        exists=True,
        is_file=is_reg,
        is_dir=is_dir,
        size=st.st_size if is_reg else 0,
        mtime_ms=int(st.st_mtime * 1000),
        mtime_ns=st.st_mtime_ns,
    )


def is_sensitive_file(rel_posix: str) -> bool:
    """Block secrets/keys/env files even when not listed in .gitignore."""
    if not rel_posix:
        return False
    norm = rel_posix.replace("\\", "/").strip("/")
    base = norm.rsplit("/", 1)[-1].lower()
    if not base:
        return False

    # Allow explicit .env template files
    if base in ALLOWED_ENV_TEMPLATES:
        return False

    # Block .env and .env.*
    if base == ".env" or base.startswith(".env."):
        return True

    # Block id_rsa*
    if base.startswith("id_rsa"):
        return True

    # Block *.pem, *.key, *.p12, *.pfx
    for ext in SENSITIVE_EXTS:
        if base.endswith(ext):
            return True

    return False


def is_in_git_dir(rel_posix: str) -> bool:
    parts = [p.lower() for p in rel_posix.replace("\\", "/").split("/") if p]
    return ".git" in parts


def is_forced_ignored_dir(dir_name: str) -> bool:
    return dir_name.lower() in FORCED_IGNORE_DIRS


def is_forced_ignored_file(rel_posix: str) -> bool:
    """Check lockfiles, minified/generated artifacts, and binary/media extensions."""
    if not rel_posix:
        return False
    norm = rel_posix.replace("\\", "/").strip("/")
    base = norm.rsplit("/", 1)[-1].lower()
    if not base:
        return False
    if base in FORCED_IGNORE_EXACT_FILES:
        return True
    for suffix in FORCED_IGNORE_FILE_SUFFIXES:
        if base.endswith(suffix):
            return True
    _, ext = os.path.splitext(base)
    if ext in BINARY_AND_MEDIA_EXTS:
        return True
    return False


def is_path_in_forced_ignored_dir(rel_posix: str) -> bool:
    parts = [p for p in rel_posix.replace("\\", "/").split("/") if p]
    # Check directory segments (all except last for files, or all for dirs)
    for part in parts[:-1]:
        if is_forced_ignored_dir(part):
            return True
    return False


class RepoIgnoreMatcher:
    """
    Unified .gitignore (root + nested subdirectories) + forced ignore + sensitive filter.
    Supports forward directory pruning before descending into subdirectories.
    """

    def __init__(self, repo_root: str | Path):
        self.root_real = normalize_windows_real_path(repo_root)
        # Map rel_dir_posix ("" for root) -> compiled PathSpec or None
        self._dir_specs: dict[str, pathspec.PathSpec | None] = {}
        self._load_gitignore_for_dir("")

    def _load_gitignore_for_dir(self, rel_dir_posix: str) -> pathspec.PathSpec | None:
        if rel_dir_posix in self._dir_specs:
            return self._dir_specs[rel_dir_posix]

        dir_fs = self.root_real if not rel_dir_posix else os.path.join(self.root_real, *rel_dir_posix.split("/"))
        gi_path = os.path.join(dir_fs, ".gitignore")
        spec: pathspec.PathSpec | None = None
        if os.path.isfile(gi_path):
            try:
                st = os.stat(gi_path)
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_SIZE_BYTES:
                    with open(gi_path, "r", encoding="utf-8", errors="replace") as fh:
                        lines = fh.read().splitlines()
                    spec = pathspec.PathSpec.from_lines("gitignore", lines)
            except OSError:
                spec = None
        self._dir_specs[rel_dir_posix] = spec
        return spec

    def _matches_gitignore_hierarchy(self, rel_posix: str, is_dir: bool) -> bool:
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm:
            return False

        parts = norm.split("/")
        # Walk from root down to the item's parent directory; deeper .gitignore can re-include or ignore
        ignored = False
        ancestor_dirs: list[str] = [""]
        for idx in range(1, len(parts)):
            ancestor_dirs.append("/".join(parts[:idx]))

        for anc in ancestor_dirs:
            spec = self._load_gitignore_for_dir(anc)
            if spec is None:
                continue
            sub_rel = norm if not anc else norm[len(anc) + 1:]
            check_target = sub_rel + "/" if is_dir else sub_rel
            # Use check_file to preserve last-match-wins semantics (including !negation)
            match_result = spec.check_file(check_target)
            if match_result.include is not None:
                ignored = bool(match_result.include)
        return ignored

    def should_prune_dir(self, rel_dir_posix: str) -> bool:
        """Return True if a directory should be pruned BEFORE descending."""
        norm = rel_dir_posix.replace("\\", "/").strip("/")
        if not norm:
            return False
        parts = norm.split("/")
        for part in parts:
            if is_forced_ignored_dir(part):
                return True
        return self._matches_gitignore_hierarchy(norm, is_dir=True)

    def should_ignore_file(self, rel_posix: str, *, include_gitignore: bool = True) -> tuple[bool, str]:
        """Return (ignored, reason) for a file relative to repo root."""
        norm = rel_posix.replace("\\", "/").strip("/")
        if not norm:
            return True, "invalid_path"
        if is_in_git_dir(norm):
            return True, "ignored_git_dir"
        if is_sensitive_file(norm):
            return True, "blocked_sensitive_file"
        if is_path_in_forced_ignored_dir(norm):
            return True, "ignored_directory"
        if is_forced_ignored_file(norm):
            return True, "ignored_lock_or_binary_file"
        if include_gitignore and self._matches_gitignore_hierarchy(norm, is_dir=False):
            return True, "ignored_by_gitignore"
        return False, ""


def is_binary_file(real_path: str) -> bool:
    """Check first 8KB for NUL bytes to detect binary files."""
    with open(real_path, "rb") as fh:
        head = fh.read(BINARY_CHECK_BYTES)
    return b"\x00" in head


@dataclass(frozen=True)
class SafeFileContent:
    text: str
    lines: list[str]
    total_lines: int
    size_bytes: int


class FileReadError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def read_text_file_safe(validated: ValidatedPath) -> SafeFileContent:
    """
    Safely read a validated regular file using ONLY validated.real_path.
    Enforces 1MB size limit, 8KB NUL binary check, strips UTF-8 BOM, normalizes CRLF/LF.
    """
    if not validated.exists or not validated.is_file:
        raise FileReadError("file_not_found", f"File does not exist or is not a regular file: {validated.rel_posix}")
    if is_in_git_dir(validated.rel_posix):
        raise FileReadError("ignored_git_dir", f"Access to .git internal file is blocked: {validated.rel_posix}")
    if is_sensitive_file(validated.rel_posix):
        raise FileReadError("blocked_sensitive_file", f"Sensitive file is blocked: {validated.rel_posix}")

    try:
        st = os.stat(validated.real_path)
    except OSError as exc:
        raise FileReadError("read_error", f"Failed to stat file: {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise FileReadError("special_file_blocked", f"Not a regular file: {validated.rel_posix}")
    if st.st_size > MAX_FILE_SIZE_BYTES:
        raise FileReadError(
            "file_too_large",
            f"File exceeds {MAX_FILE_SIZE_BYTES} bytes limit ({st.st_size} bytes): {validated.rel_posix}",
        )

    try:
        with open(validated.real_path, "rb") as fh:
            head = fh.read(BINARY_CHECK_BYTES)
            if b"\x00" in head:
                raise FileReadError("binary_file", f"Binary file detected (NUL byte in first 8KB): {validated.rel_posix}")
            rest = fh.read(MAX_FILE_SIZE_BYTES - len(head) + 1)
    except FileReadError:
        raise
    except OSError as exc:
        raise FileReadError("read_error", f"Failed to read file: {exc}") from exc

    raw = head + rest
    if len(raw) > MAX_FILE_SIZE_BYTES:
        raise FileReadError(
            "file_too_large",
            f"File grew past {MAX_FILE_SIZE_BYTES} bytes during read: {validated.rel_posix}",
        )

    # Strip UTF-8 BOM if present
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]

    text = raw.decode("utf-8", errors="replace")
    # Normalize CRLF / CR to LF
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text == "":
        lines: list[str] = []
    else:
        lines = text.split("\n")
        # Avoid phantom trailing empty line caused by final newline
        if lines and lines[-1] == "":
            lines.pop()

    return SafeFileContent(
        text=text,
        lines=lines,
        total_lines=len(lines),
        size_bytes=st.st_size,
    )


MAX_GLOB_BRACE_EXPANSIONS = 32


def _find_char_class_end(pattern: str, start: int, last_rbracket: int) -> int:
    """
    Find the closing ']' for a glob character class starting at pattern[start] == '['.
    Supports leading negation ('!' or '^') and a literal ']' as the first class character.
    Returns the index of the closing ']', or -1 if unclosed.
    """
    n = len(pattern)
    j = start + 1
    if j < n and pattern[j] in ("!", "^"):
        j += 1
    if j < n and pattern[j] == "]":
        j += 1
    if j > last_rbracket:
        return -1
    return pattern.find("]", j)


def expand_glob_braces(glob_pattern: str, max_expansions: int = MAX_GLOB_BRACE_EXPANSIONS) -> list[str]:
    """
    Lexically expand single-level glob brace expressions (including Cartesian products of
    multiple non-nested brace groups, e.g. '{src,lib}/**/*.{ts,tsx}').
    Preserves literal braces/commas inside glob character classes '[...]'.
    Raises ValueError on unclosed '{', stray '}', nested braces, exceeding max_expansions,
    empty expanded sub-patterns, or sub-patterns starting with '!' or '-'.
    """
    if max_expansions < 1:
        raise ValueError("max_expansions must be at least 1.")
    if not glob_pattern:
        raise ValueError("file_glob must not be empty.")

    segments: list[list[str]] = []
    literal_buf: list[str] = []
    i = 0
    n = len(glob_pattern)
    last_rbracket = glob_pattern.rfind("]")
    total_combinations = 1

    while i < n:
        ch = glob_pattern[i]
        if ch == "[":
            end = _find_char_class_end(glob_pattern, i, last_rbracket)
            if end != -1:
                literal_buf.append(glob_pattern[i : end + 1])
                i = end + 1
            else:
                literal_buf.append(ch)
                i += 1
        elif ch == "{":
            i += 1
            options: list[str] = []
            opt_buf: list[str] = []
            closed = False
            while i < n:
                c = glob_pattern[i]
                if c == "[":
                    end = _find_char_class_end(glob_pattern, i, last_rbracket)
                    if end != -1:
                        opt_buf.append(glob_pattern[i : end + 1])
                        i = end + 1
                        continue
                    opt_buf.append(c)
                    i += 1
                    continue
                if c == "{":
                    raise ValueError("Nested braces are not supported in file_glob.")
                if c == "}":
                    options.append("".join(opt_buf))
                    closed = True
                    i += 1
                    break
                if c == ",":
                    options.append("".join(opt_buf))
                    opt_buf.clear()
                else:
                    opt_buf.append(c)
                i += 1
            if not closed:
                raise ValueError("Unclosed '{' in file_glob.")
            if len(options) == 1:
                literal_buf.append(options[0])
            else:
                total_combinations *= len(options)
                if total_combinations > max_expansions:
                    raise ValueError(
                        f"file_glob brace expansion exceeds limit of {max_expansions} combinations."
                    )
                if literal_buf:
                    segments.append(["".join(literal_buf)])
                    literal_buf.clear()
                segments.append(options)
        elif ch == "}":
            raise ValueError("Unmatched '}' in file_glob.")
        else:
            literal_buf.append(ch)
            i += 1

    if literal_buf:
        segments.append(["".join(literal_buf)])

    expanded: list[str] = [""]
    for seg in segments:
        expanded = [prefix + part for prefix in expanded for part in seg]

    for sub in expanded:
        if not sub:
            raise ValueError("file_glob brace expansion produced an empty sub-pattern.")
        if sub.startswith("!"):
            raise ValueError(
                "file_glob must be a positive glob pattern (expanded sub-pattern must not start with '!')."
            )
        if sub.startswith("-"):
            raise ValueError("file_glob expanded sub-pattern must not start with '-'.")
    return expanded


@functools.lru_cache(maxsize=128)
def _compile_glob_matcher(
    glob_pattern: str,
) -> tuple[tuple[str, ...], pathspec.PathSpec | None] | None:
    """Compile a glob pattern into cached basename patterns and a merged gitignore PathSpec."""
    try:
        expanded = expand_glob_braces(glob_pattern)
    except ValueError:
        return None
    base_pats: list[str] = []
    path_rules: list[str] = []
    for sub in expanded:
        pat = sub.replace("\\", "/")
        if "/" not in pat:
            base_pats.append(pat)
        else:
            path_rules.append(f"\\{pat}" if pat.startswith("#") else pat)
    spec = pathspec.PathSpec.from_lines("gitignore", path_rules) if path_rules else None
    return (tuple(base_pats), spec)


def matches_glob_pattern(rel_posix: str, glob_pattern: str) -> bool:
    """Match a POSIX relative path against a user-supplied glob pattern (supports **, basename, and braces)."""
    if not glob_pattern:
        return True
    compiled = _compile_glob_matcher(glob_pattern)
    if compiled is None:
        return False
    base_pats, spec = compiled
    norm = rel_posix.replace("\\", "/").lstrip("/")
    if base_pats:
        base = norm.rsplit("/", 1)[-1]
        base_lower = base.lower()
        for pat in base_pats:
            if fnmatch.fnmatchcase(base, pat) or fnmatch.fnmatch(base_lower, pat.lower()):
                return True
    if spec is not None and spec.match_file(norm):
        return True
    return False


def build_ripgrep_negative_globs() -> list[str]:
    """
    Build negative-only --glob '!...' arguments for ripgrep.
    Never emits positive globs (so .env.example stays searchable while .env & keys are excluded).
    """
    neg: list[str] = []
    for d in sorted(FORCED_IGNORE_DIRS):
        neg.append(f"!{d}/**")
        neg.append(f"!**/{d}/**")
    for f in sorted(FORCED_IGNORE_EXACT_FILES):
        neg.append(f"!{f}")
        neg.append(f"!**/{f}")
    for suf in FORCED_IGNORE_FILE_SUFFIXES:
        neg.append(f"!*{suf}")
    # Sensitive files: exclude .env, keys, certs, id_rsa* (keep .env.example searchable;
    # any other .env.* like .env.local/.env.prod is also filtered via is_sensitive_file in Python)
    neg.extend([
        "!.env",
        "!**/.env",
        "!.env.local",
        "!**/.env.local",
        "!.env.production",
        "!**/.env.production",
        "!.env.development",
        "!**/.env.development",
        "!.env.staging",
        "!**/.env.staging",
        "!.env.secret",
        "!**/.env.secret",
        "!*.pem",
        "!*.key",
        "!*.p12",
        "!*.pfx",
        "!id_rsa*",
    ])
    return neg


def truncate_long_line(line: str, limit: int = MAX_SINGLE_LINE_CHARS) -> tuple[str, bool]:
    """Truncate a single line exceeding `limit` chars and annotate original length."""
    if len(line) <= limit:
        return line, False
    return f"{line[:limit]} ... [LINE TRUNCATED: {len(line)} chars total]", True


def is_symlink_or_junction(path: str | os.DirEntry[str]) -> bool:
    """Detect POSIX symlinks AND Windows NTFS directory junctions / reparse points (Python 3.11 safe)."""
    try:
        p = path.path if isinstance(path, os.DirEntry) else path
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            return True
        if os.name == "nt":
            attrs = getattr(st, "st_file_attributes", 0)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if bool(attrs & reparse_flag):
                return True
    except OSError:
        return True
    return False


def iter_safe_sorted_entries(dir_real: str) -> list[os.DirEntry[str]]:
    """List directory entries sorted deterministically by casefolded name, then exact name."""
    try:
        with os.scandir(dir_real) as it:
            entries = list(it)
    except OSError:
        return []
    entries.sort(key=lambda e: (e.name.lower(), e.name))
    return entries
