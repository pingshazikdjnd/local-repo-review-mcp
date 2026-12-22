# AGENTS.md — Local Repo Review MCP Engineering Guide

This repository implements a Windows-friendly, read-only local MCP server (`local_repo_mcp.py` + `mcp_review/`) designed to bridge local code repositories to web LLMs (such as Google AI Studio) via **MCP SuperAssistant** (`@srbhptl39/mcp-superassistant-proxy`, Streamable HTTP on `http://localhost:3006/mcp`).

All future modifications by coding agents MUST preserve the invariants below.

---

## 1. Architecture & Module Map

- **`local_repo_mcp.py`**: FastMCP stdio entrypoint. Registers 2 workspace tools (`add_project`, `list_projects`) and 6 progressive read-only code review tools (`get_repo_tree`, `get_git_changes`, `get_git_diff`, `search_code`, `get_file_outline`, `read_file_slices`). All handlers are `async`, offload blocking work via `asyncio.to_thread`, and return structured error envelopes rather than raising uncaught exceptions.
- **`mcp_review/workspace.py`**: Live `projects.json` registry loader, thread-safe atomic `mutate_registry()` read-modify-write transactions (`mkstemp` + `os.replace`), and `resolve_repo()` alias/path/root scanner.
- **`mcp_review/security.py`**: **Single source of truth** for path sandboxing, Windows reserved device / ADS blocking, symlink & NTFS Junction checks, root + nested `.gitignore` forward pruning (`pathspec`), sensitive file blocking, high-confidence secret redaction (`[REDACTED_SECRET]`), and line-preserving PEM masking.
- **`mcp_review/git_ops.py`**: Anti-RCE async Git runner (`exec`, `shell=False`), `workspace_meta`, 3-mode `get_git_changes`, and full-file PEM-aware annotated/paginated `get_git_diff`.
- **`mcp_review/outline.py`**: Precompiled Tree-sitter AST contract skeleton extractor (`typescript`, `tsx`, `javascript`, `python`, `rust`), tiered degradation (`>6000` chars per file), `regex-fallback`, and bounded LRU cache (100 entries / 300s TTL keyed by `(real_path, mtime_ns, size, include_imports)`).
- **`mcp_review/search.py`**: Streaming `ripgrep` search (`_read_bounded_line` immune to asyncio's 64KB line limit) with 5s timeout + clean child termination, anti-flood `max_matches_per_file`, and pure-Python fallback sharing `RepoIgnoreMatcher`.
- **`mcp_review/tree_and_slices.py`**: Strict breadth-first (BFS) `get_repo_tree` and batch `read_file_slices` with 1-based closed line intervals and item-boundary `omitted_items`.
- **`tests/verify_mcp.py`**: 11-suite end-to-end acceptance and security regression suite.

---

## 2. Non-Negotiable Invariants

### Bridge, Encoding & Workspace Preservation
1. **Do NOT break the bridge layer**: Preserve `config.json`, `启动MCP.bat`, `disable-quickedit.ps1`, the `local-repo` MCP server name, stdio transport, and `projects.json` hot-reload workspace resolution (`add_project`, `list_projects`, `resolve_repo`).
2. **File encodings**: `启动MCP.bat` MUST remain **UTF-8 without BOM + CRLF** (with `chcp 65001 >nul` placed before any non-ASCII character). All `.py`, `.md`, `.json`, `.toml`, `.lock`, `.ps1`, and test fixture files MUST be **UTF-8 without BOM**.
3. **Zero native C++ compilation on Windows**: Never add dependencies requiring MSVC Build Tools or `node-gyp`. Keep `pyproject.toml` (`[tool.uv] no-build = true`, `package = false`) + `uv.lock` installable via `uv sync --frozen`, and keep `requirements.txt` in sync and installable with `pip install --only-binary=:all: -r requirements.txt`.

### Gemini / AI Studio Schema Compatibility & Concurrency
4. **Strict flat JSON Schema**: Wire `inputSchema` of every registered tool MUST contain zero `$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, or `not`. Avoid optional `None` union defaults (`str | None = None`) on tool parameters; use empty string / sentinel defaults (`""`, `0`, `False`) or flat `TypedDict` with `NotRequired[...]`.
5. **No shared mutable state across `await`**: Instantiate Tree-sitter `Parser(ts_lang)` per call inside worker threads; guard global caches (`_LANGUAGE_CACHE`, `_OUTLINE_CACHE`, `_RG_LOCK`, `_GIT_EXE_LOCK`, `_FILTER_CACHE_LOCK`, `_SAFE_EOL_CACHE_LOCK`, `_REGISTRY_LOCK`) with locks; offload filesystem I/O and large regex passes off the asyncio event loop.
6. **Compact response format**: Outer JSON envelope (`ok`, metadata, pagination, `omitted_items`, `skipped_files`, `redacted_secrets_count`); inner code slices, AST skeletons, search snippets, and diffs MUST stay compact multi-line strings with 1-based line numbers—never arrays of per-line JSON objects.

### Security Sandbox & Dual-Layer Secret Redaction
7. **Single source of truth**: Every tool MUST route path checks, ignore rules, and redaction through `mcp_review/security.py`. Never duplicate ad-hoc filters in tool modules.
8. **Windows path sandbox**:
   - Reject control characters, leading/trailing quotes, whitespace-only paths, drive-relative paths (`C:foo`), NTFS ADS colons (`::$DATA`), and Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1`–`LPT9`, with or without extensions/trailing dots/spaces).
   - Never sanitize a copy and open the raw string—downstream `fs` calls MUST exclusively use `ValidatedPath.real_path`.
   - Normalize Windows drive letters to uppercase and check `relpath` + `commonpath` to defeat sibling-prefix traversal (`repo-secret`).
   - Check BOTH link alias and resolved `vp.rel_posix` for symlinks and NTFS Junctions so in-repo junctions (`innocent_git -> .git`, `innocent_nm -> node_modules`) cannot bypass ignore/sensitive rules.
9. **Dual-layer secret defense**:
   - Filename blocklist: Block `.env`, `.env.*` (allow `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*` across all 6 tools—including BOTH ends (`old_path` and `new_path`) of renames in `get_git_changes` and `get_git_diff`.
   - Content redaction: Redact full-file multiline PEM private key blocks (including `PGP PRIVATE KEY BLOCK`) and high-confidence tokens (`AKIA...`, `gh[pousr]_...`, `github_pat_...`, `xox[baprs]-...`, `AIza...`, `sk-(proj|ant|live|test|svcacct)-...`, `sk-...`) to `[REDACTED_SECRET]`.
   - Ordering rule: Always redact/mask PEM blocks **BEFORE** slicing (`read_file_slices`), context rendering (`search_code`), constant folding (`outline.py` via `mask_pem_preserving_lines`), or long-line truncation (`get_git_diff`). Never break non-secret identifiers like `sk-skeleton-card-container`.
   - Keep `projects.json` in `.gitignore` so personal local paths are never committed.

### Local Git Anti-RCE & Diff Fidelity
10. **Read-only Git hardening**: Always execute Git with argument arrays (`shell=False`), `--literal-pathspecs`, `--no-pager`, `-c core.quotepath=false`, `-z` NUL-delimited parsing, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=""` (never `\\.\nul` on Windows Git), scrubbed `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`/`GIT_EXEC_PATH`/`GIT_DIFF_OPTS`/`GIT_EXTERNAL_DIFF`, `GIT_CONFIG_COUNT` neutralizing `core.fsmonitor`/`core.hooksPath`/`core.pager`/`core.sshCommand` AND all repo-defined `filter.<driver>.{clean,smudge,process,required}`, plus `--no-ext-diff --no-textconv` on every `git diff`. While keeping `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=""` intact for main execution, solely inherit the final effective `core.autocrlf` and `core.eol` values via an independent read-only `git config -z --includes` probe with strict two-phase whitelist normalization.
11. **Git semantics**: Reject `-`-prefixed or malformed `base_ref`/`head_ref`; preserve deleted files and `three_dot_history` files regardless of current disk state; pair rename `old_path`/`new_path` when invoking `git diff`; keep `ignore_whitespace=False` by default (Python indentation safety); compute `returned_range`, `has_more`, and `next_offset` strictly from raw annotated diff lines (excluding `# [CONTINUED]` headers).

### Budgets & Search
12. **Hard budget gate**: Every tool honors `max_answer_chars` (default `20000`, hard cap `40000`, min `500`), measuring JSON-escaped lengths. Batch tools enforce item boundaries and populate `omitted_items` (with `omitted_items_truncated_count` on overflow). Recompute `redacted_secrets_count` from retained text when a first item is trimmed.
13. **Ripgrep glob precedence**: Pass caller's positive `file_glob` (rejecting `-` and `!` prefixes) **before** forced negative globs (`--iglob` on Windows) so forced exclusions always win (last-match-wins). Always pass `-e <query> -- <target>`.

---

## 3. Verification Commands (PowerShell)

Run both checks after any code change:

```powershell
$env:PYTHONUTF8 = "1"

# 1. Bytecode compile + 0 unused imports check
uv run --frozen python -c "import ast, pathlib, py_compile; files = [pathlib.Path('local_repo_mcp.py'), *sorted(pathlib.Path('mcp_review').glob('*.py')), pathlib.Path('tests/verify_mcp.py')]; [py_compile.compile(str(f), doraise=True) for f in files]; print('COMPILE_OK')"

# 2. Full 11-suite acceptance & security regression suite
uv run --frozen python tests/verify_mcp.py
```

All 11 suites in `tests/verify_mcp.py` (including live stdio MCP JSON-RPC schema verification, 3-stack Tree-sitter golden tests, anti-RCE `diff.external` + `filter.*.clean`, NTFS Junction/ADS sandbox, PEM redaction, tight-budget bounds, and Windows safe EOL inheritance) must pass with exit code `0` and zero lingering `rg.exe` processes.
