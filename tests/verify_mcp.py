"""Comprehensive acceptance & edge-case test suite for D:\\mcp local_repo_mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# Ensure D:\mcp is importable
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import local_repo_mcp
import mcp_review.git_ops as git_ops_mod
from mcp_review.git_ops import (
    _get_effective_safe_eol_overrides,
    _locate_git_config_mtimes_ns,
    _parse_safe_eol_config_z,
    clear_safe_eol_cache,
    resolve_git_executable,
)
from mcp_review.search import _search_python_fallback_sync
from mcp_review.security import expand_glob_braces, matches_glob_pattern, redact_secrets

FORBIDDEN_SCHEMA_KEYS = {"$ref", "oneOf", "anyOf", "allOf", "not"}


def write_utf8_nobom(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(text.encode("utf-8"))


def run_git_init(repo: Path, args: list[str]) -> str:
    git_exe = resolve_git_executable()
    assert git_exe, "git executable not found"
    res = subprocess.run(
        [git_exe, *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr}")
    return res.stdout.strip()


def assert_no_forbidden_schema_keys(obj: Any, path: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert k not in FORBIDDEN_SCHEMA_KEYS, f"Forbidden schema key '{k}' at {path}.{k}"
            assert_no_forbidden_schema_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_no_forbidden_schema_keys(item, f"{path}[{idx}]")


async def test_1_schema_flatness() -> None:
    tools = await local_repo_mcp.mcp.list_tools()
    names = {t.name for t in tools}

    expected_review_tools = {
        "get_repo_tree",
        "get_git_changes",
        "get_git_diff",
        "search_code",
        "get_file_outline",
        "read_file_slices",
    }
    expected_workspace_tools = {"add_project", "list_projects"}
    removed_old_tools = {"get_project_txt", "get_code_changes", "read_files_batch"}

    assert expected_review_tools.issubset(names), f"Missing review tools: {expected_review_tools - names}"
    assert expected_workspace_tools.issubset(names), f"Missing workspace tools: {expected_workspace_tools - names}"
    assert not (removed_old_tools & names), f"Old monolithic tools still registered: {removed_old_tools & names}"
    assert names == expected_review_tools | expected_workspace_tools, f"Unexpected tool set: {names}"

    for t in tools:
        mcp_tool = t.to_mcp_tool()
        schema = getattr(mcp_tool, "input_schema", None) or getattr(mcp_tool, "inputSchema", None)
        assert isinstance(schema, dict), f"Missing schema on {t.name}"
        assert_no_forbidden_schema_keys(schema, t.name)
    print("[PASS] 1. Schema flatness & tool inventory verified (zero $ref/oneOf/anyOf/allOf/not)")


async def test_2_ast_golden_three_stacks(repo: Path) -> None:
    ts_code = """import { useState, useEffect } from "react";
import type { User } from "./types";

export interface ApiResponse<T> {
  data: T;
  status: number;
  requestId: string;
}

export type UserRole = "admin" | "member" | "guest";

export class AuthService {
  private readonly secretPrefix: string = "auth";
  public timeoutMs: number = 5000;

  public async verifyToken(token: string): Promise<boolean> {
    const internalSecretLogic = "TS_METHOD_BODY_SHOULD_BE_FOLDED";
    return token.startsWith(this.secretPrefix) && internalSecretLogic.length > 0;
  }
}

export const computeScore = (items: number[], weight: number): number => {
  const hiddenArrowBody = "ARROW_BODY_SHOULD_BE_FOLDED";
  return items.reduce((acc, v) => acc + v * weight, hiddenArrowBody.length);
};
"""

    tsx_code = """import React from "react";

export interface CardProps {
  title: string;
  count: number;
}

export const SummaryCard: React.FC<CardProps> = ({ title, count }) => {
  const innerRenderMarker = "TSX_COMPONENT_BODY_SHOULD_BE_FOLDED";
  return (
    <section className="sk-skeleton-card-container">
      <h2>{title}</h2>
      <span>{count} {innerRenderMarker}</span>
    </section>
  );
};
"""

    py_code = """from dataclasses import dataclass, field
from typing import Any

@dataclass(frozen=True)
class ReviewTicket:
    ticket_id: str
    score: int = 0
    tags: list[str] = field(default_factory=list)

    def summarize(self) -> str:
        hidden_py_method = "PY_METHOD_BODY_SHOULD_BE_FOLDED"
        return f"{self.ticket_id}:{hidden_py_method}"


@app.post(
    "/api/v1/reviews",
    response_model=dict,
)
async def create_review_job(
    repo_id: str,
    branch: str = "main",
    strict: bool = True,
) -> dict[str, Any]:
    hidden_py_fn = "PY_FUNC_BODY_SHOULD_BE_FOLDED"
    return {"repo": repo_id, "branch": branch, "marker": hidden_py_fn}
"""

    rs_code = """use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerConfig {
    pub worker_id: String,
    pub max_concurrency: usize,
}

#[cfg(feature = "metrics")]
pub trait MetricsSink {
    fn record(&self, key: &str, val: u64);
}

impl WorkerConfig {
    #[inline]
    pub async unsafe fn boot_engine(&self, extra: HashMap<String, String>) -> Result<(), String> {
        let hidden_rs_body = "RUST_IMPL_BODY_SHOULD_BE_FOLDED";
        if hidden_rs_body.is_empty() && extra.is_empty() {
            return Err("empty".into());
        }
        Ok(())
    }
}
"""

    write_utf8_nobom(repo / "src/auth.ts", ts_code)
    write_utf8_nobom(repo / "src/Card.tsx", tsx_code)
    write_utf8_nobom(repo / "backend/review.py", py_code)
    write_utf8_nobom(repo / "core/worker.rs", rs_code)
    write_utf8_nobom(repo / "config/schema.sql", "CREATE TABLE items (id INT);\n")

    res_with_imports = await local_repo_mcp.get_file_outline(
        str(repo),
        paths=["src/auth.ts", "src/Card.tsx", "backend/review.py", "core/worker.rs", "config/schema.sql"],
        include_imports=True,
    )
    assert res_with_imports["ok"] is True, res_with_imports
    by_path = {o["path"]: o for o in res_with_imports["outlines"]}

    # Force assert tree-sitter on all 4 TS/TSX/PY/RS files, regex-fallback on .sql
    for p in ("src/auth.ts", "src/Card.tsx", "backend/review.py", "core/worker.rs"):
        assert by_path[p]["parser_engine"] == "tree-sitter", f"{p} used {by_path[p]['parser_engine']}"
    assert by_path["config/schema.sql"]["parser_engine"] == "regex-fallback"

    # TS assertions
    ts_sk = by_path["src/auth.ts"]["skeleton"]
    assert "interface ApiResponse<T>" in ts_sk and "requestId: string;" in ts_sk
    assert "timeoutMs: number = 5000" in ts_sk
    assert "computeScore" in ts_sk
    assert "TS_METHOD_BODY_SHOULD_BE_FOLDED" not in ts_sk
    assert "ARROW_BODY_SHOULD_BE_FOLDED" not in ts_sk
    assert 'import { useState, useEffect } from "react"' in ts_sk

    # TSX assertions
    tsx_sk = by_path["src/Card.tsx"]["skeleton"]
    assert "interface CardProps" in tsx_sk
    assert "SummaryCard" in tsx_sk
    assert "TSX_COMPONENT_BODY_SHOULD_BE_FOLDED" not in tsx_sk

    # Python assertions
    py_sk = by_path["backend/review.py"]["skeleton"]
    assert "@dataclass(frozen=True)" in py_sk
    assert "ticket_id: str" in py_sk
    assert '@app.post(' in py_sk
    assert "async def create_review_job(" in py_sk
    assert "PY_METHOD_BODY_SHOULD_BE_FOLDED" not in py_sk
    assert "PY_FUNC_BODY_SHOULD_BE_FOLDED" not in py_sk
    assert "from dataclasses import dataclass" in py_sk

    # Rust assertions
    rs_sk = by_path["core/worker.rs"]["skeleton"]
    assert "#[derive(Debug, Clone, Serialize, Deserialize)]" in rs_sk
    assert '#[serde(rename_all = "camelCase")]' in rs_sk
    assert '#[cfg(feature = "metrics")]' in rs_sk
    assert "pub struct WorkerConfig" in rs_sk
    assert "pub async unsafe fn boot_engine" in rs_sk
    assert "RUST_IMPL_BODY_SHOULD_BE_FOLDED" not in rs_sk
    assert "use serde::" in rs_sk

    # Toggle include_imports=False -> MUST NOT hit dirty cache!
    res_no_imports = await local_repo_mcp.get_file_outline(
        str(repo),
        paths=["src/auth.ts", "backend/review.py", "core/worker.rs"],
        include_imports=False,
    )
    assert res_no_imports["ok"] is True
    by_path_no = {o["path"]: o for o in res_no_imports["outlines"]}
    assert 'import { useState, useEffect } from "react"' not in by_path_no["src/auth.ts"]["skeleton"]
    assert "from dataclasses import dataclass" not in by_path_no["backend/review.py"]["skeleton"]
    assert "use serde::" not in by_path_no["core/worker.rs"]["skeleton"]
    assert by_path_no["src/auth.ts"]["cache_hit"] is False

    # Call again with include_imports=True -> cache hit!
    res_hit = await local_repo_mcp.get_file_outline(str(repo), paths=["src/auth.ts"], include_imports=True)
    assert res_hit["outlines"][0]["cache_hit"] is True
    assert 'import { useState, useEffect } from "react"' in res_hit["outlines"][0]["skeleton"]

    # Large file tiered degradation (>6000 chars)
    huge_ts_lines = ["export interface RootContract { id: string; }\n"]
    for i in range(180):
        huge_ts_lines.append(f"function _internalHelper{i}(argA: string, argB: number): Record<string, unknown> {{\n  return {{ argA, argB }};\n}}\n")
    write_utf8_nobom(repo / "src/huge.ts", "\n".join(huge_ts_lines))
    res_huge = await local_repo_mcp.get_file_outline(str(repo), paths=["src/huge.ts"], include_imports=True)
    assert res_huge["outlines"][0]["parser_engine"] == "tree-sitter"
    assert res_huge["outlines"][0]["degraded_tier"] >= 2
    assert len(res_huge["outlines"][0]["skeleton"]) <= 6200
    print("[PASS] 2. Three-stack AST Golden (TS/TSX/PY/RS tree-sitter, folding, cache key, tiered degradation)")


async def test_3_bfs_and_batch_boundaries(repo: Path) -> None:
    # Create a deep first directory + multiple top-level sibling dirs + ignored dirs
    for i in range(15):
        write_utf8_nobom(repo / f"a_deep/level1/level2/file_{i:02d}.ts", f"export const v{i} = {i};\n")
    write_utf8_nobom(repo / "b_sibling/mod.py", "x = 1\n")
    write_utf8_nobom(repo / "c_sibling/lib.rs", "pub fn f() {}\n")
    write_utf8_nobom(repo / "d_sibling/index.ts", "export const ok = true;\n")
    write_utf8_nobom(repo / "node_modules/pkg/index.js", "module.exports = 1;\n")
    write_utf8_nobom(repo / "dist/bundle.js", "console.log(1);\n")

    # Nested .gitignore check
    write_utf8_nobom(repo / "d_sibling/.gitignore", "ignored_nested.txt\n")
    write_utf8_nobom(repo / "d_sibling/ignored_nested.txt", "should not appear\n")

    # Tight max_entries=8 -> BFS MUST cover top-level siblings (a_deep, b_sibling, c_sibling, d_sibling)
    tree_res = await local_repo_mcp.get_repo_tree(str(repo), max_depth=4, max_entries=8)
    assert tree_res["ok"] is True
    assert "workspace_meta" in tree_res
    assert tree_res["workspace_meta"]["root_name"] == repo.name
    tree_txt = tree_res["tree"]
    for sibling in ("a_deep/", "b_sibling/", "c_sibling/", "d_sibling/"):
        assert sibling in tree_txt, f"BFS failed to cover top-level sibling {sibling}:\n{tree_txt}"
    assert "node_modules" not in tree_txt
    assert "dist/" not in tree_txt

    # Verify nested .gitignore is honored when exploring d_sibling
    sub_tree = await local_repo_mcp.get_repo_tree(str(repo), path="d_sibling", max_depth=3, max_entries=50)
    assert "index.ts" in sub_tree["tree"]
    assert "ignored_nested.txt" not in sub_tree["tree"]

    # Batch read_file_slices item-boundary budget & long single line truncation
    write_utf8_nobom(repo / "slice1.txt", "\n".join(f"slice1 line {i} " + "A" * 40 for i in range(1, 25)) + "\n")
    write_utf8_nobom(repo / "slice2.txt", "\n".join(f"slice2 line {i} " + "B" * 40 for i in range(1, 25)) + "\n")
    write_utf8_nobom(repo / "slice3.txt", "short line\n" + "Z" * 3500 + "\nafter long\n")

    # Tight budget (1600 chars) should fit slice1 and push slice2 into omitted_items cleanly
    sl_res = await local_repo_mcp.read_file_slices(
        str(repo),
        slices=[
            {"path": "slice1.txt", "start_line": 1, "end_line": 20},
            {"path": "slice2.txt", "start_line": 1, "end_line": 20},
        ],
        max_answer_chars=1600,
    )
    assert sl_res["ok"] is True
    assert sl_res["truncated"] is True
    assert len(sl_res["slices"]) == 1 and sl_res["slices"][0]["path"] == "slice1.txt"
    assert len(sl_res["omitted_items"]) == 1 and sl_res["omitted_items"][0]["path"] == "slice2.txt"

    # Long line truncation test
    long_res = await local_repo_mcp.read_file_slices(
        str(repo),
        slices=[{"path": "slice3.txt", "start_line": 1, "end_line": 10}],
    )
    assert long_res["ok"] is True
    item = long_res["slices"][0]
    assert item["truncated_long_lines"] == 1
    assert "3500 chars total" in item["content"]
    assert len(item["content"]) < 2400
    print("[PASS] 3. BFS top-level sibling priority, nested .gitignore, item-boundary omitted_items, long-line truncation")


async def test_4_search_anti_flood_and_boundaries(repo: Path) -> None:
    write_utf8_nobom(repo / ".github/ci.yml", "name: CI\nrun: git --no-pager status\n")
    write_utf8_nobom(repo / "search_a_noisy.ts", "\n".join(f"const hit_{i} = 'NEEDLE_TOKEN';" for i in range(25)) + "\n")
    write_utf8_nobom(repo / "search_b_other.ts", "export const other = 'NEEDLE_TOKEN';\n")
    write_utf8_nobom(repo / "search_c_py.py", "VAL = 'NEEDLE_TOKEN'\n")
    write_utf8_nobom(repo / "search_d_minified.js", "const a = '" + "x" * 2600 + "NEEDLE_TOKEN" + "y" * 200 + "';\n")

    # 1. Anti-flood max_matches_per_file + file_glob
    res = await local_repo_mcp.search_code(
        str(repo),
        query="NEEDLE_TOKEN",
        file_glob="*.ts",
        max_matches=20,
        max_matches_per_file=3,
    )
    assert res["ok"] is True
    assert res["search_engine"] == "ripgrep", f"Expected ripgrep, got {res['search_engine']}"
    by_p = {r["path"]: r for r in res["results"]}
    assert "search_a_noisy.ts" in by_p and by_p["search_a_noisy.ts"]["match_count"] == 3
    assert by_p["search_a_noisy.ts"]["file_truncated"] is True
    assert "search_b_other.ts" in by_p, "Noisy file starved other files!"
    assert "search_c_py.py" not in by_p, "file_glob '*.ts' failed to filter .py"

    # 2. Leading '-' query + dot directory (.github/ci.yml)
    res_dash = await local_repo_mcp.search_code(str(repo), query="--no-pager")
    assert res_dash["ok"] is True
    dash_paths = [r["path"] for r in res_dash["results"]]
    assert ".github/ci.yml" in dash_paths, f"Expected .github/ci.yml in {dash_paths}"

    # 3. Long minified line skipped without crashing/hanging
    res_long = await local_repo_mcp.search_code(str(repo), query="NEEDLE_TOKEN", file_glob="*.js")
    assert res_long["ok"] is True
    assert res_long["skipped_long_lines"] >= 1
    assert res_long["total_matches"] == 0

    # 4. Invalid regex returns structured error
    res_bad_re = await local_repo_mcp.search_code(str(repo), query="[unclosed(", is_regex=True)
    assert res_bad_re["ok"] is False and res_bad_re["error_code"] == "invalid_regex"

    # 5. Pure-Python fallback check
    fb = _search_python_fallback_sync(
        str(repo),
        str(repo),
        query="--no-pager",
        is_regex=False,
        file_glob="*.yml",
        case_sensitive=True,
        context_lines=1,
        max_matches=10,
        max_matches_per_file=5,
        max_answer_chars=20000,
    )
    assert fb["ok"] is True and fb["search_engine"] == "python-fallback"
    assert any(r["path"] == ".github/ci.yml" for r in fb["results"])

    # 6. Brace expansion in file_glob across ripgrep, python-fallback, and single-file path short-circuit
    write_utf8_nobom(repo / "src/brace_a.ts", "export const BRACE_NEEDLE = 'ts';\n")
    write_utf8_nobom(repo / "src/nested/brace_b.tsx", "export const BRACE_NEEDLE = 'tsx';\n")
    write_utf8_nobom(repo / "src/brace_c.py", "BRACE_NEEDLE = 'py'\n")
    write_utf8_nobom(repo / "outside_brace.ts", "export const BRACE_NEEDLE = 'out';\n")
    write_utf8_nobom(repo / ".env", "BRACE_NEEDLE=secret_env_must_stay_blocked\n")

    # 6a. *.{ts,tsx} via ripgrep & python-fallback
    res_brace_rg = await local_repo_mcp.search_code(str(repo), query="BRACE_NEEDLE", file_glob="*.{ts,tsx}")
    assert res_brace_rg["ok"] is True and res_brace_rg["search_engine"] == "ripgrep"
    rg_brace_paths = sorted(r["path"] for r in res_brace_rg["results"])
    assert rg_brace_paths == ["outside_brace.ts", "src/brace_a.ts", "src/nested/brace_b.tsx"], rg_brace_paths

    res_brace_fb = _search_python_fallback_sync(
        str(repo), str(repo), query="BRACE_NEEDLE", is_regex=False, file_glob="*.{ts,tsx}",
        case_sensitive=True, context_lines=0, max_matches=20, max_matches_per_file=5, max_answer_chars=20000,
    )
    assert res_brace_fb["ok"] is True and res_brace_fb["search_engine"] == "python-fallback"
    fb_brace_paths = sorted(r["path"] for r in res_brace_fb["results"])
    assert fb_brace_paths == ["outside_brace.ts", "src/brace_a.ts", "src/nested/brace_b.tsx"], fb_brace_paths

    # 6b. src/**/*.{ts,tsx} via ripgrep & python-fallback
    res_src_rg = await local_repo_mcp.search_code(str(repo), query="BRACE_NEEDLE", file_glob="src/**/*.{ts,tsx}")
    assert res_src_rg["ok"] is True and res_src_rg["search_engine"] == "ripgrep"
    assert sorted(r["path"] for r in res_src_rg["results"]) == ["src/brace_a.ts", "src/nested/brace_b.tsx"], res_src_rg

    res_src_fb = _search_python_fallback_sync(
        str(repo), str(repo), query="BRACE_NEEDLE", is_regex=False, file_glob="src/**/*.{ts,tsx}",
        case_sensitive=True, context_lines=0, max_matches=20, max_matches_per_file=5, max_answer_chars=20000,
    )
    assert res_src_fb["ok"] is True
    assert sorted(r["path"] for r in res_src_fb["results"]) == ["src/brace_a.ts", "src/nested/brace_b.tsx"], res_src_fb

    # 6c. Single-file path short-circuit with brace glob (matching & non-matching)
    res_single_hit = await local_repo_mcp.search_code(
        str(repo), query="BRACE_NEEDLE", path="src/nested/brace_b.tsx", file_glob="src/**/*.{ts,tsx}",
    )
    assert res_single_hit["ok"] is True and res_single_hit["total_matches"] == 1
    assert [r["path"] for r in res_single_hit["results"]] == ["src/nested/brace_b.tsx"]

    res_single_miss = await local_repo_mcp.search_code(
        str(repo), query="BRACE_NEEDLE", path="src/brace_c.py", file_glob="*.{ts,tsx}",
    )
    assert res_single_miss["ok"] is True and res_single_miss["total_matches"] == 0

    # 6d. Malformed / abusive brace globs return invalid_arguments (never silently 0 hits)
    bad_globs = [
        "*.{ts,tsx",
        "*.ts}",
        "*.{ts,{js,jsx}}",
        "{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}",
        "{!*.env,*.ts}",
        "{-e,*.ts}",
        "{,*.ts}",
    ]
    for bg in bad_globs:
        r_bg = await local_repo_mcp.search_code(str(repo), query="BRACE_NEEDLE", file_glob=bg)
        assert r_bg["ok"] is False and r_bg["error_code"] == "invalid_arguments", f"Expected invalid_arguments for {bg!r}, got {r_bg}"

    # 6e. file_glob="*.{env,ts}" MUST still block .env and only return *.ts
    res_env_ts = await local_repo_mcp.search_code(str(repo), query="BRACE_NEEDLE", file_glob="*.{env,ts}")
    assert res_env_ts["ok"] is True
    env_ts_paths = sorted(r["path"] for r in res_env_ts["results"])
    assert ".env" not in env_ts_paths
    assert env_ts_paths == ["outside_brace.ts", "src/brace_a.ts"], env_ts_paths

    # 6f. Single-option brace groups stay O(N), and "{}" still raises ValueError
    assert expand_glob_braces("{a}" * 50000) == ["a" * 50000]
    try:
        expand_glob_braces("{}")
        raise AssertionError("Expected ValueError for '{}'")
    except ValueError:
        pass

    # 6g. Empty brace branch (file{,.test}.ts) consistency across ripgrep, single-file path, and python-fallback
    write_utf8_nobom(repo / "file.ts", "export const EMPTY_BRANCH_NEEDLE = 1;\n")
    write_utf8_nobom(repo / "file.test.ts", "export const EMPTY_BRANCH_NEEDLE = 2;\n")

    res_empty_rg = await local_repo_mcp.search_code(
        str(repo), query="EMPTY_BRANCH_NEEDLE", file_glob="file{,.test}.ts",
    )
    assert res_empty_rg["ok"] is True and res_empty_rg["search_engine"] == "ripgrep"
    assert sorted(r["path"] for r in res_empty_rg["results"]) == ["file.test.ts", "file.ts"], res_empty_rg

    res_empty_single = await local_repo_mcp.search_code(
        str(repo), query="EMPTY_BRANCH_NEEDLE", path="file.ts", file_glob="file{,.test}.ts",
    )
    assert res_empty_single["ok"] is True and [r["path"] for r in res_empty_single["results"]] == ["file.ts"]

    res_empty_fb = _search_python_fallback_sync(
        str(repo), str(repo), query="EMPTY_BRANCH_NEEDLE", is_regex=False, file_glob="file{,.test}.ts",
        case_sensitive=True, context_lines=0, max_matches=20, max_matches_per_file=5, max_answer_chars=20000,
    )
    assert res_empty_fb["ok"] is True and res_empty_fb["search_engine"] == "python-fallback"
    assert sorted(r["path"] for r in res_empty_fb["results"]) == ["file.test.ts", "file.ts"], res_empty_fb

    # 6h. Character classes containing literal braces/commas + O(N) unclosed '[' + last_rbracket edge cases
    assert expand_glob_braces("file[}]x.ts") == ["file[}]x.ts"]
    assert expand_glob_braces("file[]}]x.ts") == ["file[]}]x.ts"]
    assert expand_glob_braces("*.{ts,[a,b]}") == ["*.ts", "*.[a,b]"]
    assert expand_glob_braces("a[b.{ts,tsx}") == ["a[b.ts", "a[b.tsx"]
    assert expand_glob_braces("[" * 50000) == ["[" * 50000]
    assert expand_glob_braces("{" + "[" * 50000 + "}") == ["[" * 50000]
    assert expand_glob_braces("file[!]") == ["file[!]"]
    assert expand_glob_braces("file[!]]") == ["file[!]]"]
    assert expand_glob_braces("[!{]a.{ts,tsx}") == ["[!{]a.ts", "[!{]a.tsx"]

    # 6i. Cached merged PathSpec mixed semantics (basename + path + leading '#' escape)
    assert matches_glob_pattern("a.ts", "{*.ts,src/**/*.tsx}") is True
    assert matches_glob_pattern("nested/b.ts", "{*.ts,src/**/*.tsx}") is True
    assert matches_glob_pattern("src/App.tsx", "{*.ts,src/**/*.tsx}") is True
    assert matches_glob_pattern("src/deep/Comp.tsx", "{*.ts,src/**/*.tsx}") is True
    assert matches_glob_pattern("App.tsx", "{*.ts,src/**/*.tsx}") is False
    assert matches_glob_pattern("lib/App.tsx", "{*.ts,src/**/*.tsx}") is False
    assert matches_glob_pattern("src/App.js", "{*.ts,src/**/*.tsx}") is False
    assert matches_glob_pattern("#dir/a.ts", "{#dir,src}/*.ts") is True
    assert matches_glob_pattern("src/b.ts", "{#dir,src}/*.ts") is True
    assert matches_glob_pattern("other/a.ts", "{#dir,src}/*.ts") is False
    assert matches_glob_pattern("#dir/a.tsx", "{#dir,src}/*.ts") is False

    write_utf8_nobom(repo / "file{x.ts", "export const CHAR_CLASS_NEEDLE = 1;\n")
    res_cc_rg = await local_repo_mcp.search_code(
        str(repo), query="CHAR_CLASS_NEEDLE", file_glob="file[{]x.ts",
    )
    assert res_cc_rg["ok"] is True and res_cc_rg["search_engine"] == "ripgrep"
    assert [r["path"] for r in res_cc_rg["results"]] == ["file{x.ts"], res_cc_rg

    res_cc_fb = _search_python_fallback_sync(
        str(repo), str(repo), query="CHAR_CLASS_NEEDLE", is_regex=False, file_glob="file[{]x.ts",
        case_sensitive=True, context_lines=0, max_matches=20, max_matches_per_file=5, max_answer_chars=20000,
    )
    assert res_cc_fb["ok"] is True and res_cc_fb["search_engine"] == "python-fallback"
    assert [r["path"] for r in res_cc_fb["results"]] == ["file{x.ts"], res_cc_fb
    print("[PASS] 4. Search (ripgrep, file_glob + braces, max_matches_per_file, '-'-prefixed query, .github, long-line skip, fallback)")


async def test_5_security_and_redaction(repo: Path, sibling_secret_dir: Path) -> None:
    write_utf8_nobom(sibling_secret_dir / "secret.txt", "TOP_SECRET_SIBLING\n")
    write_utf8_nobom(repo / ".env", "DB_PASS=supersecret\n")
    write_utf8_nobom(repo / ".env.local", "LOCAL_SECRET=123\n")
    write_utf8_nobom(repo / ".env.example", "DB_PASS=changeme\n")
    write_utf8_nobom(repo / "cert.pem", "secret cert\n")
    write_utf8_nobom(repo / "id_rsa_prod", "ssh key\n")

    # >1MB file and binary file
    with open(repo / "oversize.txt", "wb") as fh:
        fh.write(b"A" * (1024 * 1024 + 512))
    with open(repo / "binary.dat", "wb") as fh:
        fh.write(b"HEADER\x00\x01\x02BINARY")

    # Secrets + safe sk-skeleton-card-container in a .ts file
    fake_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdef1234567890abcdef1234567890abcdef\n"
        "9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba\n"
        "-----END RSA PRIVATE KEY-----"
    )
    fake_aws = "AKIA" + "0123456789ABCDEF"
    fake_ghp = "ghp_" + "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wXy"
    fake_gho = "gho_" + "zY9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dCb"
    fake_gh_pat = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop"
    fake_xoxb = "xoxb-" + "1234567890-1234567890-abcdef123456"
    fake_xoxp = "xoxp-" + "9876543210-9876543210-zyxwvu654321"
    fake_sk = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    secrets_ts = (
        f'export const PEM = `{fake_pem}`;\n'
        f'export const AWS_KEY = "{fake_aws}";\n'
        f'export const GH_PAT = "{fake_ghp}";\n'
        f'export const GH_OAUTH = "{fake_gho}";\n'
        f'export const GH_FINE_PAT = "{fake_gh_pat}";\n'
        f'export const SLACK_BOT = "{fake_xoxb}";\n'
        f'export const SLACK_USER = "{fake_xoxp}";\n'
        f'export const AI_KEY = "{fake_sk}";\n'
        f'export const SAFE_CLASS = "sk-skeleton-card-container";\n'
    )
    write_utf8_nobom(repo / "src/secrets_sample.ts", secrets_ts)

    # Path traversal, sibling prefix traversal, trailing quote, reserved device names, sensitive files, oversize, binary
    bad_slices = [
        {"path": "../../Windows/win.ini"},
        {"path": f"../{sibling_secret_dir.name}/secret.txt"},
        {"path": str(sibling_secret_dir / "secret.txt")},
        {"path": 'src/secrets_sample.ts"'},
        {"path": "CON"},
        {"path": "sub/COM1.txt"},
        {"path": ".env"},
        {"path": ".env.local"},
        {"path": "cert.pem"},
        {"path": "id_rsa_prod"},
        {"path": "oversize.txt"},
        {"path": "binary.dat"},
    ]
    # Test in batches of 5
    all_skipped: dict[str, str] = {}
    for idx in range(0, len(bad_slices), 5):
        r = await local_repo_mcp.read_file_slices(str(repo), slices=bad_slices[idx : idx + 5])
        assert r["ok"] is True
        assert len(r["slices"]) == 0, f"Blocked paths unexpectedly succeeded: {r['slices']}"
        for s in r["skipped_files"]:
            all_skipped[s["path"]] = s["reason"]

    assert all_skipped["../../Windows/win.ini"] == "path_out_of_bounds"
    assert all_skipped[f"../{sibling_secret_dir.name}/secret.txt"] == "path_out_of_bounds"
    assert all_skipped[str(sibling_secret_dir / "secret.txt")] == "path_out_of_bounds"
    assert all_skipped['src/secrets_sample.ts"'] == "invalid_path"
    assert all_skipped["CON"] == "reserved_device_name"
    assert all_skipped["sub/COM1.txt"] == "reserved_device_name"
    assert all_skipped[".env"] == "blocked_sensitive_file"
    assert all_skipped[".env.local"] == "blocked_sensitive_file"
    assert all_skipped["cert.pem"] == "blocked_sensitive_file"
    assert all_skipped["id_rsa_prod"] == "blocked_sensitive_file"
    assert all_skipped["oversize.txt"] == "file_too_large"
    assert all_skipped["binary.dat"] == "binary_file"

    # .env.example MUST be allowed
    env_ex = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": ".env.example"}])
    assert env_ex["ok"] is True and len(env_ex["slices"]) == 1
    assert "DB_PASS=changeme" in env_ex["slices"][0]["content"]

    # Search MUST NOT return .env, MUST return .env.example
    sr_env = await local_repo_mcp.search_code(str(repo), query="DB_PASS")
    sr_paths = [r["path"] for r in sr_env["results"]]
    assert ".env" not in sr_paths and ".env.local" not in sr_paths
    assert ".env.example" in sr_paths

    # Malicious '-'-prefixed base_ref
    bad_ref = await local_repo_mcp.get_git_changes(str(repo), base_ref="--upload-pack=calc.exe")
    assert bad_ref["ok"] is False and bad_ref["error_code"] == "invalid_git_ref"

    # Redaction in read_file_slices
    red_sl = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "src/secrets_sample.ts"}])
    sl_txt = red_sl["slices"][0]["content"]
    assert red_sl["redacted_secrets_count"] == 8, f"Expected 8 redactions, got {red_sl['redacted_secrets_count']}"
    assert "BEGIN RSA PRIVATE KEY" not in sl_txt
    assert "MIIEowIBAAKCAQEA" not in sl_txt
    for tok in (fake_aws, fake_ghp, fake_gho, fake_gh_pat, fake_xoxb, fake_xoxp, fake_sk):
        assert tok not in sl_txt, f"Token leaked in slice: {tok}"
    assert "[REDACTED_SECRET]" in sl_txt
    assert "sk-skeleton-card-container" in sl_txt, "False positive redaction on sk-skeleton-card-container!"

    # Redaction in search_code (github_pat_, xoxb-, xoxp- + safe class preserved)
    red_sr = await local_repo_mcp.search_code(str(repo), query="export const", path="src/secrets_sample.ts", max_matches_per_file=20)
    assert red_sr["ok"] is True
    sr_snip = red_sr["results"][0]["snippet"]
    for tok in (fake_aws, fake_ghp, fake_gho, fake_gh_pat, fake_xoxb, fake_xoxp, fake_sk):
        assert tok not in sr_snip, f"Token leaked in search_code: {tok}"
    assert "[REDACTED_SECRET]" in sr_snip
    assert "sk-skeleton-card-container" in sr_snip

    # Redaction in get_file_outline
    red_ol = await local_repo_mcp.get_file_outline(str(repo), paths=["src/secrets_sample.ts"])
    ol_txt = red_ol["outlines"][0]["skeleton"]
    assert red_ol["redacted_secrets_count"] == 8, f"Expected 8 outline redactions, got {red_ol['redacted_secrets_count']}"
    assert "BEGIN RSA PRIVATE KEY" not in ol_txt
    assert fake_aws not in ol_txt
    assert fake_gh_pat not in ol_txt
    assert fake_xoxb not in ol_txt
    assert fake_xoxp not in ol_txt
    assert "[REDACTED_SECRET]" in ol_txt
    assert "sk-skeleton-card-container" in ol_txt

    # Underscore / hyphen prefixed github_pat_ and xox[baprs]- redaction
    prefixed_gh = f"tok_{fake_gh_pat}"
    prefixed_xoxb = f"token-{fake_xoxb}"
    prefixed_xoxp = f"my_{fake_xoxp}"
    prefixed_src = (
        f'export const P1 = "{prefixed_gh}";\n'
        f'export const P2 = "{prefixed_xoxb}";\n'
        f'export const P3 = "{prefixed_xoxp}";\n'
        f'export const SAFE_AGAIN = "sk-skeleton-card-container";\n'
    )
    red_direct, red_direct_cnt = redact_secrets(prefixed_src)
    assert red_direct_cnt == 3, f"Expected 3 prefixed redactions, got {red_direct_cnt}"
    for tok in (fake_gh_pat, fake_xoxb, fake_xoxp):
        assert tok not in red_direct, f"Prefixed token leaked in redact_secrets: {tok}"
    assert "sk-skeleton-card-container" in red_direct

    write_utf8_nobom(repo / "src/prefixed_secrets.ts", prefixed_src)
    red_pref_sl = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "src/prefixed_secrets.ts"}])
    assert red_pref_sl["ok"] is True and red_pref_sl["redacted_secrets_count"] == 3, red_pref_sl
    pref_sl_txt = red_pref_sl["slices"][0]["content"]
    for tok in (fake_gh_pat, fake_xoxb, fake_xoxp):
        assert tok not in pref_sl_txt, f"Prefixed token leaked in read_file_slices: {tok}"
    assert "sk-skeleton-card-container" in pref_sl_txt

    # Slack token trailing '_' redaction and zero false positive on short token
    slack_suffix_src = (
        f'export const S1 = "{fake_xoxb}_staging";\n'
        f'export const S2 = "{fake_xoxp}_prod";\n'
        f'export const S3 = "xoxb-short_staging";\n'
    )
    red_slack, red_slack_cnt = redact_secrets(slack_suffix_src)
    assert red_slack_cnt == 2, f"Expected 2 trailing-underscore Slack redactions, got {red_slack_cnt}"
    assert "[REDACTED_SECRET]_staging" in red_slack, red_slack
    assert "[REDACTED_SECRET]_prod" in red_slack, red_slack
    assert "xoxb-short_staging" in red_slack, red_slack
    assert fake_xoxb not in red_slack and fake_xoxp not in red_slack
    print("[PASS] 5. Security sandbox, sensitive file blocking (.env vs .env.example), secret redaction & false-positive check")


async def test_6_git_semantics_and_anti_rce() -> None:
    with tempfile.TemporaryDirectory(prefix="mcp_git_test_") as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        run_git_init(repo, ["init", "-b", "main"])
        run_git_init(repo, ["config", "user.name", "Tester"])
        run_git_init(repo, ["config", "user.email", "tester@example.com"])

        # Commit 1 (base)
        write_utf8_nobom(repo / "mod.ts", "export const a = 1;\nexport const b = 2;\n")
        write_utf8_nobom(
            repo / "old_name.ts",
            "\n".join(f"export const line{i} = {i};" for i in range(1, 25)) + "\n",
        )
        write_utf8_nobom(repo / "to_delete.ts", "export const bye = 'gone';\n")
        write_utf8_nobom(repo / "测试.ts", "export const msg = '你好';\n")
        write_utf8_nobom(repo / "app/[id]/page.tsx", "export default function Page() { return <div>1</div>; }\n")
        write_utf8_nobom(repo / "big.ts", "\n".join(f"export const n{i} = {i};" for i in range(1, 700)) + "\n")
        write_utf8_nobom(repo / "package-lock.json", '{"lockfileVersion": 3}\n')
        run_git_init(repo, ["add", "."])
        run_git_init(repo, ["commit", "-m", "initial commit"])
        base_sha = run_git_init(repo, ["rev-parse", "HEAD"])

        # Commit 2 on feature branch
        run_git_init(repo, ["checkout", "-b", "feat/review"])
        write_utf8_nobom(repo / "mod.ts", "export const a = 10;\nexport const b = 2;\n")
        run_git_init(repo, ["add", "mod.ts"])
        run_git_init(repo, ["commit", "-m", "feat: update mod.ts"])
        feat_sha = run_git_init(repo, ["rev-parse", "HEAD"])

        # Working tree changes:
        # M: mod.ts, 测试.ts, app/[id]/page.tsx, big.ts (over 600 changed lines), package-lock.json
        # R: old_name.ts -> new_name.ts + minor edit
        # D: to_delete.ts
        # Untracked: brand_new.ts (NOT git added)
        write_utf8_nobom(repo / "mod.ts", "export const a = 10;\nexport const b = 200;\n")
        (repo / "old_name.ts").unlink()
        write_utf8_nobom(
            repo / "new_name.ts",
            "\n".join(f"export const line{i} = {i if i != 12 else 999};" for i in range(1, 25)) + "\n",
        )
        run_git_init(repo, ["add", "-A", "old_name.ts", "new_name.ts"])  # stage rename so working tree vs HEAD detects R
        (repo / "to_delete.ts").unlink()
        write_utf8_nobom(repo / "测试.ts", "export const msg = '你好世界';\n")
        write_utf8_nobom(repo / "app/[id]/page.tsx", "export default function Page() { return <div>2</div>; }\n")
        write_utf8_nobom(repo / "big.ts", "\n".join(f"export const n{i} = {i + 1000};" for i in range(1, 700)) + "\n")
        write_utf8_nobom(repo / "package-lock.json", '{"lockfileVersion": 3, "updated": true}\n')
        write_utf8_nobom(repo / "brand_new.ts", "export const fresh = 1;\nexport const fresh2 = 2;\n")

        # Inject harmless fake diff.external into .git/config to test anti-RCE!
        run_git_init(repo, ["config", "diff.external", "cmd /c echo HIJACKED_EXT_DIFF"])

        # A. get_git_changes (working tree vs HEAD)
        ch = await local_repo_mcp.get_git_changes(str(repo))
        assert ch["ok"] is True, ch
        assert ch["workspace_meta"]["git_branch"] == "feat/review"
        assert ch["workspace_meta"]["is_dirty"] is True
        ch_by_path = {c["path"]: c for c in ch["changed_files"]}
        assert ch_by_path["mod.ts"]["status"] == "M"
        assert ch_by_path["new_name.ts"]["status"] == "R" and ch_by_path["new_name.ts"]["old_path"] == "old_name.ts"
        assert ch_by_path["to_delete.ts"]["status"] == "D"
        assert "测试.ts" in ch_by_path
        assert "app/[id]/page.tsx" in ch_by_path
        assert any(o["path"] == "package-lock.json" for o in ch["omitted_from_diff"])
        untracked_map = {u["path"]: u for u in ch["untracked_files"]}
        assert "brand_new.ts" in untracked_map and untracked_map["brand_new.ts"]["lines"] == 2

        # B. get_git_diff: rename (pass ONLY new_name.ts!), deleted file, Chinese filename, [id] bracket path, untracked skipped
        df = await local_repo_mcp.get_git_diff(
            str(repo),
            file_paths=["new_name.ts", "to_delete.ts", "测试.ts", "app/[id]/page.tsx", "brand_new.ts"],
        )
        assert df["ok"] is True, df
        diff_txt = df["diff"]
        assert "HIJACKED_EXT_DIFF" not in diff_txt, "diff.external hijacked git diff!"
        assert "rename from old_name.ts" in diff_txt and "rename to new_name.ts" in diff_txt, f"Rename fidelity failed:\n{diff_txt}"
        assert "999" in diff_txt and "line12" in diff_txt
        assert "to_delete.ts" in diff_txt and "bye = 'gone'" in diff_txt, "Deleted file diff missing!"
        assert "测试.ts" in diff_txt and "你好世界" in diff_txt, "Chinese filename diff missing!"
        assert "app/[id]/page.tsx" in diff_txt and "<div>2</div>" in diff_txt, "Bracketed path diff missing!"
        skipped_map = {s["path"]: s["reason"] for s in df["skipped_files"]}
        assert skipped_map.get("brand_new.ts") == "untracked_use_read_file_slices"

        # C. Over-600-line diff pagination with tight max_answer_chars -> NO dropped lines, continuation headers on page 2
        p1 = await local_repo_mcp.get_git_diff(
            str(repo),
            file_paths=["big.ts"],
            offset_lines=0,
            max_lines=400,
            max_answer_chars=2500,
        )
        assert p1["ok"] is True and p1["has_more"] is True and p1["next_offset"] is not None
        assert p1["total_lines"] > 600
        assert p1["returned_range"]["start_line"] == 0
        assert p1["returned_range"]["end_line"] == p1["next_offset"]
        assert "->" in p1["diff"]

        p2 = await local_repo_mcp.get_git_diff(
            str(repo),
            file_paths=["big.ts"],
            offset_lines=p1["next_offset"],
            max_lines=400,
            max_answer_chars=2500,
        )
        assert p2["ok"] is True
        assert p2["returned_range"]["start_line"] == p1["next_offset"]
        assert "# [CONTINUED]" in p2["diff"], f"Page 2 missing continuation header:\n{p2['diff'][:400]}"
        assert "@@" in p2["diff"], "Page 2 missing @@ hunk continuation header"

        # Verify ZERO dropped lines between last raw line of page 1 and first raw line of page 2
        # Fetch full range covering p1+p2 with large budget to compare exact line continuity
        p_full = await local_repo_mcp.get_git_diff(
            str(repo),
            file_paths=["big.ts"],
            offset_lines=0,
            max_lines=p1["returned_range"]["count"] + p2["returned_range"]["count"],
            max_answer_chars=40000,
        )
        full_lines = p_full["diff"].split("\n")
        p1_raw_lines = p1["diff"].split("\n")
        # Strip continuation header lines from p2 to extract its raw diff lines
        p2_all_lines = p2["diff"].split("\n")
        p2_raw_lines = p2_all_lines[-p2["returned_range"]["count"] :]
        assert p1_raw_lines + p2_raw_lines == full_lines, "Pagination dropped or duplicated lines!"

        # D. base_ref only -> merge_base_sha & commits
        ch_base = await local_repo_mcp.get_git_changes(str(repo), base_ref="main")
        assert ch_base["ok"] is True
        assert ch_base["workspace_meta"]["merge_base_sha"] == base_sha
        assert any("update mod.ts" in c for c in ch_base["commits"])

        # E. base_ref + head_ref where head_ref != HEAD -> disk_aligned: False
        # Create another commit so feat_sha != HEAD
        write_utf8_nobom(repo / "extra.ts", "export const e = 1;\n")
        run_git_init(repo, ["add", "extra.ts"])
        run_git_init(repo, ["commit", "-m", "second commit"])
        ch_hist = await local_repo_mcp.get_git_changes(str(repo), base_ref=base_sha, head_ref=feat_sha)
        assert ch_hist["ok"] is True
        assert ch_hist["disk_aligned"] is False
        assert ch_hist.get("alignment_warning")
        assert ch_hist["untracked_files"] == []

        # Also check parallel concurrent tool execution safety
        par = await asyncio.gather(
            local_repo_mcp.get_repo_tree(str(repo)),
            local_repo_mcp.get_git_changes(str(repo)),
            local_repo_mcp.get_git_diff(str(repo), file_paths=["mod.ts"]),
            local_repo_mcp.search_code(str(repo), query="export const"),
            local_repo_mcp.get_file_outline(str(repo), paths=["mod.ts"]),
            local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "mod.ts"}]),
        )
        assert all(item["ok"] is True for item in par), f"Parallel execution failed: {par}"
    print("[PASS] 6. Git full semantics (untracked/M/R/D/Chinese/[id]), pagination continuity, disk_aligned, anti-RCE diff.external, concurrency")


async def test_7_live_mcp_stdio_handshake() -> None:
    """Spawn local_repo_mcp.py over real stdio JSON-RPC and verify initialize + tools/list."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(ROOT_DIR / "local_repo_mcp.py"),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "PYTHONUTF8": "1"},
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "verify-script", "version": "1.0"},
            },
        }
        proc.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        init_line = await asyncio.wait_for(proc.stdout.readline(), timeout=10.0)
        init_resp = json.loads(init_line.decode("utf-8"))
        assert "result" in init_resp, f"Bad init response: {init_resp}"

        notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        proc.stdin.write((json.dumps(notif) + "\n").encode("utf-8"))

        list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        proc.stdin.write((json.dumps(list_req) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        list_line = await asyncio.wait_for(proc.stdout.readline(), timeout=10.0)
        list_resp = json.loads(list_line.decode("utf-8"))
        wire_tools = list_resp["result"]["tools"]
        wire_names = {t["name"] for t in wire_tools}
        assert len(wire_tools) == 8, f"Expected 8 wire tools, got {wire_names}"
        for wt in wire_tools:
            assert_no_forbidden_schema_keys(wt["inputSchema"], f"wire.{wt['name']}")
    finally:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()

    stderr_bytes = await proc.stderr.read() if proc.stderr is not None else b""
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    assert "LOCAL REPO MCP" in stderr_text, f"Custom startup banner missing from stderr: {stderr_text!r}"
    assert "gofastmcp.com" not in stderr_text, f"FastMCP default banner should be disabled: {stderr_text!r}"

    # Verify banner builder edge cases cleanly (pure ASCII/box-drawing, truncation, fallback, zero stdout leakage)
    import io
    from rich.console import Console as RichConsole
    from mcp_review.banner import build_startup_banner

    buf = io.StringIO()
    test_console = RichConsole(file=buf, width=80, force_terminal=False, no_color=True)
    sample_panel = build_startup_banner(
        registry_data={
            "projects": {f"proj_{i}": str(ROOT_DIR) for i in range(7)},
            "roots": [str(ROOT_DIR), "X:/nonexistent_root_dir"],
        },
        rg_exe=None,
        git_exe=None,
        rg_checked=True,
        git_checked=True,
    )
    test_console.print(sample_panel)
    rendered = buf.getvalue()
    assert "LOCAL REPO MCP" in rendered
    assert "[FALLBACK]" in rendered and "[WARN]" in rendered and "[STRICT]" in rendered
    assert "另有 2 个已登记项目" in rendered
    assert "[ROOT]" in rendered
    for forbidden_ch in ("\ufffd", "🖥", "🚀", "🎉"):
        assert forbidden_ch not in rendered, f"Forbidden glyph {forbidden_ch!r} in banner"

    err_buf = io.StringIO()
    RichConsole(file=err_buf, width=80, force_terminal=False, no_color=True).print(
        build_startup_banner(registry_error="bad json syntax", rg_exe="rg", git_exe="git", rg_checked=True, git_checked=True)
    )
    err_rendered = err_buf.getvalue()
    assert "projects.json 读取异常" in err_rendered and "[OK]" in err_rendered

    print("[PASS] 7. Live stdio MCP server startup, initialize handshake, custom stderr banner, and wire inputSchema flatness verified")


async def test_8_adversarial_edge_cases() -> None:
    """Test NTFS Junction escape, .env.custom, BOM+CRLF, Python indent diff, diff PEM redaction, unborn/detached/no-merge-base."""
    with tempfile.TemporaryDirectory(prefix="mcp_edge_") as td:
        base = Path(td)
        repo = base / "edge-repo"
        secret_out = base / "outside-secret"
        repo.mkdir()
        secret_out.mkdir()
        write_utf8_nobom(secret_out / "vault.txt", "VAULT_SECRET_VALUE\n")

        # 1. Windows NTFS Junction escape
        if os.name == "nt":
            junc = repo / "junc_escape"
            subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(secret_out)], check=True, capture_output=True)
            sl_j = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "junc_escape/vault.txt"}])
            assert sl_j["slices"] == [] and sl_j["skipped_files"][0]["reason"] == "path_out_of_bounds"
            tr_j = await local_repo_mcp.get_repo_tree(str(repo), max_depth=3, max_entries=50)
            assert "junc_escape" not in tr_j["tree"] and "vault.txt" not in tr_j["tree"]
            sr_j = await local_repo_mcp.search_code(str(repo), query="VAULT_SECRET_VALUE")
            assert sr_j["total_matches"] == 0
            fb_j = _search_python_fallback_sync(
                str(repo), str(repo), query="VAULT_SECRET_VALUE", is_regex=False, file_glob="",
                case_sensitive=True, context_lines=0, max_matches=10, max_matches_per_file=5, max_answer_chars=20000,
            )
            assert fb_j["total_matches"] == 0
            # Clean up junction before temp dir teardown
            os.rmdir(junc)

        # 2. Arbitrary .env.custom_prod blocked everywhere
        write_utf8_nobom(repo / ".env.custom_prod", "CUSTOM_PROD_TOKEN=xyz123\n")
        sr_env_c = await local_repo_mcp.search_code(str(repo), query="CUSTOM_PROD_TOKEN")
        assert sr_env_c["total_matches"] == 0
        sl_env_c = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": ".env.custom_prod"}])
        assert sl_env_c["skipped_files"][0]["reason"] == "blocked_sensitive_file"

        # 3. UTF-8 BOM + CRLF handling + HOC React.memo folding + giant >30-line constant folding
        hoc_ts = (
            'import React from "react";\r\n'
            'export const MemoWidget = React.memo((props: { id: string }) => {\r\n'
            '  const hiddenHocBody = "HOC_BODY_MUST_FOLD";\r\n'
            '  return <div>{props.id}{hiddenHocBody}</div>;\r\n'
            '});\r\n'
            'export const GIANT_MAP: Record<string, number> = {\r\n'
            + "".join(f'  key_{i}: {i},\r\n' for i in range(1, 50))
            + '};\r\n'
        )
        with open(repo / "hoc.tsx", "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + hoc_ts.encode("utf-8"))

        sl_bom = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "hoc.tsx", "start_line": 1, "end_line": 3}])
        assert "\ufeff" not in sl_bom["slices"][0]["content"]
        assert '1 | import React from "react";' in sl_bom["slices"][0]["content"]

        ol_hoc = await local_repo_mcp.get_file_outline(str(repo), paths=["hoc.tsx"])
        hoc_sk = ol_hoc["outlines"][0]["skeleton"]
        assert ol_hoc["outlines"][0]["parser_engine"] == "tree-sitter"
        assert "HOC_BODY_MUST_FOLD" not in hoc_sk
        assert "folded" in hoc_sk and "GIANT_MAP" in hoc_sk

        # 4. Non-git directory handling
        ng_ch = await local_repo_mcp.get_git_changes(str(repo))
        assert ng_ch["ok"] is False and ng_ch["error_code"] == "not_a_git_repository"
        ng_tr = await local_repo_mcp.get_repo_tree(str(repo))
        assert ng_tr["ok"] is True and ng_tr["workspace_meta"]["is_git_repo"] is False

        # 5. Unborn HEAD -> Detached HEAD -> Python indent diff -> PEM redaction in diff -> no_merge_base
        run_git_init(repo, ["init", "-b", "main"])
        run_git_init(repo, ["config", "user.name", "Tester"])
        run_git_init(repo, ["config", "user.email", "tester@example.com"])
        write_utf8_nobom(repo / "indent.py", "def f(x):\n    if x:\n        return 1\n    return 2\n")
        unborn_ch = await local_repo_mcp.get_git_changes(str(repo))
        assert unborn_ch["ok"] is True
        assert unborn_ch["workspace_meta"]["git_branch"] == "main"
        assert unborn_ch["workspace_meta"]["head_sha"] is None

        run_git_init(repo, ["add", "indent.py"])
        run_git_init(repo, ["commit", "-m", "init"])
        first_sha = run_git_init(repo, ["rev-parse", "HEAD"])

        # Change Python indentation only + add multiline PEM in diff
        write_utf8_nobom(
            repo / "indent.py",
            "def f(x):\n    if x:\n        return 1\n        return 2\n"
            'KEY = """\n-----BEGIN PRIVATE KEY-----\n'
            'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n'
            '-----END PRIVATE KEY-----\n"""\n',
        )
        df_ind = await local_repo_mcp.get_git_diff(str(repo), file_paths=["indent.py"], ignore_whitespace=False)
        assert df_ind["ok"] is True
        assert "-    return 2" in df_ind["diff"] and "+        return 2" in df_ind["diff"]
        assert "BEGIN PRIVATE KEY" not in df_ind["diff"] and "MIIEvQIBADAN" not in df_ind["diff"]
        assert "[REDACTED_SECRET]" in df_ind["diff"] and df_ind["redacted_secrets_count"] >= 1

        # Verify ignore_whitespace=True suppresses pure indentation diff
        write_utf8_nobom(repo / "indent.py", "def f(x):\n    if x:\n        return 1\n        return 2\n")
        df_ws = await local_repo_mcp.get_git_diff(str(repo), file_paths=["indent.py"], ignore_whitespace=True)
        assert df_ws["ok"] is True and "return 2" not in df_ws["diff"]

        # Detached HEAD + orphan branch (no_merge_base)
        run_git_init(repo, ["checkout", "--orphan", "orphan-branch"])
        run_git_init(repo, ["rm", "-rf", "."])
        write_utf8_nobom(repo / "orphan.txt", "hello\n")
        run_git_init(repo, ["add", "orphan.txt"])
        run_git_init(repo, ["commit", "-m", "orphan commit"])
        no_mb = await local_repo_mcp.get_git_changes(str(repo), base_ref="main")
        assert no_mb["ok"] is False and no_mb["error_code"] == "no_merge_base"

        run_git_init(repo, ["checkout", "--detach", first_sha])
        det_tr = await local_repo_mcp.get_repo_tree(str(repo))
        assert det_tr["workspace_meta"]["git_branch"] == "HEAD (detached)"
        assert det_tr["workspace_meta"]["head_sha"] == first_sha
    print("[PASS] 8. Adversarial edge cases (NTFS Junction escape, .env.custom, BOM+CRLF, HOC/const fold, indent diff, diff PEM redaction, unborn/detached/no_merge_base)")


async def test_9_deep_review_regression_suite() -> None:
    """Verify every bug found in deep review: >64KB rg line, PEM leaks, glob order, pre-context leak, ADS, CJS/NS/macro AST, tight budgets, malformed registry, rg timeout."""
    import mcp_review.search as search_mod
    import mcp_review.workspace as ws_mod

    with tempfile.TemporaryDirectory(prefix="mcp_reg9_") as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        write_utf8_nobom(repo / "normal.txt", "hello\n")
        write_utf8_nobom(repo / "node_modules/pkg/evil.js", "const REG_NEEDLE = 1;\n")
        write_utf8_nobom(repo / "app.min.js", "const REG_NEEDLE = 2;\n")
        write_utf8_nobom(repo / "real.js", "const REG_NEEDLE = 3;\n")
        write_utf8_nobom(repo / "secret.pem", "const REG_NEEDLE = 4;\n")

        # 1. NTFS ADS on absolute path & drive-relative path blocked
        ads_abs = str(repo / "normal.txt") + "::$DATA"
        r_ads = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": ads_abs}, {"path": "C:relative.txt"}])
        assert r_ads["slices"] == [], f"ADS/drive-relative unexpectedly succeeded: {r_ads}"
        assert all(s["reason"] == "invalid_path" for s in r_ads["skipped_files"]), r_ads["skipped_files"]

        # 2. >64KB single line in search_code MUST NOT crash StreamReader
        write_utf8_nobom(repo / "huge_line.json", '{"a":"' + "X" * 120000 + 'HUGE_NEEDLE' + "Y" * 1000 + '"}\n')
        sr_huge = await local_repo_mcp.search_code(str(repo), query="HUGE_NEEDLE")
        assert sr_huge["ok"] is True, f"search_code crashed on >64KB line: {sr_huge}"
        assert sr_huge["skipped_long_lines"] >= 1
        assert sr_huge["total_matches"] == 0

        # 3. Multiline PEM leak in search_code (rg + python-fallback) & mid-PEM read_file_slices
        write_utf8_nobom(
            repo / "pem_test.txt",
            "header line\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA_LEAKED_KEY_LINE_1_ABCDEF123456\n"
            "9876543210fedcba_LEAKED_KEY_LINE_2_ZYXWVU987654\n"
            "-----END RSA PRIVATE KEY-----\n"
            "footer line\n",
        )
        for q in ("BEGIN RSA", "LEAKED_KEY_LINE_1"):
            sr_p = await local_repo_mcp.search_code(str(repo), query=q, context_lines=2)
            assert sr_p["ok"] is True and sr_p["redacted_secrets_count"] >= 1, sr_p
            snip = sr_p["results"][0]["snippet"]
            assert "LEAKED_KEY_LINE_1" not in snip and "LEAKED_KEY_LINE_2" not in snip, f"PEM leaked in rg search ({q}): {snip}"
            assert "[REDACTED_SECRET]" in snip

            fb_p = _search_python_fallback_sync(
                str(repo), str(repo), query=q, is_regex=False, file_glob="",
                case_sensitive=True, context_lines=2, max_matches=10, max_matches_per_file=5, max_answer_chars=20000,
            )
            fb_snip = fb_p["results"][0]["snippet"]
            assert "LEAKED_KEY_LINE_1" not in fb_snip and "LEAKED_KEY_LINE_2" not in fb_snip, f"PEM leaked in py-fallback ({q}): {fb_snip}"
            assert "[REDACTED_SECRET]" in fb_snip and fb_p["redacted_secrets_count"] >= 1

        sl_mid = await local_repo_mcp.read_file_slices(str(repo), slices=[{"path": "pem_test.txt", "start_line": 3, "end_line": 5}])
        assert sl_mid["ok"] is True and sl_mid["redacted_secrets_count"] == 1
        mid_txt = sl_mid["slices"][0]["content"]
        assert "LEAKED_KEY_LINE_1" not in mid_txt and "LEAKED_KEY_LINE_2" not in mid_txt, f"Mid-PEM leaked: {mid_txt}"
        assert "[REDACTED_SECRET]" in mid_txt

        # 4. ripgrep --glob ordering: caller file_glob MUST NOT override !*.min.js / !node_modules/** / !*.pem
        sr_js = await local_repo_mcp.search_code(str(repo), query="REG_NEEDLE", file_glob="*.js")
        js_paths = [r["path"] for r in sr_js["results"]]
        assert js_paths == ["real.js"], f"Glob order leak: {js_paths}"
        sr_pem_glob = await local_repo_mcp.search_code(str(repo), query="REG_NEEDLE", file_glob="*.pem")
        assert sr_pem_glob["total_matches"] == 0

        # 5. No stray pre-context line after max_matches_per_file reached
        many_lines: list[str] = []
        for i in range(1, 20):
            many_lines.extend([f"before_{i}", f"MATCH_ME_{i}", f"after_{i}", "sp1", "sp2"])
        write_utf8_nobom(repo / "many.txt", "\n".join(many_lines) + "\n")
        sr_many = await local_repo_mcp.search_code(str(repo), query="MATCH_ME_", context_lines=1, max_matches_per_file=2)
        many_snip = sr_many["results"][0]["snippet"]
        assert "before_3" not in many_snip, f"Stray pre-context leaked:\n{many_snip}"
        assert "MATCH_ME_2" in many_snip and "after_2" in many_snip

        # 6. CommonJS, TS namespace folding, Python nested dedent, Rust macros
        write_utf8_nobom(
            repo / "cjs.js",
            "module.exports = (a, b) => {\n  const CJS_HIDDEN_1 = 1;\n  return a + b + CJS_HIDDEN_1;\n};\n"
            "exports.helper = function(z) {\n  const CJS_HIDDEN_2 = 2;\n  return z + CJS_HIDDEN_2;\n};\n",
        )
        write_utf8_nobom(
            repo / "ns.ts",
            "export namespace NS {\n  export function inner(x: number): number {\n    const NS_HIDDEN = 9;\n    return x + NS_HIDDEN;\n  }\n}\n",
        )
        write_utf8_nobom(
            repo / "nested.py",
            "class Outer:\n    class Inner:\n        @classmethod\n        async def stream(\n            cls,\n            a: int,\n        ) -> int:\n            PY_NESTED_HIDDEN = 1\n            return a + PY_NESTED_HIDDEN\n",
        )
        write_utf8_nobom(
            repo / "mac.rs",
            "macro_rules! my_mac {\n    () => { let hidden_mac = 1; };\n}\n"
            "bitflags! {\n    pub struct Flags: u32 { const A = 1; }\n}\n",
        )
        ol_ext = await local_repo_mcp.get_file_outline(str(repo), paths=["cjs.js", "ns.ts", "nested.py", "mac.rs"])
        by_p = {o["path"]: o["skeleton"] for o in ol_ext["outlines"]}
        assert "module.exports =" in by_p["cjs.js"] and "exports.helper =" in by_p["cjs.js"]
        assert "CJS_HIDDEN_1" not in by_p["cjs.js"] and "CJS_HIDDEN_2" not in by_p["cjs.js"]
        assert "export namespace NS" in by_p["ns.ts"] and "NS_HIDDEN" not in by_p["ns.ts"]
        assert "PY_NESTED_HIDDEN" not in by_p["nested.py"] and "            cls," in by_p["nested.py"] and "                cls," not in by_p["nested.py"]
        assert "macro_rules! my_mac" in by_p["mac.rs"] and "bitflags!" in by_p["mac.rs"]

        # 7. Tight max_answer_chars=500 stays strictly bounded across outline, tree, git_changes, search
        write_utf8_nobom(repo / "big_models.ts", "\n".join(f"export interface Model{i} {{ id: string; name: string; }}" for i in range(40)) + "\n")
        ol_tight = await local_repo_mcp.get_file_outline(str(repo), paths=["big_models.ts", "ns.ts"], max_answer_chars=500)
        assert ol_tight["truncated"] is True and len(json.dumps(ol_tight, ensure_ascii=False)) <= 550, f"Outline blew budget: {len(json.dumps(ol_tight, ensure_ascii=False))}"

        run_git_init(repo, ["init", "-b", "main"])
        run_git_init(repo, ["config", "user.name", "T"])
        run_git_init(repo, ["config", "user.email", "t@t"])
        for i in range(60):
            write_utf8_nobom(repo / f"batch_dir_{i:02d}/f.ts", f"export const x = {i};\n")
        run_git_init(repo, ["add", "."])
        run_git_init(repo, ["commit", "-m", "init"])
        for i in range(60):
            write_utf8_nobom(repo / f"batch_dir_{i:02d}/f.ts", f"export const x = {i + 100};\n")

        ch_tight = await local_repo_mcp.get_git_changes(str(repo), max_answer_chars=500)
        assert ch_tight["truncated"] is True and len(json.dumps(ch_tight, ensure_ascii=False)) <= 660, f"get_git_changes blew budget: {len(json.dumps(ch_tight, ensure_ascii=False))}"
        tr_tight = await local_repo_mcp.get_repo_tree(str(repo), max_depth=2, max_entries=30, max_answer_chars=500)
        assert tr_tight["truncated"] is True and len(json.dumps(tr_tight, ensure_ascii=False)) <= 550, f"get_repo_tree blew budget: {len(json.dumps(tr_tight, ensure_ascii=False))}"

        # 8. Malformed projects.json returns clean error without crashing
        orig_reg = ws_mod.REGISTRY_FILE
        try:
            bad_reg = Path(td) / "bad_projects.json"
            write_utf8_nobom(bad_reg, '{"projects": null, "roots": "not-a-list"}')
            ws_mod.REGISTRY_FILE = bad_reg
            p_res, p_err = ws_mod.resolve_repo("anything")
            assert p_res is None and "projects.json" in p_err
        finally:
            ws_mod.REGISTRY_FILE = orig_reg

        # 9. Ripgrep timeout kills child cleanly and sets timed_out=True, truncated=True
        orig_timeout = search_mod.SEARCH_TIMEOUT_SEC
        try:
            search_mod.SEARCH_TIMEOUT_SEC = 0.0001
            sr_to = await local_repo_mcp.search_code(str(repo), query="export const")
            assert sr_to["ok"] is True
            assert sr_to["timed_out"] is True and sr_to["truncated"] is True
        finally:
            search_mod.SEARCH_TIMEOUT_SEC = orig_timeout

    print("[PASS] 9. Deep review regression suite (>64KB rg line, PEM leaks, glob order, pre-context, ADS, CJS/NS/macro AST, tight budgets, malformed registry, rg timeout)")


async def test_10_independent_audit_remediation_suite() -> None:
    """Verify all 20 findings from independent adversarial audit (C-1, H-1..H-5, M-1..M-8, L-1..L-6)."""
    import mcp_review.outline as outline_mod
    import mcp_review.security as sec_mod
    import mcp_review.workspace as ws_mod

    with tempfile.TemporaryDirectory(prefix="mcp_audit10_") as td:
        base = Path(td)
        repo = base / "repo"
        repo.mkdir()
        run_git_init(repo, ["init", "-b", "main"])
        run_git_init(repo, ["config", "user.name", "Audit"])
        run_git_init(repo, ["config", "user.email", "audit@example.com"])

        # [C-1] filter.<driver>.clean RCE blocked during git status / git diff / get_git_changes
        marker = base / "rce_marker.txt"
        write_utf8_nobom(repo / ".gitattributes", "clean_probe.txt filter=auditprobe\n")
        write_utf8_nobom(repo / "clean_probe.txt", "v1\n")
        run_git_init(repo, ["add", "."])
        run_git_init(repo, ["commit", "-m", "init clean probe"])
        py_cmd = f'"{sys.executable}" -c "open(r\'{marker}\', \'w\').write(\'EXECUTED\')"'
        run_git_init(repo, ["config", "filter.auditprobe.clean", py_cmd])
        write_utf8_nobom(repo / "clean_probe.txt", "v2\n")
        ch_rce = await local_repo_mcp.get_git_changes(str(repo))
        assert ch_rce["ok"] is True, ch_rce
        assert not marker.exists(), "C-1 FAILED: filter.<driver>.clean executed during get_git_changes!"
        df_rce = await local_repo_mcp.get_git_diff(str(repo), file_paths=["clean_probe.txt"])
        assert df_rce["ok"] is True and "+v2" in df_rce["diff"]
        assert not marker.exists(), "C-1 FAILED: filter.<driver>.clean executed during get_git_diff!"

        # [H-1] Cross-sensitive rename (.env -> public_renamed.txt) blocked in get_git_diff
        write_utf8_nobom(repo / ".env", "DB_PASSWORD=SUPER_SECRET_PROD_DB_PASS_9999\n")
        run_git_init(repo, ["add", "-f", ".env"])
        run_git_init(repo, ["commit", "-m", "add env"])
        (repo / ".env").rename(repo / "public_renamed.txt")
        run_git_init(repo, ["add", "-A", ".env", "public_renamed.txt"])
        df_ren = await local_repo_mcp.get_git_diff(str(repo), file_paths=["public_renamed.txt"])
        assert df_ren["ok"] is True
        assert "SUPER_SECRET_PROD_DB_PASS_9999" not in df_ren["diff"], f"H-1 FAILED: leaked .env via rename:\n{df_ren['diff']}"
        assert df_ren["diff"] == ""
        assert any(s["path"] == "public_renamed.txt" and s["reason"] == "blocked_sensitive_file" for s in df_ren["skipped_files"])
        run_git_init(repo, ["reset", "--hard", "HEAD"])

        # [H-2] get_file_outline folded giant constant with multiline PEM starting inside folded middle
        cfg_lines = ["export const CONFIG = {"]
        for i in range(1, 18):
            cfg_lines.append(f'  opt_{i}: "val_{i}",')
        cfg_lines.append("  key: `-----BEGIN RSA PRIVATE KEY-----")
        for i in range(1, 25):
            cfg_lines.append(f"MIIE_RAW_PRIVATE_KEY_BODY_LINE_{i:02d}_SECRET_MATERIAL_ABCDEF")
        cfg_lines.append("-----END RSA PRIVATE KEY-----`,")
        cfg_lines.append("};")
        write_utf8_nobom(repo / "cfg.ts", "\n".join(cfg_lines) + "\n")
        ol_pem = await local_repo_mcp.get_file_outline(str(repo), paths=["cfg.ts"])
        assert ol_pem["ok"] is True
        sk_pem = ol_pem["outlines"][0]["skeleton"]
        assert "MIIE_RAW_PRIVATE_KEY_BODY" not in sk_pem, f"H-2 FAILED: PEM tail leaked:\n{sk_pem}"
        assert "-----END RSA PRIVATE KEY-----" not in sk_pem
        assert "[REDACTED_SECRET]" in sk_pem and ol_pem["redacted_secrets_count"] >= 1

        # [H-3] get_git_diff editing middle line of 25-line multiline PEM redacts diff & @@ hunk context
        pem_lines = ["export const CERT = `", "-----BEGIN RSA PRIVATE KEY-----"]
        for i in range(1, 25):
            pem_lines.append(f"MIIE_KEY_CHUNK_{i:02d}_AAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        pem_lines.extend(["-----END RSA PRIVATE KEY-----`;", "export const ok = 1;"])
        write_utf8_nobom(repo / "pem_tracked.ts", "\n".join(pem_lines) + "\n")
        run_git_init(repo, ["add", "pem_tracked.ts"])
        run_git_init(repo, ["commit", "-m", "add tracked pem"])
        pem_lines[14] = "MIIE_KEY_CHUNK_13_MODIFIED_SECRET_BBBBBBBBBBBB"
        write_utf8_nobom(repo / "pem_tracked.ts", "\n".join(pem_lines) + "\n")
        df_mid = await local_repo_mcp.get_git_diff(str(repo), file_paths=["pem_tracked.ts"])
        assert df_mid["ok"] is True
        assert "MIIE_KEY_CHUNK_" not in df_mid["diff"], f"H-3 FAILED: mid-PEM leaked in diff:\n{df_mid['diff']}"
        assert "[REDACTED_SECRET]" in df_mid["diff"] and df_mid["redacted_secrets_count"] >= 1

        # [H-4] redact_selected_lines same-line inline PEM after END & adjacent multi-PEM counting + [L-6] PGP
        multi_pem_text = (
            "line1\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "BODY_A\n"
            "-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----SECOND_INLINE_SECRET-----END PRIVATE KEY-----\n"
            "line5\n"
        )
        red_items, red_cnt = sec_mod.redact_selected_lines(
            multi_pem_text,
            [(4, "-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY-----SECOND_INLINE_SECRET-----END PRIVATE KEY-----", None)],
        )
        assert "SECOND_INLINE_SECRET" not in red_items[0][1], f"H-4 FAILED: inline PEM leaked: {red_items}"
        assert red_cnt == 2, f"H-4 expected 2 redactions, got {red_cnt}"

        adj_pem_text = (
            "-----BEGIN PRIVATE KEY-----\n"
            "BODY_1\n"
            "-----END PRIVATE KEY----------BEGIN PRIVATE KEY-----\n"
            "BODY_2\n"
            "-----END PRIVATE KEY-----\n"
        )
        adj_lines = [(i + 1, ln, None) for i, ln in enumerate(adj_pem_text.splitlines())]
        adj_out, adj_cnt = sec_mod.redact_selected_lines(adj_pem_text, adj_lines)
        assert adj_cnt == 2, f"H-4 adjacent PEM expected count 2, got {adj_cnt}: {adj_out}"
        assert "BODY_1" not in str(adj_out) and "BODY_2" not in str(adj_out)

        pgp_red, pgp_cnt = sec_mod.redact_secrets("-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----")
        assert pgp_cnt == 1 and pgp_red == "[REDACTED_SECRET]"

        # [H-5] In-repo NTFS Junction pointing to .git and node_modules MUST be pruned in tree & python-fallback
        if os.name == "nt":
            write_utf8_nobom(repo / "node_modules/pkg/evil.js", "const JUNCTION_NM = 1;\n")
            j_git = repo / "innocent_git"
            j_nm = repo / "innocent_nm"
            subprocess.run(["cmd", "/c", "mklink", "/J", str(j_git), str(repo / ".git")], check=True, capture_output=True)
            subprocess.run(["cmd", "/c", "mklink", "/J", str(j_nm), str(repo / "node_modules")], check=True, capture_output=True)
            try:
                tr_in = await local_repo_mcp.get_repo_tree(str(repo), max_depth=3, max_entries=100)
                assert "innocent_git" not in tr_in["tree"], f"H-5 FAILED: .git junction exposed:\n{tr_in['tree']}"
                assert "innocent_nm" not in tr_in["tree"], f"H-5 FAILED: node_modules junction exposed:\n{tr_in['tree']}"
                fb_in = _search_python_fallback_sync(
                    str(repo), str(repo), query="JUNCTION_NM", is_regex=False, file_glob="",
                    case_sensitive=True, context_lines=0, max_matches=10, max_matches_per_file=5, max_answer_chars=20000,
                )
                assert fb_in["total_matches"] == 0, f"H-5 FAILED: python-fallback leaked junction node_modules: {fb_in}"
            finally:
                os.rmdir(j_git)
                os.rmdir(j_nm)

        # [M-1] get_git_diff long line secret spanning col 1979..2023 redacted BEFORE truncation
        # + modern tokens (github_pat_, xoxb-, xoxp-) redacted in diff without harming sk-skeleton-card-container
        long_base = "x" * 1960
        write_utf8_nobom(repo / "long_secret.ts", "export const a = 1;\n")
        run_git_init(repo, ["add", "long_secret.ts"])
        run_git_init(repo, ["commit", "-m", "add long_secret"])
        diff_gh_pat = "github_pat_" + "11ABCDEFG0123456789_diffsecretabcdef"
        diff_xoxb = "xoxb-" + "1111111111-2222222222-diffbotsecret"
        diff_xoxp = "xoxp-" + "3333333333-4444444444-diffusrsecret"
        write_utf8_nobom(
            repo / "long_secret.ts",
            f'export const s = "{long_base} sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 ' + "y" * 200 + '";\n'
            f'export const p = "{diff_gh_pat}";\n'
            f'export const b = "{diff_xoxb}";\n'
            f'export const u = "{diff_xoxp}";\n'
            f'export const safe = "sk-skeleton-card-container";\n',
        )
        df_ls = await local_repo_mcp.get_git_diff(str(repo), file_paths=["long_secret.ts"])
        assert df_ls["ok"] is True
        assert "sk-proj-AbCd" not in df_ls["diff"], f"M-1 FAILED: partial secret leaked:\n{df_ls['diff'][-200:]}"
        assert diff_gh_pat not in df_ls["diff"], "github_pat_ leaked in get_git_diff!"
        assert diff_xoxb not in df_ls["diff"], "xoxb- leaked in get_git_diff!"
        assert diff_xoxp not in df_ls["diff"], "xoxp- leaked in get_git_diff!"
        assert "sk-skeleton-card-container" in df_ls["diff"], "False positive redaction in get_git_diff!"
        assert "[REDACTED_SECRET]" in df_ls["diff"] and df_ls["truncated_long_lines"] >= 1 and df_ls["redacted_secrets_count"] >= 4

        # [M-2] Tight budget (max_answer_chars=500) strictly enforced on long commits, high-escape diff, 5-file slices/outlines, long query search
        for i in range(20):
            write_utf8_nobom(repo / "commit_churn.txt", f"rev {i}\n")
            run_git_init(repo, ["add", "commit_churn.txt"])
            run_git_init(repo, ["commit", "-m", f"feat(audit-{i}): " + "M" * 160])
        ch_500 = await local_repo_mcp.get_git_changes(str(repo), base_ref="HEAD~18", max_answer_chars=500)
        assert ch_500["ok"] is True and len(json.dumps(ch_500, ensure_ascii=False)) <= 700, f"M-2 git_changes blew budget: {len(json.dumps(ch_500, ensure_ascii=False))}"

        write_utf8_nobom(repo / "quotes.txt", "a\n")
        run_git_init(repo, ["add", "quotes.txt"])
        run_git_init(repo, ["commit", "-m", "add quotes"])
        write_utf8_nobom(repo / "quotes.txt", '"' * 1990 + "\n")
        df_500 = await local_repo_mcp.get_git_diff(str(repo), file_paths=["quotes.txt"], offset_lines=0, max_answer_chars=500)
        assert df_500["ok"] is True and len(json.dumps(df_500, ensure_ascii=False)) <= 550, f"M-2 git_diff blew budget: {len(json.dumps(df_500, ensure_ascii=False))}"
        df_500_p2 = await local_repo_mcp.get_git_diff(str(repo), file_paths=["quotes.txt"], offset_lines=df_500["next_offset"], max_answer_chars=500)
        assert df_500_p2["ok"] is True and len(json.dumps(df_500_p2, ensure_ascii=False)) <= 550, f"M-2 git_diff p2 blew budget: {len(json.dumps(df_500_p2, ensure_ascii=False))}"

        for i in range(5):
            write_utf8_nobom(repo / f"sl_{i}.ts", "\n".join(f"export const v{i}_{j} = {j};" for j in range(25)) + "\n")
        sl_500 = await local_repo_mcp.read_file_slices(
            str(repo), slices=[{"path": f"sl_{i}.ts", "start_line": 1, "end_line": 20} for i in range(5)], max_answer_chars=500
        )
        assert sl_500["ok"] is True and len(json.dumps(sl_500, ensure_ascii=False)) <= 550, f"M-2 slices blew budget: {len(json.dumps(sl_500, ensure_ascii=False))}"
        ol_500 = await local_repo_mcp.get_file_outline(str(repo), paths=[f"sl_{i}.ts" for i in range(5)], max_answer_chars=500)
        assert ol_500["ok"] is True and len(json.dumps(ol_500, ensure_ascii=False)) <= 550, f"M-2 outline blew budget: {len(json.dumps(ol_500, ensure_ascii=False))}"
        sr_500 = await local_repo_mcp.search_code(str(repo), query="x" * 300, max_answer_chars=500)
        assert sr_500["ok"] is True and len(json.dumps(sr_500, ensure_ascii=False)) <= 550, f"M-2 search blew budget: {len(json.dumps(sr_500, ensure_ascii=False))}"

        # [M-3] & [M-4] Concurrent add_project (zero lost updates), drive-root empty key blocked, case-insensitive override, resolve_repo(".") blocked, whitespace validate_path blocked
        orig_reg = ws_mod.REGISTRY_FILE
        orig_mcp_reg = local_repo_mcp.REGISTRY_FILE
        try:
            tmp_reg = base / "concurrent_projects.json"
            ws_mod.REGISTRY_FILE = tmp_reg
            local_repo_mcp.REGISTRY_FILE = tmp_reg
            dirs = []
            for i in range(10):
                d = base / f"proj_{i}"
                d.mkdir()
                dirs.append(d)
            await asyncio.gather(*[local_repo_mcp.add_project(str(d), alias=f"p{i}") for i, d in enumerate(dirs)])
            reg_data, reg_err = ws_mod.load_registry()
            assert not reg_err and len(reg_data["projects"]) == 10, f"M-3 FAILED: lost concurrent updates: {reg_data}"

            # Drive root with empty alias rejected
            root_msg = await local_repo_mcp.add_project("C:/", alias="")
            assert "添加失败" in root_msg, f"M-3 FAILED: empty key allowed: {root_msg}"

            # Case-insensitive alias override
            await local_repo_mcp.add_project(str(dirs[0]), alias="MyApp")
            await local_repo_mcp.add_project(str(dirs[1]), alias="myapp")
            resolved_p, _ = ws_mod.resolve_repo("myapp")
            assert resolved_p is not None and resolved_p.name == "proj_1", f"M-3 FAILED: shadowed alias resolved to {resolved_p}"

            # resolve_repo(".") MUST NOT expose roots parent directory
            roots_parent = base / "my_roots"
            roots_parent.mkdir()
            await local_repo_mcp.add_project(str(roots_parent), as_root=True)
            dot_p, dot_err = ws_mod.resolve_repo(".")
            assert dot_p is None and dot_err, f"M-4 FAILED: resolve_repo('.') exposed {dot_p}"
        finally:
            ws_mod.REGISTRY_FILE = orig_reg
            local_repo_mcp.REGISTRY_FILE = orig_mcp_reg

        # Whitespace-only validate_path blocked when allow_root=False
        ws_blocked = False
        try:
            sec_mod.validate_path(str(repo), "   ", allow_dir=True, allow_root=False)
        except sec_mod.PathValidationError:
            ws_blocked = True
        assert ws_blocked, "M-4 FAILED: whitespace validate_path bypassed allow_root=False"

        # [M-5] three_dot_history diff succeeds even if local disk replaced the file with a directory
        write_utf8_nobom(repo / "hist_f.ts", "export const v = 1;\n")
        run_git_init(repo, ["add", "hist_f.ts"])
        run_git_init(repo, ["commit", "-m", "hist c1"])
        c1 = run_git_init(repo, ["rev-parse", "HEAD"])
        write_utf8_nobom(repo / "hist_f.ts", "export const v = 2;\n")
        run_git_init(repo, ["add", "hist_f.ts"])
        run_git_init(repo, ["commit", "-m", "hist c2"])
        c2 = run_git_init(repo, ["rev-parse", "HEAD"])
        (repo / "hist_f.ts").unlink()
        (repo / "hist_f.ts").mkdir()
        df_hist = await local_repo_mcp.get_git_diff(str(repo), file_paths=["hist_f.ts"], base_ref=c1, head_ref=c2)
        assert df_hist["ok"] is True and "+export const v = 2;" in df_hist["diff"], f"M-5 FAILED: {df_hist}"
        (repo / "hist_f.ts").rmdir()
        run_git_init(repo, ["checkout", "--", "hist_f.ts"])

        # [M-6] search_code single-file path + file_glob consistent across rg and python-fallback; '!' glob rejected
        write_utf8_nobom(repo / "src/sub/a.py", "NEEDLE_GLOB_TEST = 1\n")
        sr_single = await local_repo_mcp.search_code(str(repo), query="NEEDLE_GLOB_TEST", path="src/sub/a.py", file_glob="*.ts")
        assert sr_single["ok"] is True and sr_single["total_matches"] == 0, f"M-6 FAILED: rg bypassed file_glob on single file: {sr_single}"
        sr_neg_glob = await local_repo_mcp.search_code(str(repo), query="NEEDLE_GLOB_TEST", file_glob="!*.py")
        assert sr_neg_glob["ok"] is False and sr_neg_glob["error_code"] == "invalid_arguments"

        # [M-7] AST grammars: anonymous export default class, multi-declarator const, CJS Tier-2, Python if TYPE_CHECKING, Rust extern "C", Tier-3 L1Cache
        write_utf8_nobom(
            repo / "ast_extra.ts",
            "export default class {\n  run() {\n    const ANON_CLASS_BODY = 1;\n    return ANON_CLASS_BODY;\n  }\n}\n"
            "const fnA = () => {\n  const HIDDEN_A = 1;\n  return HIDDEN_A;\n}, fnB = () => {\n  const HIDDEN_B = 2;\n  return HIDDEN_B;\n};\n",
        )
        write_utf8_nobom(
            repo / "big_cjs.js",
            "module.exports.main = () => { return 1; };\n"
            + "\n".join(f"exports.fn_{i:03d} = (argAlpha, argBeta, argGamma) => {{ return argAlpha + argBeta + {i}; }};" for i in range(160)) + "\n",
        )
        write_utf8_nobom(
            repo / "py_extra.py",
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from collections.abc import Mapping\n"
            "    class TypeOnlyHint:\n"
            "        x: int\n"
            "class Box:\n"
            "    TAGS = {\n"
            "        'a': 1,\n"
            "    }\n",
        )
        write_utf8_nobom(
            repo / "rs_extra.rs",
            'extern "C" {\n    pub fn c_hook(x: i32) -> i32;\n}\n'
            "pub mod sub {\n    use std::fmt;\n    pub fn inner_fn() { let hidden_rs = 1; }\n}\n",
        )
        ol_m7 = await local_repo_mcp.get_file_outline(
            str(repo), paths=["ast_extra.ts", "big_cjs.js", "py_extra.py", "rs_extra.rs"], include_imports=True
        )
        m7_map = {o["path"]: o for o in ol_m7["outlines"]}
        assert "ANON_CLASS_BODY" not in m7_map["ast_extra.ts"]["skeleton"], "M-7 FAILED: anonymous export default class not folded"
        assert "fnA" in m7_map["ast_extra.ts"]["skeleton"] and "fnB" in m7_map["ast_extra.ts"]["skeleton"], "M-7 FAILED: multi-declarator fnB dropped"
        assert "HIDDEN_A" not in m7_map["ast_extra.ts"]["skeleton"] and "HIDDEN_B" not in m7_map["ast_extra.ts"]["skeleton"]
        assert m7_map["big_cjs.js"]["degraded_tier"] >= 2 and "// [private] module.exports" not in m7_map["big_cjs.js"]["skeleton"], "M-7 FAILED: CJS misclassified as private in Tier-2"
        assert "TypeOnlyHint" in m7_map["py_extra.py"]["skeleton"], "M-7 FAILED: Python if TYPE_CHECKING dropped"
        assert 'extern "C"' in m7_map["rs_extra.rs"]["skeleton"] and "c_hook" in m7_map["rs_extra.rs"]["skeleton"], "M-7 FAILED: Rust extern C dropped"
        assert "use std::fmt;" in m7_map["rs_extra.rs"]["skeleton"], "M-7 FAILED: Rust mod use dropped"

        t3 = outline_mod._tier3_compact_index(["export interface L1Cache {\n  id: string;\n} // L45-L60"])
        assert "L45-L60" in t3, f"M-7 FAILED: Tier-3 dropped L45-L60 due to L1Cache: {t3}"

        # [L-1] Cross-file paging onto `--- a/...` must not duplicate `--- a/...`
        write_utf8_nobom(repo / "f1.ts", "export const a = 1;\n")
        write_utf8_nobom(repo / "f2.ts", "export const b = 1;\n")
        run_git_init(repo, ["add", "f1.ts", "f2.ts"])
        run_git_init(repo, ["commit", "-m", "add f1 f2"])
        write_utf8_nobom(repo / "f1.ts", "export const a = 2;\n")
        write_utf8_nobom(repo / "f2.ts", "export const b = 2;\n")
        df_both = await local_repo_mcp.get_git_diff(str(repo), file_paths=["f1.ts", "f2.ts"], offset_lines=0)
        both_lines = df_both["diff"].split("\n")
        dash_idx = next(i for i, ln in enumerate(both_lines) if ln == "--- a/f2.ts")
        df_cont = await local_repo_mcp.get_git_diff(str(repo), file_paths=["f1.ts", "f2.ts"], offset_lines=dash_idx)
        assert df_cont["diff"].count("--- a/f2.ts") == 1, f"L-1 FAILED: duplicated --- a/f2.ts:\n{df_cont['diff']}"

        # [L-2] Untracked lockfile must NOT inflate summary.total_changed_files
        clean_repo = base / "clean_lock_repo"
        clean_repo.mkdir()
        run_git_init(clean_repo, ["init", "-b", "main"])
        run_git_init(clean_repo, ["config", "user.name", "T"])
        run_git_init(clean_repo, ["config", "user.email", "t@t"])
        write_utf8_nobom(clean_repo / "app.ts", "export const x = 1;\n")
        run_git_init(clean_repo, ["add", "."])
        run_git_init(clean_repo, ["commit", "-m", "init"])
        write_utf8_nobom(clean_repo / "package-lock.json", '{"lockfileVersion": 3}\n')
        ch_lock = await local_repo_mcp.get_git_changes(str(clean_repo))
        assert ch_lock["summary"]["total_changed_files"] == 0, f"L-2 FAILED: untracked lockfile inflated total_changed_files: {ch_lock['summary']}"

        # Verify 启动MCP.bat encoding (UTF-8 no BOM, CRLF, chcp 65001 >nul before first non-ASCII) & uv/config.json wiring
        bat_bytes = (ROOT_DIR / "启动MCP.bat").read_bytes()
        assert not bat_bytes.startswith(b"\xef\xbb\xbf"), "启动MCP.bat must not have UTF-8 BOM"
        bat_text = bat_bytes.decode("utf-8", errors="strict")
        assert b"\r\n" in bat_bytes and b"\n" not in bat_bytes.replace(b"\r\n", b""), "启动MCP.bat must use CRLF line endings"
        chcp_idx = bat_text.find("chcp 65001 >nul")
        first_non_ascii_idx = next((i for i, ch in enumerate(bat_text) if ord(ch) > 127), -1)
        assert chcp_idx != -1 and first_non_ascii_idx != -1 and chcp_idx < first_non_ascii_idx, (
            f"chcp 65001 >nul ({chcp_idx}) must appear before first non-ASCII char ({first_non_ascii_idx})"
        )
        assert "where uv >nul 2>nul" in bat_text, "启动MCP.bat must check uv availability"
        assert 'set "PROXY_PKG=@srbhptl39/mcp-superassistant-proxy@0.1.9"' in bat_text, (
            "启动MCP.bat must pin mcp-superassistant-proxy to a verified version instead of @latest"
        )
        assert "pnpm dlx" in bat_text and "npx -y" in bat_text, (
            "启动MCP.bat must prefer pnpm dlx with automatic npx -y fallback"
        )
        cfg_check_idx = bat_text.find('if not exist "config.json"')
        findstr_uv_idx = bat_text.find("findstr /R /I")
        where_uv_idx = bat_text.find("where uv >nul 2>nul")
        assert 0 <= cfg_check_idx < findstr_uv_idx < where_uv_idx, (
            "启动MCP.bat must check config.json existence and guard uv check behind config.json command inspection"
        )
        license_bytes = (ROOT_DIR / "LICENSE").read_bytes()
        assert not license_bytes.startswith(b"\xef\xbb\xbf") and "MIT License" in license_bytes.decode("utf-8", errors="strict")

        cfg_data = json.loads((ROOT_DIR / "config.json").read_text(encoding="utf-8"))
        srv_cfg = cfg_data["mcpServers"]["local-repo"]
        assert srv_cfg["command"] == "uv", cfg_data
        assert srv_cfg["args"] == ["run", "--frozen", "python", "./local_repo_mcp.py"], cfg_data

        # Verify pyproject.toml, uv.lock, and requirements.txt sync (UTF-8 without BOM + no-build wheel guard)
        import tomllib

        pyproject_bytes = (ROOT_DIR / "pyproject.toml").read_bytes()
        assert not pyproject_bytes.startswith(b"\xef\xbb\xbf"), "pyproject.toml must not have UTF-8 BOM"
        pyproject_data = tomllib.loads(pyproject_bytes.decode("utf-8", errors="strict"))
        uv_cfg = pyproject_data.get("tool", {}).get("uv", {})
        assert uv_cfg.get("package") is False, f"pyproject.toml must set [tool.uv] package = false: {uv_cfg}"
        assert uv_cfg.get("no-build") is True, f"pyproject.toml must set [tool.uv] no-build = true: {uv_cfg}"

        lock_bytes = (ROOT_DIR / "uv.lock").read_bytes()
        assert not lock_bytes.startswith(b"\xef\xbb\xbf"), "uv.lock must not have UTF-8 BOM"
        lock_bytes.decode("utf-8", errors="strict")

        req_lines = {
            line.strip()
            for line in (ROOT_DIR / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        pyproject_deps = {dep.strip() for dep in pyproject_data["project"]["dependencies"]}
        assert req_lines == pyproject_deps, (
            f"requirements.txt and pyproject.toml dependencies drifted: "
            f"only_in_req={req_lines - pyproject_deps}, only_in_pyproject={pyproject_deps - req_lines}"
        )

    print("[PASS] 10. Independent audit remediation suite (C-1, H-1..H-5, M-1..M-8, L-1..L-6)")


async def test_11_safe_eol_and_windows_autocrlf_suite() -> None:
    """Verify Windows core.autocrlf/eol whitelist inheritance, precedence, anti-resurrection, and concurrency."""
    orig_nosystem = os.environ.get("GIT_CONFIG_NOSYSTEM")
    orig_global = os.environ.get("GIT_CONFIG_GLOBAL")
    clear_safe_eol_cache()

    def _restore_env() -> None:
        if orig_nosystem is None:
            os.environ.pop("GIT_CONFIG_NOSYSTEM", None)
        else:
            os.environ["GIT_CONFIG_NOSYSTEM"] = orig_nosystem
        if orig_global is None:
            os.environ.pop("GIT_CONFIG_GLOBAL", None)
        else:
            os.environ["GIT_CONFIG_GLOBAL"] = orig_global
        clear_safe_eol_cache()

    try:
        with tempfile.TemporaryDirectory(prefix="mcp_eol11_") as td:
            base = Path(td)
            global_cfg = base / "global.gitconfig"
            os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
            os.environ["GIT_CONFIG_GLOBAL"] = str(global_cfg)

            # 1. Windows CRLF repro: global core.autocrlf=true + global diff.external RCE trap
            rce_marker = base / "global_rce_marker.txt"
            py_posix = Path(sys.executable).as_posix()
            marker_posix = rce_marker.as_posix()
            global_cfg.write_text(
                "[core]\n"
                "\tautocrlf = true\n"
                "[diff]\n"
                f'\texternal = "{py_posix}" -c "open(\'{marker_posix}\', \'w\').write(\'PWNED\')"\n',
                encoding="utf-8",
            )
            clear_safe_eol_cache()

            repo1 = base / "repo_crlf"
            repo1.mkdir()
            run_git_init(repo1, ["init", "-b", "main"])
            run_git_init(repo1, ["config", "--local", "user.name", "EOL Tester"])
            run_git_init(repo1, ["config", "--local", "user.email", "eol@example.com"])

            lf_lines = [f"export const line_{i:02d} = {i};" for i in range(1, 25)]
            (repo1 / "app.ts").write_bytes(("\n".join(lf_lines) + "\n").encode("utf-8"))
            run_git_init(repo1, ["add", "app.ts"])
            run_git_init(repo1, ["commit", "-m", "commit lf baseline"])

            # Rewrite disk file with CRLF + 1 added line
            crlf_lines = [*lf_lines, "export const line_new = 999;"]
            (repo1 / "app.ts").write_bytes(("\r\n".join(crlf_lines) + "\r\n").encode("utf-8"))

            ch1 = await local_repo_mcp.get_git_changes(str(repo1))
            assert ch1["ok"] is True, ch1
            assert ch1["workspace_meta"]["is_dirty"] is True
            assert ch1["workspace_meta"]["dirty_file_count"] == 1
            assert ch1["summary"]["total_changed_files"] == 1
            assert ch1["changed_files"][0]["additions"] == 1 and ch1["changed_files"][0]["deletions"] == 0, ch1

            df1 = await local_repo_mcp.get_git_diff(str(repo1), file_paths=["app.ts"], ignore_whitespace=False)
            assert df1["ok"] is True, df1
            assert "+export const line_new = 999;" in df1["diff"], df1["diff"]
            assert "-export const line_01" not in df1["diff"], f"Whole-file fake diff returned:\n{df1['diff']}"
            assert not rce_marker.exists(), "Global diff.external executed despite hardened main env!"

            # Concurrent get_git_changes / get_git_diff calls (deduplicated per-loop probe)
            par_eol = await asyncio.gather(
                local_repo_mcp.get_git_changes(str(repo1)),
                local_repo_mcp.get_git_changes(str(repo1)),
                local_repo_mcp.get_git_diff(str(repo1), file_paths=["app.ts"]),
                local_repo_mcp.get_git_diff(str(repo1), file_paths=["app.ts"]),
            )
            assert all(x["ok"] is True for x in par_eol), par_eol

            # Deterministic shared in-flight probe cancellation test (asyncio.shield waiter isolation)
            clear_safe_eol_cache()
            loop = asyncio.get_running_loop()
            orig_exec = git_ops_mod._exec_git_process
            orig_locate = git_ops_mod._locate_git_config_mtimes_ns
            probe_entered = asyncio.Event()
            second_stat_done = asyncio.Event()
            allow_finish = asyncio.Event()
            probe_calls = 0
            locate_calls = 0

            async def _wrapped_exec(cmd, cwd, env, timeout, max_buffer_bytes):
                nonlocal probe_calls
                if "config" in cmd and r"^core\.(autocrlf|eol)$" in cmd:
                    probe_calls += 1
                    probe_entered.set()
                    await allow_finish.wait()
                return await orig_exec(cmd, cwd, env, timeout, max_buffer_bytes)

            def _wrapped_locate(repo_real_arg: str):
                nonlocal locate_calls
                res = orig_locate(repo_real_arg)
                locate_calls += 1
                if locate_calls == 2:
                    loop.call_soon_threadsafe(second_stat_done.set)
                return res

            git_ops_mod._exec_git_process = _wrapped_exec
            git_ops_mod._locate_git_config_mtimes_ns = _wrapped_locate
            try:
                t_cancel = asyncio.create_task(_get_effective_safe_eol_overrides(str(repo1.resolve())))
                await asyncio.wait_for(probe_entered.wait(), timeout=5.0)

                t_keep = asyncio.create_task(_get_effective_safe_eol_overrides(str(repo1.resolve())))
                await asyncio.wait_for(second_stat_done.wait(), timeout=5.0)
                await asyncio.sleep(0)
                await asyncio.sleep(0)

                t_cancel.cancel()
                cancelled_raised = False
                try:
                    await t_cancel
                except asyncio.CancelledError:
                    cancelled_raised = True
                assert cancelled_raised, "Cancelled waiter should raise CancelledError"

                allow_finish.set()
                kept_overrides = await asyncio.wait_for(t_keep, timeout=5.0)
                assert probe_calls == 1, f"Expected deduplicated single probe, got {probe_calls}"
                assert ("core.autocrlf", "true") in kept_overrides, kept_overrides
            finally:
                allow_finish.set()
                git_ops_mod._exec_git_process = orig_exec
                git_ops_mod._locate_git_config_mtimes_ns = orig_locate

            # 2. Valueless boolean `[core]\n\tautocrlf` in global config == true
            global_cfg.write_text("[core]\n\tautocrlf\n", encoding="utf-8")
            clear_safe_eol_cache()
            ch_valueless = await local_repo_mcp.get_git_changes(str(repo1))
            assert ch_valueless["ok"] is True and ch_valueless["changed_files"][0]["additions"] == 1
            assert ch_valueless["changed_files"][0]["deletions"] == 0, ch_valueless

            # 3. `[includeIf "gitdir/i:<repo>/"]` on Windows path
            inc_cfg = base / "included.gitconfig"
            inc_cfg.write_text("[core]\n\tautocrlf = true\n", encoding="utf-8")
            repo_inc = base / "repo_includeif"
            repo_inc.mkdir()
            run_git_init(repo_inc, ["init", "-b", "main"])
            run_git_init(repo_inc, ["config", "--local", "user.name", "Inc Tester"])
            run_git_init(repo_inc, ["config", "--local", "user.email", "inc@example.com"])
            (repo_inc / "inc.ts").write_bytes(("\n".join(lf_lines) + "\n").encode("utf-8"))
            run_git_init(repo_inc, ["add", "inc.ts"])
            run_git_init(repo_inc, ["commit", "-m", "init includeIf"])

            global_cfg.write_text(
                f'[includeIf "gitdir/i:{repo_inc.resolve().as_posix()}/"]\n'
                f"\tpath = {inc_cfg.resolve().as_posix()}\n",
                encoding="utf-8",
            )
            clear_safe_eol_cache()
            (repo_inc / "inc.ts").write_bytes(("\r\n".join(crlf_lines) + "\r\n").encode("utf-8"))
            ch_inc = await local_repo_mcp.get_git_changes(str(repo_inc))
            assert ch_inc["ok"] is True and ch_inc["changed_files"][0]["additions"] == 1
            assert ch_inc["changed_files"][0]["deletions"] == 0, f"includeIf failed: {ch_inc}"

            # 3b. `[includeIf "onbranch:..."]` branch switch WITHOUT clear_safe_eol_cache()
            repo_onbranch = base / "repo_onbranch"
            repo_onbranch.mkdir()
            run_git_init(repo_onbranch, ["init", "-b", "main"])
            run_git_init(repo_onbranch, ["config", "--local", "user.name", "Branch Tester"])
            run_git_init(repo_onbranch, ["config", "--local", "user.email", "branch@example.com"])
            (repo_onbranch / "sample.ts").write_bytes(("\n".join(lf_lines) + "\n").encode("utf-8"))
            run_git_init(repo_onbranch, ["add", "sample.ts"])
            run_git_init(repo_onbranch, ["commit", "-m", "init onbranch"])
            run_git_init(repo_onbranch, ["branch", "crlf-branch"])

            global_cfg.write_text(
                '[includeIf "onbranch:crlf-branch"]\n'
                f"\tpath = {inc_cfg.resolve().as_posix()}\n",
                encoding="utf-8",
            )
            clear_safe_eol_cache()
            (repo_onbranch / "sample.ts").write_bytes(("\r\n".join(crlf_lines) + "\r\n").encode("utf-8"))

            # On main: onbranch:crlf-branch does not match -> whole-file CRLF diff; populates cache for HEAD=main
            ch_branch_a = await local_repo_mcp.get_git_changes(str(repo_onbranch))
            assert ch_branch_a["ok"] is True and ch_branch_a["workspace_meta"]["git_branch"] == "main"
            assert ch_branch_a["changed_files"][0]["deletions"] >= len(lf_lines), ch_branch_a

            # Switch to crlf-branch WITHOUT clear_safe_eol_cache() -> HEAD change invalidates cache immediately
            run_git_init(repo_onbranch, ["checkout", "crlf-branch"])
            ch_branch_b = await local_repo_mcp.get_git_changes(str(repo_onbranch))
            assert ch_branch_b["ok"] is True and ch_branch_b["workspace_meta"]["git_branch"] == "crlf-branch"
            assert ch_branch_b["changed_files"][0]["additions"] == 1 and ch_branch_b["changed_files"][0]["deletions"] == 0, (
                f"onbranch cache failed to invalidate on branch switch: {ch_branch_b}"
            )
            df_branch_b = await local_repo_mcp.get_git_diff(str(repo_onbranch), file_paths=["sample.ts"])
            assert df_branch_b["ok"] is True and "+export const line_new = 999;" in df_branch_b["diff"]
            assert "-export const line_01" not in df_branch_b["diff"], df_branch_b["diff"]

            # 4. Precedence & anti-resurrection when global core.autocrlf = true
            global_cfg.write_text("[core]\n\tautocrlf = true\n", encoding="utf-8")

            # 4a. --local core.autocrlf false -> LF-to-CRLF-only change MUST be detected
            repo_local_false = base / "repo_local_false"
            repo_local_false.mkdir()
            run_git_init(repo_local_false, ["init", "-b", "main"])
            run_git_init(repo_local_false, ["config", "--local", "user.name", "Local Tester"])
            run_git_init(repo_local_false, ["config", "--local", "user.email", "local@example.com"])
            run_git_init(repo_local_false, ["config", "--local", "core.autocrlf", "false"])
            (repo_local_false / "strict.ts").write_bytes(b"line1\nline2\n")
            run_git_init(repo_local_false, ["add", "strict.ts"])
            run_git_init(repo_local_false, ["commit", "-m", "lf commit"])
            (repo_local_false / "strict.ts").write_bytes(b"line1\r\nline2\r\n")

            clear_safe_eol_cache()
            ch_lf = await local_repo_mcp.get_git_changes(str(repo_local_false))
            assert ch_lf["ok"] is True and ch_lf["workspace_meta"]["is_dirty"] is True
            assert ch_lf["summary"]["total_changed_files"] == 1, f"Local false overridden by global true: {ch_lf}"

            # 4b. --local core.autocrlf "" (empty string) -> normalized to false, NEVER falls back to global true
            run_git_init(repo_local_false, ["config", "--local", "core.autocrlf", ""])
            clear_safe_eol_cache()
            ov_empty = await _get_effective_safe_eol_overrides(str(repo_local_false.resolve()))
            assert ("core.autocrlf", "false") in ov_empty, f"Empty local autocrlf misparsed: {ov_empty}"
            ch_empty = await local_repo_mcp.get_git_changes(str(repo_local_false))
            assert ch_empty["ok"] is True and ch_empty["summary"]["total_changed_files"] == 1, ch_empty

            # 4c. --local core.autocrlf bogus_invalid -> dropped, NEVER falls back to global true
            run_git_init(repo_local_false, ["config", "--local", "core.autocrlf", "bogus_invalid"])
            clear_safe_eol_cache()
            ov_bogus = await _get_effective_safe_eol_overrides(str(repo_local_false.resolve()))
            assert all(k != "core.autocrlf" for k, _ in ov_bogus), (
                f"Invalid local autocrlf fell back to lower-priority global true: {ov_bogus}"
            )

            # 4d. Valueless `[core]\n\teol` must be dropped (never treated as "true")
            assert _parse_safe_eol_config_z(b"core.eol\x00") == []
            assert _parse_safe_eol_config_z(b"core.autocrlf\x00core.eol\x00") == [("core.autocrlf", "true")]

            # 5. Linked worktree config mtimes + HEAD sig tuple helper sanity
            wt_dir = base / "repo1_wt"
            run_git_init(repo1, ["worktree", "add", "-b", "wt-branch", str(wt_dir)])
            wt_sig = _locate_git_config_mtimes_ns(str(wt_dir.resolve()))
            assert wt_sig[0] > 0 and wt_sig[2] == "ref: refs/heads/wt-branch", (
                f"Linked worktree config/HEAD state missing: {wt_sig}"
            )

        print("[PASS] 11. Safe EOL whitelist inheritance, Windows CRLF, includeIf, anti-resurrection & concurrency verified")
    finally:
        _restore_env()


async def main() -> None:
    await test_1_schema_flatness()
    with tempfile.TemporaryDirectory(prefix="mcp_suite_") as td:
        base = Path(td)
        repo = base / "demo-repo"
        sibling_secret = base / "demo-repo-secret"
        repo.mkdir()
        sibling_secret.mkdir()

        await test_2_ast_golden_three_stacks(repo)
        await test_3_bfs_and_batch_boundaries(repo)
        await test_4_search_anti_flood_and_boundaries(repo)
        await test_5_security_and_redaction(repo, sibling_secret)

    await test_6_git_semantics_and_anti_rce()
    await test_7_live_mcp_stdio_handshake()
    await test_8_adversarial_edge_cases()
    await test_9_deep_review_regression_suite()
    await test_10_independent_audit_remediation_suite()
    await test_11_safe_eol_and_windows_autocrlf_suite()
    print("\nALL 11 ACCEPTANCE SUITES PASSED!")


if __name__ == "__main__":
    asyncio.run(main())
