"""Tree-sitter contract-preserving AST skeleton extractor with tiered degradation and LRU cache."""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .security import (
    REDACTED_PLACEHOLDER,
    FileReadError,
    PathValidationError,
    clamp_max_answer_chars,
    count_redacted_placeholders,
    is_sensitive_file,
    mask_pem_preserving_lines,
    read_text_file_safe,
    redact_secrets,
    validate_path,
)

SINGLE_FILE_SKELETON_CHAR_LIMIT = 6000
MAX_GIANT_CONST_LINES = 30
MAX_STRUCT_OR_TYPE_LINES = 60
CACHE_MAX_SIZE = 100
CACHE_TTL_SEC = 300.0

EXT_TO_LANG: dict[str, str] = {
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".py": "python",
    ".rs": "rust",
}

_LANG_LOCK = threading.Lock()
_LANGUAGE_CACHE: dict[str, Any] = {}
_CACHE_LOCK = threading.Lock()


@dataclass(frozen=True)
class _CacheEntry:
    expires_at: float
    parser_engine: str
    language: str
    skeleton: str
    total_lines: int
    degraded_tier: int
    redacted_secrets_count: int


_OUTLINE_CACHE: OrderedDict[tuple[str, int, int, bool], _CacheEntry] = OrderedDict()


def _get_tree_sitter_language(lang_name: str) -> Any | None:
    """Load and cache precompiled Tree-sitter Language object (zero local compilation)."""
    with _LANG_LOCK:
        if lang_name in _LANGUAGE_CACHE:
            return _LANGUAGE_CACHE[lang_name]

    try:
        from tree_sitter import Language

        lang_obj: Any | None = None
        if lang_name == "typescript":
            import tree_sitter_typescript
            lang_obj = Language(tree_sitter_typescript.language_typescript())
        elif lang_name == "tsx":
            import tree_sitter_typescript
            lang_obj = Language(tree_sitter_typescript.language_tsx())
        elif lang_name == "javascript":
            import tree_sitter_javascript
            lang_obj = Language(tree_sitter_javascript.language())
        elif lang_name == "python":
            import tree_sitter_python
            lang_obj = Language(tree_sitter_python.language())
        elif lang_name == "rust":
            import tree_sitter_rust
            lang_obj = Language(tree_sitter_rust.language())
    except Exception:
        # Do not permanently cache transient load failures as None
        return None

    if lang_obj is not None:
        with _LANG_LOCK:
            _LANGUAGE_CACHE[lang_name] = lang_obj
    return lang_obj


def _node_text(src_bytes: bytes, node: Any) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _line_tag(start_row: int, end_row: int) -> str:
    s = start_row + 1
    e = end_row + 1
    return f"L{s}" if s == e else f"L{s}-L{e}"


def _fold_multiline_block(text: str, start_row: int, end_row: int, max_lines: int, comment_prefix: str = "//") -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    head_n = max(6, max_lines // 2)
    tail_n = max(3, min(6, max_lines - head_n - 1))
    middle = lines[head_n : len(lines) - tail_n]
    omitted = len(middle)
    fold_start = start_row + 1 + head_n
    fold_end = end_row + 1 - tail_n
    redacted_note = f" {REDACTED_PLACEHOLDER}" if any(REDACTED_PLACEHOLDER in m for m in middle) else ""
    return "\n".join([
        *lines[:head_n],
        f"  {comment_prefix} ... folded {omitted} lines (L{fold_start}-L{fold_end}){redacted_note}",
        *lines[-tail_n:],
    ])


def _indent_lines(text: str, prefix: str) -> str:
    return "\n".join((prefix + ln) if ln else "" for ln in text.splitlines())


def _dedent_continuation_lines(text: str, base_col: int) -> str:
    """Strip up to `base_col` leading spaces from lines 2+ of a node slice taken mid-line."""
    if base_col <= 0 or "\n" not in text:
        return text
    raw_lines = text.splitlines()
    out = [raw_lines[0]]
    for ln in raw_lines[1:]:
        strip_n = 0
        while strip_n < base_col and strip_n < len(ln) and ln[strip_n] == " ":
            strip_n += 1
        out.append(ln[strip_n:])
    return "\n".join(out)


# ---------------------------------------------------------------------------
# TypeScript / TSX / JavaScript AST Skeleton Walker
# ---------------------------------------------------------------------------

def _ts_find_wrapped_function(value_node: Any) -> Any | None:
    """Detect direct arrow/function expressions OR HOC-wrapped ones (React.memo/forwardRef/etc.)."""
    if value_node is None:
        return None
    if value_node.type in ("arrow_function", "function_expression", "generator_function"):
        return value_node
    if value_node.type == "parenthesized_expression":
        for child in value_node.named_children:
            found = _ts_find_wrapped_function(child)
            if found is not None:
                return found
    if value_node.type == "as_expression" or value_node.type == "satisfies_expression":
        for child in value_node.named_children:
            found = _ts_find_wrapped_function(child)
            if found is not None:
                return found
    if value_node.type == "call_expression":
        args = value_node.child_by_field_name("arguments")
        if args is not None:
            for arg in args.named_children:
                found = _ts_find_wrapped_function(arg)
                if found is not None:
                    return found
    return None


def _ts_format_function_header(src_bytes: bytes, full_start_byte: int, fn_node: Any, start_row: int, end_row: int) -> str:
    body = fn_node.child_by_field_name("body")
    if body is not None:
        header = src_bytes[full_start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
        return f"{header} {{ ... }} // {_line_tag(start_row, end_row)}"
    text = src_bytes[full_start_byte : fn_node.end_byte].decode("utf-8", errors="replace").rstrip()
    return f"{text} // {_line_tag(start_row, end_row)}"


def _ts_format_class(src_bytes: bytes, node: Any, outer_start_byte: int, outer_start_row: int, *, public_only: bool) -> str:
    body = node.child_by_field_name("body")
    if body is None:
        return f"{src_bytes[outer_start_byte : node.end_byte].decode('utf-8', errors='replace').rstrip()} // {_line_tag(outer_start_row, node.end_point[0])}"

    header = src_bytes[outer_start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
    out_lines = [f"{header} {{ // {_line_tag(outer_start_row, node.end_point[0])}"]

    folded_private_start: int | None = None
    folded_private_end: int | None = None
    folded_private_count = 0

    def _flush_private() -> None:
        nonlocal folded_private_start, folded_private_end, folded_private_count
        if folded_private_count > 0 and folded_private_start is not None and folded_private_end is not None:
            out_lines.append(
                f"  // ... folded {folded_private_count} private member(s) ({_line_tag(folded_private_start, folded_private_end)})"
            )
        folded_private_start = None
        folded_private_end = None
        folded_private_count = 0

    pending_decorators: list[Any] = []
    for child in body.named_children:
        ctype = child.type
        if ctype == "decorator":
            pending_decorators.append(child)
            continue
        if ctype == "comment":
            continue

        mem_start_byte = pending_decorators[0].start_byte if pending_decorators else child.start_byte
        mem_start_row = pending_decorators[0].start_point[0] if pending_decorators else child.start_point[0]
        pending_decorators = []

        raw_member = src_bytes[mem_start_byte : child.end_byte].decode("utf-8", errors="replace").strip()
        is_private = (
            raw_member.startswith("private ")
            or raw_member.startswith("#")
            or bool(re.match(r"^(?:static\s+)?(?:readonly\s+)?(?:async\s+)?_", raw_member))
        )
        if public_only and is_private:
            if folded_private_start is None:
                folded_private_start = mem_start_row
            folded_private_end = child.end_point[0]
            folded_private_count += 1
            continue

        _flush_private()

        if ctype in ("method_definition", "method_signature", "abstract_method_signature"):
            mbody = child.child_by_field_name("body")
            if mbody is not None:
                sig = src_bytes[mem_start_byte : mbody.start_byte].decode("utf-8", errors="replace").rstrip()
                out_lines.append(_indent_lines(f"{sig} {{ ... }} // {_line_tag(mem_start_row, child.end_point[0])}", "  "))
            else:
                sig = src_bytes[mem_start_byte : child.end_byte].decode("utf-8", errors="replace").rstrip()
                out_lines.append(_indent_lines(f"{sig} // {_line_tag(mem_start_row, child.end_point[0])}", "  "))
        elif ctype in ("public_field_definition", "property_signature", "field_definition", "index_signature"):
            val = child.child_by_field_name("value")
            wrapped_fn = _ts_find_wrapped_function(val)
            if wrapped_fn is not None:
                sig = _ts_format_function_header(src_bytes, mem_start_byte, wrapped_fn, mem_start_row, child.end_point[0])
                out_lines.append(_indent_lines(sig, "  "))
            else:
                txt = src_bytes[mem_start_byte : child.end_byte].decode("utf-8", errors="replace").rstrip()
                txt = _fold_multiline_block(txt, mem_start_row, child.end_point[0], 10, "//")
                out_lines.append(_indent_lines(f"{txt} // {_line_tag(mem_start_row, child.end_point[0])}", "  "))
        else:
            first_line = raw_member.splitlines()[0] if raw_member else ctype
            out_lines.append(f"  {first_line} // {_line_tag(mem_start_row, child.end_point[0])}")

    _flush_private()
    out_lines.append("}")
    return "\n".join(out_lines)


def _ts_format_lexical(
    src_bytes: bytes,
    node: Any,
    outer_start_byte: int,
    outer_start_row: int,
    *,
    is_exported: bool,
    public_only: bool,
) -> str:
    declarators = [c for c in node.named_children if c.type == "variable_declarator"]
    if len(declarators) == 1:
        decl = declarators[0]
        val = decl.child_by_field_name("value")
        wrapped_fn = _ts_find_wrapped_function(val)
        if wrapped_fn is not None:
            return _ts_format_function_header(src_bytes, outer_start_byte, wrapped_fn, outer_start_row, node.end_point[0])

    full_text = src_bytes[outer_start_byte : node.end_byte].decode("utf-8", errors="replace").rstrip()
    tag = _line_tag(outer_start_row, node.end_point[0])

    if public_only:
        first_line = full_text.splitlines()[0]
        if len(full_text.splitlines()) > 1:
            return f"{first_line} ... // folded constant ({tag})"
        return f"{first_line} // {tag}"

    # Multi-declarator statement: format every declarator so no sibling function/const is dropped
    if len(declarators) > 1 and any(_ts_find_wrapped_function(d.child_by_field_name("value")) is not None for d in declarators):
        kw_prefix = src_bytes[outer_start_byte : declarators[0].start_byte].decode("utf-8", errors="replace").strip()
        parts: list[str] = []
        for decl in declarators:
            val = decl.child_by_field_name("value")
            wrapped_fn = _ts_find_wrapped_function(val)
            d_tag = _line_tag(decl.start_point[0], decl.end_point[0])
            if wrapped_fn is not None:
                sig = _ts_format_function_header(src_bytes, decl.start_byte, wrapped_fn, decl.start_point[0], decl.end_point[0])
                parts.append(f"{kw_prefix} {sig}")
            else:
                d_txt = _node_text(src_bytes, decl).rstrip()
                d_txt = _fold_multiline_block(d_txt, decl.start_point[0], decl.end_point[0], 10, "//")
                parts.append(f"{kw_prefix} {d_txt} // {d_tag}")
        return "\n".join(parts)

    max_lines = MAX_GIANT_CONST_LINES if is_exported else 12
    folded = _fold_multiline_block(full_text, outer_start_row, node.end_point[0], max_lines, "//")
    return f"{folded} // {tag}"


def _ts_format_namespace(
    src_bytes: bytes,
    node: Any,
    outer_start_byte: int,
    outer_start_row: int,
    *,
    include_imports: bool,
    public_only: bool,
) -> str:
    body = node.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        txt = src_bytes[outer_start_byte : node.end_byte].decode("utf-8", errors="replace").rstrip()
        txt = _fold_multiline_block(txt, outer_start_row, node.end_point[0], MAX_GIANT_CONST_LINES, "//")
        return f"{txt} // {_line_tag(outer_start_row, node.end_point[0])}"

    header = src_bytes[outer_start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
    inner_blocks = _extract_ts_skeleton(src_bytes, body, include_imports=include_imports, public_only=public_only)
    out = [f"{header} {{ // {_line_tag(outer_start_row, node.end_point[0])}"]
    for blk in inner_blocks:
        out.append(_indent_lines(blk, "  "))
    out.append("}")
    return "\n".join(out)


def _ts_format_commonjs_export(
    src_bytes: bytes,
    expr_stmt: Any,
    *,
    public_only: bool,
) -> str | None:
    """Handle CommonJS `module.exports = ...` and `exports.foo = ...` with function body folding."""
    if not expr_stmt.named_children:
        return None
    assign = expr_stmt.named_children[0]
    if assign.type != "assignment_expression":
        return None
    left = assign.child_by_field_name("left")
    right = assign.child_by_field_name("right")
    if left is None or right is None:
        return None
    left_txt = _node_text(src_bytes, left).strip()
    if not (left_txt == "module.exports" or left_txt.startswith("module.exports.") or left_txt.startswith("exports.")):
        return None

    start_row = expr_stmt.start_point[0]
    end_row = expr_stmt.end_point[0]
    tag = _line_tag(start_row, end_row)
    wrapped_fn = _ts_find_wrapped_function(right)
    if wrapped_fn is not None:
        return _ts_format_function_header(src_bytes, expr_stmt.start_byte, wrapped_fn, start_row, end_row)

    full_txt = _node_text(src_bytes, expr_stmt).rstrip()
    if public_only and len(full_txt.splitlines()) > 1:
        return f"{full_txt.splitlines()[0]} ... // folded export ({tag})"
    folded = _fold_multiline_block(full_txt, start_row, end_row, MAX_GIANT_CONST_LINES, "//")
    return f"{folded} // {tag}"


def _extract_ts_skeleton(src_bytes: bytes, root: Any, *, include_imports: bool, public_only: bool) -> list[str]:
    blocks: list[str] = []
    pending_decorators: list[Any] = []
    hidden_imports = 0

    for child in root.named_children:
        ctype = child.type
        if ctype == "comment":
            continue
        if ctype == "decorator":
            pending_decorators.append(child)
            continue

        outer_start_byte = pending_decorators[0].start_byte if pending_decorators else child.start_byte
        outer_start_row = pending_decorators[0].start_point[0] if pending_decorators else child.start_point[0]
        pending_decorators = []

        if ctype == "import_statement":
            if include_imports:
                txt = _node_text(src_bytes, child).strip()
                blocks.append(f"{txt} // {_line_tag(child.start_point[0], child.end_point[0])}")
            else:
                hidden_imports += 1
            continue

        is_exported = False
        target = child
        if ctype == "export_statement":
            is_exported = True
            decl = child.child_by_field_name("declaration")
            if decl is None:
                # Re-export (`export { a, b } from ...`), `export default class { ... }`, or `export default expr`
                value_node = child.child_by_field_name("value")
                if value_node is not None and value_node.type in ("class", "class_declaration", "abstract_class_declaration"):
                    blocks.append(_ts_format_class(src_bytes, value_node, outer_start_byte, outer_start_row, public_only=public_only))
                else:
                    wrapped_fn = _ts_find_wrapped_function(value_node)
                    if wrapped_fn is not None:
                        blocks.append(_ts_format_function_header(src_bytes, outer_start_byte, wrapped_fn, outer_start_row, child.end_point[0]))
                    else:
                        txt = src_bytes[outer_start_byte : child.end_byte].decode("utf-8", errors="replace").strip()
                        txt = _fold_multiline_block(txt, outer_start_row, child.end_point[0], MAX_GIANT_CONST_LINES, "//")
                        blocks.append(f"{txt} // {_line_tag(outer_start_row, child.end_point[0])}")
                continue
            target = decl

        # Treat CommonJS `module.exports` / `exports.*` as public exports BEFORE public_only filtering
        if target.type == "expression_statement" and not is_exported:
            cjs = _ts_format_commonjs_export(src_bytes, target, public_only=public_only)
            if cjs is not None:
                blocks.append(cjs)
            continue

        if public_only and not is_exported:
            # Keep only a 1-line marker for unexported top-level symbols in Tier 2
            first_line = src_bytes[outer_start_byte : child.end_byte].decode("utf-8", errors="replace").strip().splitlines()[0]
            blocks.append(f"// [private] {first_line[:100]} ({_line_tag(outer_start_row, child.end_point[0])})")
            continue

        ttype = target.type
        if ttype in ("interface_declaration", "type_alias_declaration", "enum_declaration"):
            txt = src_bytes[outer_start_byte : child.end_byte].decode("utf-8", errors="replace").rstrip()
            txt = _fold_multiline_block(txt, outer_start_row, child.end_point[0], MAX_STRUCT_OR_TYPE_LINES, "//")
            blocks.append(f"{txt} // {_line_tag(outer_start_row, child.end_point[0])}")
        elif ttype in ("class_declaration", "abstract_class_declaration"):
            blocks.append(_ts_format_class(src_bytes, target, outer_start_byte, outer_start_row, public_only=public_only))
        elif ttype in ("function_declaration", "generator_function_declaration", "function_signature"):
            blocks.append(_ts_format_function_header(src_bytes, outer_start_byte, target, outer_start_row, child.end_point[0]))
        elif ttype in ("lexical_declaration", "variable_declaration"):
            blocks.append(
                _ts_format_lexical(
                    src_bytes,
                    target,
                    outer_start_byte,
                    outer_start_row,
                    is_exported=is_exported,
                    public_only=public_only,
                )
            )
        elif ttype in ("module", "internal_module"):
            blocks.append(
                _ts_format_namespace(
                    src_bytes,
                    target,
                    outer_start_byte,
                    outer_start_row,
                    include_imports=include_imports,
                    public_only=public_only,
                )
            )
        elif ttype == "ambient_declaration":
            txt = src_bytes[outer_start_byte : child.end_byte].decode("utf-8", errors="replace").rstrip()
            txt = _fold_multiline_block(txt, outer_start_row, child.end_point[0], MAX_GIANT_CONST_LINES, "//")
            blocks.append(f"{txt} // {_line_tag(outer_start_row, child.end_point[0])}")

    if not include_imports and hidden_imports > 0:
        blocks.insert(0, f"// [{hidden_imports} import statement(s) omitted]")
    return blocks


# ---------------------------------------------------------------------------
# Python AST Skeleton Walker
# ---------------------------------------------------------------------------

def _py_format_function(
    src_bytes: bytes,
    fn_node: Any,
    decorators: list[Any],
    indent: str = "",
) -> str:
    start_row = decorators[0].start_point[0] if decorators else fn_node.start_point[0]
    end_row = fn_node.end_point[0]
    tag = _line_tag(start_row, end_row)

    lines: list[str] = []
    for dec in decorators:
        dec_txt = _dedent_continuation_lines(_node_text(src_bytes, dec).rstrip(), dec.start_point[1])
        lines.append(_indent_lines(dec_txt, indent))

    body = fn_node.child_by_field_name("body")
    if body is not None:
        header = src_bytes[fn_node.start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
    else:
        header = _node_text(src_bytes, fn_node).rstrip()
    header = _dedent_continuation_lines(header, fn_node.start_point[1])

    lines.append(_indent_lines(f"{header}  # {tag}", indent))
    lines.append(f"{indent}    ...  # body {_line_tag(body.start_point[0], body.end_point[0])}" if body else f"{indent}    ...")
    return "\n".join(lines)


def _py_format_class(
    src_bytes: bytes,
    cls_node: Any,
    decorators: list[Any],
    *,
    indent: str = "",
    public_only: bool = False,
) -> str:
    start_row = decorators[0].start_point[0] if decorators else cls_node.start_point[0]
    end_row = cls_node.end_point[0]
    tag = _line_tag(start_row, end_row)

    lines: list[str] = []
    for dec in decorators:
        dec_txt = _dedent_continuation_lines(_node_text(src_bytes, dec).rstrip(), dec.start_point[1])
        lines.append(_indent_lines(dec_txt, indent))

    body = cls_node.child_by_field_name("body")
    if body is None:
        cls_txt = _dedent_continuation_lines(_node_text(src_bytes, cls_node).rstrip(), cls_node.start_point[1])
        lines.append(_indent_lines(f"{cls_txt}  # {tag}", indent))
        return "\n".join(lines)

    header = src_bytes[cls_node.start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
    header = _dedent_continuation_lines(header, cls_node.start_point[1])
    lines.append(_indent_lines(f"{header}  # {tag}", indent))

    inner_indent = indent + "    "
    folded_priv_start: int | None = None
    folded_priv_end: int | None = None
    folded_priv_count = 0
    any_private_folded = False

    def _flush_priv() -> None:
        nonlocal folded_priv_start, folded_priv_end, folded_priv_count, any_private_folded
        if folded_priv_count > 0 and folded_priv_start is not None and folded_priv_end is not None:
            lines.append(
                f"{inner_indent}# ... folded {folded_priv_count} private member(s) ({_line_tag(folded_priv_start, folded_priv_end)})"
            )
            any_private_folded = True
        folded_priv_start = None
        folded_priv_end = None
        folded_priv_count = 0

    member_emitted = False
    for child in body.named_children:
        ctype = child.type
        if ctype == "comment":
            continue

        item_decs: list[Any] = []
        target = child
        if ctype == "decorated_definition":
            item_decs = [c for c in child.named_children if c.type == "decorator"]
            target = child.child_by_field_name("definition")
            if target is None:
                continue

        if target.type == "function_definition":
            name_node = target.child_by_field_name("name")
            name_str = _node_text(src_bytes, name_node) if name_node else ""
            is_priv = name_str.startswith("_") and not (name_str.startswith("__") and name_str.endswith("__"))
            if public_only and is_priv:
                s_row = item_decs[0].start_point[0] if item_decs else target.start_point[0]
                if folded_priv_start is None:
                    folded_priv_start = s_row
                folded_priv_end = target.end_point[0]
                folded_priv_count += 1
                continue
            _flush_priv()
            lines.append(_py_format_function(src_bytes, target, item_decs, indent=inner_indent))
            member_emitted = True
        elif target.type == "class_definition":
            _flush_priv()
            lines.append(_py_format_class(src_bytes, target, item_decs, indent=inner_indent, public_only=public_only))
            member_emitted = True
        elif target.type == "expression_statement":
            # Class field annotations (e.g. dataclass/Pydantic fields) or class constants
            inner = target.named_children[0] if target.named_children else None
            if inner is not None and inner.type in ("assignment", "type", "augmented_assignment"):
                _flush_priv()
                txt = _dedent_continuation_lines(_node_text(src_bytes, target).rstrip(), target.start_point[1])
                txt = _fold_multiline_block(txt, target.start_point[0], target.end_point[0], 10, "#")
                lines.append(_indent_lines(f"{txt}  # {_line_tag(target.start_point[0], target.end_point[0])}", inner_indent))
                member_emitted = True

    _flush_priv()
    if not member_emitted and not any_private_folded:
        lines.append(f"{inner_indent}...")
    return "\n".join(lines)


def _extract_python_block_children(
    src_bytes: bytes,
    container: Any,
    *,
    include_imports: bool,
    public_only: bool,
    indent: str = "",
) -> tuple[list[str], int]:
    blocks: list[str] = []
    hidden_imports = 0

    for child in container.named_children:
        ctype = child.type
        if ctype == "comment":
            continue
        if ctype in ("import_statement", "import_from_statement", "future_import_statement"):
            if include_imports:
                txt = _dedent_continuation_lines(_node_text(src_bytes, child).strip(), child.start_point[1])
                blocks.append(_indent_lines(f"{txt}  # {_line_tag(child.start_point[0], child.end_point[0])}", indent))
            else:
                hidden_imports += 1
            continue

        decs: list[Any] = []
        target = child
        if ctype == "decorated_definition":
            decs = [c for c in child.named_children if c.type == "decorator"]
            target = child.child_by_field_name("definition")
            if target is None:
                continue

        if target.type == "function_definition":
            name_node = target.child_by_field_name("name")
            name_str = _node_text(src_bytes, name_node) if name_node else ""
            if public_only and name_str.startswith("_"):
                s_row = decs[0].start_point[0] if decs else target.start_point[0]
                blocks.append(f"{indent}# [private] def {name_str}(...) ({_line_tag(s_row, target.end_point[0])})")
                continue
            blocks.append(_py_format_function(src_bytes, target, decs, indent=indent))
        elif target.type == "class_definition":
            name_node = target.child_by_field_name("name")
            name_str = _node_text(src_bytes, name_node) if name_node else ""
            if public_only and name_str.startswith("_"):
                s_row = decs[0].start_point[0] if decs else target.start_point[0]
                blocks.append(f"{indent}# [private] class {name_str} ({_line_tag(s_row, target.end_point[0])})")
                continue
            blocks.append(_py_format_class(src_bytes, target, decs, indent=indent, public_only=public_only))
        elif target.type == "expression_statement":
            inner = target.named_children[0] if target.named_children else None
            if inner is not None and inner.type in ("assignment", "type"):
                txt = _dedent_continuation_lines(_node_text(src_bytes, target).rstrip(), target.start_point[1])
                tag = _line_tag(target.start_point[0], target.end_point[0])
                if public_only:
                    first = txt.splitlines()[0]
                    if first.startswith("_"):
                        continue
                    line_out = f"{first}  # {tag}" if len(txt.splitlines()) == 1 else f"{first} ...  # folded ({tag})"
                    blocks.append(_indent_lines(line_out, indent))
                else:
                    txt = _fold_multiline_block(txt, target.start_point[0], target.end_point[0], MAX_GIANT_CONST_LINES, "#")
                    blocks.append(_indent_lines(f"{txt}  # {tag}", indent))
        elif target.type == "type_alias_statement":
            txt = _dedent_continuation_lines(_node_text(src_bytes, target).rstrip(), target.start_point[1])
            blocks.append(_indent_lines(f"{txt}  # {_line_tag(target.start_point[0], target.end_point[0])}", indent))
        elif target.type in ("if_statement", "try_statement") and not indent:
            # Extract declarations inside top-level `if TYPE_CHECKING:`, platform guards, and `try:` import blocks
            sub_lines: list[str] = []
            for sub in target.named_children:
                if sub.type == "block":
                    sub_b, sub_hi = _extract_python_block_children(
                        src_bytes, sub, include_imports=include_imports, public_only=public_only, indent="    "
                    )
                    hidden_imports += sub_hi
                    sub_lines.extend(sub_b)
                elif sub.type in ("elif_clause", "else_clause", "except_clause", "finally_clause"):
                    for clause_child in sub.named_children:
                        if clause_child.type == "block":
                            sub_b, sub_hi = _extract_python_block_children(
                                src_bytes, clause_child, include_imports=include_imports, public_only=public_only, indent="    "
                            )
                            hidden_imports += sub_hi
                            sub_lines.extend(sub_b)
            if sub_lines:
                first_hdr = _node_text(src_bytes, target).splitlines()[0].rstrip()
                tag = _line_tag(target.start_point[0], target.end_point[0])
                blocks.append("\n".join([f"{first_hdr}  # {tag}", *sub_lines]))

    return blocks, hidden_imports


def _extract_python_skeleton(src_bytes: bytes, root: Any, *, include_imports: bool, public_only: bool) -> list[str]:
    blocks, hidden_imports = _extract_python_block_children(
        src_bytes, root, include_imports=include_imports, public_only=public_only
    )
    if not include_imports and hidden_imports > 0:
        blocks.insert(0, f"# [{hidden_imports} import statement(s) omitted]")
    return blocks


# ---------------------------------------------------------------------------
# Rust AST Skeleton Walker
# ---------------------------------------------------------------------------

def _rs_is_public(src_bytes: bytes, node: Any) -> bool:
    for child in node.named_children:
        if child.type == "visibility_modifier":
            return True
    return _node_text(src_bytes, node).lstrip().startswith("pub")


def _rs_format_fn(src_bytes: bytes, fn_node: Any, attrs: list[Any], indent: str = "") -> str:
    start_row = attrs[0].start_point[0] if attrs else fn_node.start_point[0]
    end_row = fn_node.end_point[0]
    tag = _line_tag(start_row, end_row)
    lines: list[str] = [
        _indent_lines(_dedent_continuation_lines(_node_text(src_bytes, a).rstrip(), a.start_point[1]), indent)
        for a in attrs
    ]

    body = fn_node.child_by_field_name("body")
    if body is not None:
        header = src_bytes[fn_node.start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
        header = _dedent_continuation_lines(header, fn_node.start_point[1])
        lines.append(_indent_lines(f"{header} {{ ... }} // {tag}", indent))
    else:
        sig = _dedent_continuation_lines(_node_text(src_bytes, fn_node).rstrip(), fn_node.start_point[1])
        lines.append(_indent_lines(f"{sig} // {tag}", indent))
    return "\n".join(lines)


def _rs_format_block_container(
    src_bytes: bytes,
    node: Any,
    attrs: list[Any],
    *,
    indent: str = "",
    include_imports: bool = True,
    public_only: bool = False,
) -> str:
    """Format Rust impl_item / trait_item / inline mod_item / foreign_mod_item."""
    start_row = attrs[0].start_point[0] if attrs else node.start_point[0]
    end_row = node.end_point[0]
    tag = _line_tag(start_row, end_row)
    lines: list[str] = [
        _indent_lines(_dedent_continuation_lines(_node_text(src_bytes, a).rstrip(), a.start_point[1]), indent)
        for a in attrs
    ]

    body = node.child_by_field_name("body")
    if body is None:
        lines.append(_indent_lines(f"{_node_text(src_bytes, node).rstrip()} // {tag}", indent))
        return "\n".join(lines)

    header = src_bytes[node.start_byte : body.start_byte].decode("utf-8", errors="replace").rstrip()
    header = _dedent_continuation_lines(header, node.start_point[1])
    lines.append(_indent_lines(f"{header} {{ // {tag}", indent))

    inner_indent = indent + "    "
    pending_attrs: list[Any] = []
    folded_priv_start: int | None = None
    folded_priv_end: int | None = None
    folded_priv_count = 0

    def _flush_priv() -> None:
        nonlocal folded_priv_start, folded_priv_end, folded_priv_count
        if folded_priv_count > 0 and folded_priv_start is not None and folded_priv_end is not None:
            lines.append(
                f"{inner_indent}// ... folded {folded_priv_count} private item(s) ({_line_tag(folded_priv_start, folded_priv_end)})"
            )
        folded_priv_start = None
        folded_priv_end = None
        folded_priv_count = 0

    for child in body.named_children:
        ctype = child.type
        if ctype in ("line_comment", "block_comment"):
            continue
        if ctype == "attribute_item":
            pending_attrs.append(child)
            continue

        item_attrs = pending_attrs
        pending_attrs = []

        if ctype in ("function_item", "function_signature_item"):
            is_trait_or_extern = node.type in ("trait_item", "foreign_mod_item") or (
                node.type == "impl_item" and node.child_by_field_name("trait") is not None
            )
            if public_only and not is_trait_or_extern and not _rs_is_public(src_bytes, child):
                s_row = item_attrs[0].start_point[0] if item_attrs else child.start_point[0]
                if folded_priv_start is None:
                    folded_priv_start = s_row
                folded_priv_end = child.end_point[0]
                folded_priv_count += 1
                continue
            _flush_priv()
            lines.append(_rs_format_fn(src_bytes, child, item_attrs, indent=inner_indent))
        elif ctype in ("type_item", "associated_type", "const_item", "static_item"):
            _flush_priv()
            s_row = item_attrs[0].start_point[0] if item_attrs else child.start_point[0]
            for a in item_attrs:
                lines.append(_indent_lines(_node_text(src_bytes, a).rstrip(), inner_indent))
            txt = _dedent_continuation_lines(_node_text(src_bytes, child).rstrip(), child.start_point[1])
            txt = _fold_multiline_block(txt, child.start_point[0], child.end_point[0], 12, "//")
            lines.append(_indent_lines(f"{txt} // {_line_tag(s_row, child.end_point[0])}", inner_indent))
        elif ctype in ("use_declaration", "extern_crate_declaration"):
            if include_imports:
                _flush_priv()
                for a in item_attrs:
                    lines.append(_indent_lines(_node_text(src_bytes, a).rstrip(), inner_indent))
                lines.append(_indent_lines(f"{_node_text(src_bytes, child).rstrip()} // {_line_tag(child.start_point[0], child.end_point[0])}", inner_indent))
        elif ctype == "macro_invocation":
            _flush_priv()
            s_row = item_attrs[0].start_point[0] if item_attrs else child.start_point[0]
            for a in item_attrs:
                lines.append(_indent_lines(_node_text(src_bytes, a).rstrip(), inner_indent))
            full_txt = _dedent_continuation_lines(_node_text(src_bytes, child).rstrip(), child.start_point[1])
            folded = _fold_multiline_block(full_txt, child.start_point[0], child.end_point[0], 10, "//")
            lines.append(_indent_lines(f"{folded} // {_line_tag(s_row, child.end_point[0])}", inner_indent))
        elif node.type == "mod_item":
            _flush_priv()
            sub = _rs_format_top_item(
                src_bytes, child, item_attrs, indent=inner_indent, include_imports=include_imports, public_only=public_only
            )
            if sub:
                lines.append(sub)

    _flush_priv()
    lines.append(f"{indent}}}")
    return "\n".join(lines)


def _rs_format_top_item(
    src_bytes: bytes,
    child: Any,
    attrs: list[Any],
    *,
    indent: str = "",
    include_imports: bool = True,
    public_only: bool = False,
) -> str | None:
    ctype = child.type
    start_row = attrs[0].start_point[0] if attrs else child.start_point[0]
    end_row = child.end_point[0]
    tag = _line_tag(start_row, end_row)

    if ctype == "function_item":
        if public_only and not _rs_is_public(src_bytes, child):
            first = _node_text(src_bytes, child).strip().splitlines()[0]
            return f"{indent}// [private] {first[:90]} ({tag})"
        return _rs_format_fn(src_bytes, child, attrs, indent=indent)

    if ctype in ("impl_item", "trait_item", "mod_item", "foreign_mod_item"):
        return _rs_format_block_container(
            src_bytes, child, attrs, indent=indent, include_imports=include_imports, public_only=public_only
        )

    if ctype in ("struct_item", "enum_item", "union_item", "type_item", "const_item", "static_item"):
        if public_only and not _rs_is_public(src_bytes, child):
            first = _node_text(src_bytes, child).strip().splitlines()[0]
            return f"{indent}// [private] {first[:90]} ({tag})"
        lines = [_indent_lines(_node_text(src_bytes, a).rstrip(), indent) for a in attrs]
        max_l = MAX_GIANT_CONST_LINES if ctype in ("const_item", "static_item") else MAX_STRUCT_OR_TYPE_LINES
        raw_txt = _dedent_continuation_lines(_node_text(src_bytes, child).rstrip(), child.start_point[1])
        if public_only and ctype in ("const_item", "static_item"):
            raw_lines = raw_txt.splitlines()
            if len(raw_lines) > 1:
                lines.append(_indent_lines(f"{raw_lines[0]} ... // {tag}", indent))
            else:
                lines.append(_indent_lines(f"{raw_lines[0]} // {tag}", indent))
        else:
            txt = _fold_multiline_block(raw_txt, child.start_point[0], child.end_point[0], max_l, "//")
            lines.append(_indent_lines(f"{txt} // {tag}", indent))
        return "\n".join(lines)

    if ctype == "macro_definition":
        lines = [_indent_lines(_node_text(src_bytes, a).rstrip(), indent) for a in attrs]
        name_node = child.child_by_field_name("name")
        mac_name = _node_text(src_bytes, name_node) if name_node else ""
        header = f"macro_rules! {mac_name} {{ ... }}" if mac_name else _node_text(src_bytes, child).splitlines()[0]
        lines.append(_indent_lines(f"{header} // {tag}", indent))
        return "\n".join(lines)

    if ctype == "macro_invocation":
        lines = [_indent_lines(_node_text(src_bytes, a).rstrip(), indent) for a in attrs]
        full_txt = _node_text(src_bytes, child).rstrip()
        if public_only and len(full_txt.splitlines()) > 1:
            lines.append(_indent_lines(f"{full_txt.splitlines()[0]} ... // {tag}", indent))
        else:
            folded = _fold_multiline_block(full_txt, child.start_point[0], child.end_point[0], 12, "//")
            lines.append(_indent_lines(f"{folded} // {tag}", indent))
        return "\n".join(lines)

    return None


def _extract_rust_skeleton(src_bytes: bytes, root: Any, *, include_imports: bool, public_only: bool) -> list[str]:
    blocks: list[str] = []
    pending_attrs: list[Any] = []
    hidden_imports = 0

    for child in root.named_children:
        ctype = child.type
        if ctype in ("line_comment", "block_comment"):
            continue
        if ctype == "attribute_item":
            pending_attrs.append(child)
            continue
        if ctype == "inner_attribute_item":
            blocks.append(f"{_node_text(src_bytes, child).rstrip()} // {_line_tag(child.start_point[0], child.end_point[0])}")
            continue

        attrs = pending_attrs
        pending_attrs = []

        if ctype in ("use_declaration", "extern_crate_declaration"):
            if include_imports:
                lines = [_node_text(src_bytes, a).rstrip() for a in attrs]
                lines.append(f"{_node_text(src_bytes, child).rstrip()} // {_line_tag(child.start_point[0], child.end_point[0])}")
                blocks.append("\n".join(lines))
            else:
                hidden_imports += 1
            continue

        formatted = _rs_format_top_item(
            src_bytes, child, attrs, include_imports=include_imports, public_only=public_only
        )
        if formatted:
            blocks.append(formatted)

    if not include_imports and hidden_imports > 0:
        blocks.insert(0, f"// [{hidden_imports} use/extern declaration(s) omitted]")
    return blocks


# ---------------------------------------------------------------------------
# Regex Fallback for Unsupported Extensions
# ---------------------------------------------------------------------------

_REGEX_DECL_RE = re.compile(
    r"^\s*(?:"
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:fn|struct|enum|trait|impl|type|const|static|mod)\s+\w+"
    r"|(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:function|class|interface|type|enum|const|let|var)\s+\w+"
    r"|(?:async\s+)?def\s+\w+"
    r"|class\s+\w+"
    r"|func\s+(?:\([^)]*\)\s*)?\w+"
    r"|package\s+\w+"
    r"|#{1,4}\s+.+"
    r"|\[[A-Za-z0-9_.-]+\]"
    r")"
)
_REGEX_IMPORT_RE = re.compile(r"^\s*(?:import\s|from\s+\S+\s+import\s|use\s|require\(|#include\s)")


def _extract_regex_fallback(lines: list[str], *, include_imports: bool) -> str:
    out: list[str] = []
    hidden_imports = 0
    for idx, line in enumerate(lines, start=1):
        if _REGEX_IMPORT_RE.match(line):
            if include_imports:
                out.append(f"L{idx} | {line.rstrip()}")
            else:
                hidden_imports += 1
            continue
        if _REGEX_DECL_RE.match(line):
            out.append(f"L{idx} | {line.rstrip()}")
    if not include_imports and hidden_imports > 0:
        out.insert(0, f"# [{hidden_imports} import line(s) omitted]")
    if not out:
        preview = [f"L{i} | {ln[:160]}" for i, ln in enumerate(lines[:30], start=1)]
        if len(lines) > 30:
            preview.append(f"# ... ({len(lines) - 30} more lines)")
        return "\n".join(preview)
    text = "\n".join(out)
    if len(text) > SINGLE_FILE_SKELETON_CHAR_LIMIT:
        text = text[: SINGLE_FILE_SKELETON_CHAR_LIMIT - 60].rsplit("\n", 1)[0] + "\n# ... [regex skeleton truncated]"
    return text


def _tier3_compact_index(blocks: list[str]) -> str:
    """Tier 3 degradation: compact 1-line-per-symbol summary under 6,000 chars."""
    summary_lines: list[str] = ["// [Tier-3 compact symbol index: file skeleton exceeded 6000 chars]"]
    used = len(summary_lines[0])
    for blk in blocks:
        first_line = blk.splitlines()[0].strip()
        # Anchor to comment line-range tags (`// L45-L60` or `# L45-L60`) so identifiers like `L1Cache` are never misread
        tags = re.findall(r"(?://|#)\s*(L\d+(?:-L\d+)?)\b", blk)
        last_tag = tags[-1] if tags else ""
        if last_tag and last_tag not in first_line:
            entry = f"{first_line[:140]}  // {last_tag}"
        else:
            entry = first_line[:160]
        if used + len(entry) + 1 > SINGLE_FILE_SKELETON_CHAR_LIMIT - 80:
            summary_lines.append("// ... [truncated remaining symbols due to 6000 char per-file cap]")
            break
        summary_lines.append(entry)
        used += len(entry) + 1
    return "\n".join(summary_lines)


def _build_single_outline_sync(
    repo_real: str,
    raw_path: str,
    *,
    include_imports: bool,
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    """Build (or load from LRU cache) a single file's redacted contract skeleton."""
    try:
        vp = validate_path(repo_real, raw_path, allow_missing=False, allow_dir=False)
    except PathValidationError as exc:
        return None, {"path": str(raw_path), "reason": exc.code, "detail": exc.message}

    if is_sensitive_file(vp.rel_posix):
        return None, {"path": vp.rel_posix, "reason": "blocked_sensitive_file"}

    cache_key = (vp.real_path, vp.mtime_ns or vp.mtime_ms, vp.size, bool(include_imports))
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _OUTLINE_CACHE.get(cache_key)
        if cached is not None:
            if cached.expires_at > now:
                _OUTLINE_CACHE.move_to_end(cache_key)
                return {
                    "path": vp.rel_posix,
                    "language": cached.language,
                    "parser_engine": cached.parser_engine,
                    "total_lines": cached.total_lines,
                    "degraded_tier": cached.degraded_tier,
                    "cache_hit": True,
                    "redacted_secrets_count": cached.redacted_secrets_count,
                    "skeleton": cached.skeleton,
                }, None
            else:
                _OUTLINE_CACHE.pop(cache_key, None)

    try:
        content = read_text_file_safe(vp)
    except FileReadError as exc:
        return None, {"path": vp.rel_posix, "reason": exc.code, "detail": exc.message}

    ext = os.path.splitext(vp.rel_posix)[1].lower()
    lang_name = EXT_TO_LANG.get(ext, "")
    ts_lang = _get_tree_sitter_language(lang_name) if lang_name else None

    parser_engine = "regex-fallback"
    degraded_tier = 1
    skeleton_raw = ""

    # Mask multiline PEM private key blocks BEFORE AST parsing & folding (preserving exact 1-based line numbers)
    # so folded constants can NEVER leak PEM tail lines.
    masked_text, _pre_pem_cnt = mask_pem_preserving_lines(content.text)
    masked_lines = masked_text.split("\n")
    if masked_lines and masked_lines[-1] == "":
        masked_lines.pop()

    if ts_lang is not None:
        from tree_sitter import Parser

        src_bytes = masked_text.encode("utf-8")
        parser = Parser(ts_lang)
        tree = parser.parse(src_bytes)
        root = tree.root_node

        if lang_name in ("typescript", "tsx", "javascript"):
            blocks = _extract_ts_skeleton(src_bytes, root, include_imports=include_imports, public_only=False)
        elif lang_name == "python":
            blocks = _extract_python_skeleton(src_bytes, root, include_imports=include_imports, public_only=False)
        else:
            blocks = _extract_rust_skeleton(src_bytes, root, include_imports=include_imports, public_only=False)

        skeleton_raw = "\n\n".join(blocks)
        parser_engine = "tree-sitter"

        if len(skeleton_raw) > SINGLE_FILE_SKELETON_CHAR_LIMIT:
            degraded_tier = 2
            if lang_name in ("typescript", "tsx", "javascript"):
                blocks_t2 = _extract_ts_skeleton(src_bytes, root, include_imports=include_imports, public_only=True)
            elif lang_name == "python":
                blocks_t2 = _extract_python_skeleton(src_bytes, root, include_imports=include_imports, public_only=True)
            else:
                blocks_t2 = _extract_rust_skeleton(src_bytes, root, include_imports=include_imports, public_only=True)
            skeleton_raw = "\n\n".join(blocks_t2)

            if len(skeleton_raw) > SINGLE_FILE_SKELETON_CHAR_LIMIT:
                degraded_tier = 3
                skeleton_raw = _tier3_compact_index(blocks_t2)
    else:
        skeleton_raw = _extract_regex_fallback(masked_lines, include_imports=include_imports)

    redacted_skeleton, _inline_cnt = redact_secrets(skeleton_raw)
    redacted_count = count_redacted_placeholders(redacted_skeleton)

    entry = _CacheEntry(
        expires_at=now + CACHE_TTL_SEC,
        parser_engine=parser_engine,
        language=lang_name or (ext.lstrip(".") or "text"),
        skeleton=redacted_skeleton,
        total_lines=content.total_lines,
        degraded_tier=degraded_tier,
        redacted_secrets_count=redacted_count,
    )
    with _CACHE_LOCK:
        _OUTLINE_CACHE[cache_key] = entry
        _OUTLINE_CACHE.move_to_end(cache_key)
        while len(_OUTLINE_CACHE) > CACHE_MAX_SIZE:
            _OUTLINE_CACHE.popitem(last=False)

    return {
        "path": vp.rel_posix,
        "language": entry.language,
        "parser_engine": entry.parser_engine,
        "total_lines": entry.total_lines,
        "degraded_tier": entry.degraded_tier,
        "cache_hit": False,
        "redacted_secrets_count": entry.redacted_secrets_count,
        "skeleton": entry.skeleton,
    }, None


async def get_file_outline_service(
    repo_real: str,
    *,
    paths: list[str],
    include_imports: bool = True,
    max_answer_chars: int = 20000,
) -> dict[str, Any]:
    """Batch extract contract-preserving skeletons for 1-5 files with item-boundary budgeting."""
    if not isinstance(paths, list) or len(paths) == 0:
        return {"ok": False, "error_code": "invalid_arguments", "error": "paths must be a non-empty list of 1-5 file paths."}
    if len(paths) > 5:
        return {"ok": False, "error_code": "invalid_arguments", "error": "paths accepts at most 5 files per call."}

    budget = clamp_max_answer_chars(max_answer_chars)

    # Parse all requested files concurrently in thread pool (no shared mutable parser state)
    results_raw = await asyncio.gather(
        *[
            asyncio.to_thread(_build_single_outline_sync, repo_real, raw_p, include_imports=bool(include_imports))
            for raw_p in paths
        ]
    )

    outlines: list[dict[str, Any]] = []
    skipped_files: list[dict[str, str]] = []
    omitted_items: list[dict[str, Any]] = []
    redacted_total = 0

    resp: dict[str, Any] = {
        "ok": True,
        "include_imports": bool(include_imports),
        "outlines": outlines,
        "skipped_files": skipped_files,
        "omitted_items": omitted_items,
        "truncated": False,
        "redacted_secrets_count": 0,
    }

    # Collect skipped first so envelope budget accounts for them
    candidates: list[dict[str, Any]] = []
    for ok_item, skip_item in results_raw:
        if skip_item is not None:
            skipped_files.append(skip_item)
        elif ok_item is not None:
            candidates.append(ok_item)

    used = len(json.dumps(resp, ensure_ascii=False)) + 48
    omitted_overflow = 0

    for idx, item in enumerate(candidates):
        cost = len(json.dumps(item, ensure_ascii=False)) + 2
        if used + cost <= budget - 32:
            outlines.append(item)
            redacted_total += int(item.get("redacted_secrets_count", 0))
            used += cost
        elif not outlines:
            # First outline alone exceeds tight budget: trim cleanly at full line boundary within exact JSON budget
            item_copy = dict(item, skeleton="")
            item_overhead = len(json.dumps(item_copy, ensure_ascii=False)) + 2
            remaining_after_stub = max(0, budget - used - item_overhead)
            reserve = min(120, remaining_after_stub // 2) if idx + 1 < len(candidates) else 16
            trunc_marker = "// ... [truncated]"
            allowed = max(0, remaining_after_stub - reserve)
            sk_lines = item["skeleton"].split("\n")
            kept: list[str] = []
            c_used = 0
            marker_cost = len(json.dumps(trunc_marker, ensure_ascii=False)) - 2 + 2
            line_cap = max(0, allowed - marker_cost)
            for ln in sk_lines:
                esc_add = (len(json.dumps(ln, ensure_ascii=False)) - 2) + (2 if kept else 0)
                if c_used + esc_add > line_cap:
                    if not kept and line_cap > 8:
                        lo, hi = 0, len(ln)
                        while lo < hi:
                            mid = (lo + hi + 1) // 2
                            if len(json.dumps(ln[:mid], ensure_ascii=False)) - 2 <= line_cap:
                                lo = mid
                            else:
                                hi = mid - 1
                        if lo > 0:
                            kept.append(ln[:lo])
                    break
                kept.append(ln)
                c_used += esc_add
            if allowed >= marker_cost:
                kept.append(trunc_marker)
            item_copy["skeleton"] = "\n".join(kept)
            item_copy["redacted_secrets_count"] = count_redacted_placeholders(item_copy["skeleton"])
            outlines.append(item_copy)
            redacted_total += item_copy["redacted_secrets_count"]
            used += len(json.dumps(item_copy, ensure_ascii=False)) + 2
            resp["truncated"] = True
        else:
            omit_rec = {
                "path": item["path"],
                "total_lines": item["total_lines"],
                "reason": "budget_exceeded",
            }
            omit_cost = len(json.dumps(omit_rec, ensure_ascii=False)) + 2
            if used + omit_cost <= budget - 36:
                omitted_items.append(omit_rec)
                used += omit_cost
            else:
                omitted_overflow += 1
            resp["truncated"] = True

    if omitted_overflow > 0:
        resp["omitted_items_truncated_count"] = omitted_overflow
    resp["redacted_secrets_count"] = redacted_total
    return resp
