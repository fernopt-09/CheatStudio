"""The trainer baker: compile the freeze table into a standalone C binary.

``bake_trainer`` takes the current freeze entries and produces a single
stripped Linux binary (console-trainer style) that re-applies them without
Python or cheatstudio. Addresses are baked as ``module_name + base_offset``
whenever possible so the binary survives ASLR; only entries whose address
cannot be tied to a module fall back to absolute addresses (with a warning —
those break across runs).
"""

from __future__ import annotations

import math
import re
import shutil
import subprocess
from pathlib import Path

from cheatstudio.errors import CheatStudioError

_TEMPLATE_PATH = Path(__file__).with_name("template.c")

_MAX_C_ENTRIES = 64  # g_bases[] in the template
_MAX_C_OFFSETS = 8  # offsets[8] in the CheatEntry struct

_C_TYPE_BY_NAME = {
    "int8": "VAL_INT8",
    "uint8": "VAL_UINT8",
    "int16": "VAL_INT16",
    "uint16": "VAL_UINT16",
    "int32": "VAL_INT32",
    "uint32": "VAL_UINT32",
    "int64": "VAL_INT64",
    "uint64": "VAL_UINT64",
    "float": "VAL_FLOAT",
    "double": "VAL_DOUBLE",
}
_C_FRZ_BY_NAME = {
    "default": "FRZ_DEFAULT",
    "allow_increase": "FRZ_ALLOW_INCREASE",
    "allow_decrease": "FRZ_ALLOW_DECREASE",
}

# module+offset (0x-prefixed or bare decimal, same shape addrparse accepts)
_MODULE_OFFSET_RE = re.compile(r"^(?P<module>[^+]+)\+(?P<offset>0[xX][0-9a-fA-F]+|\d+)$")


def _c_string(text: str) -> str:
    """Escape a Python string as a C string literal body (no surrounding quotes)."""
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _c_limited(text: str, limit: int = 60) -> str:
    """Escape + fit into a C char[N] field.

    Truncation happens on the ESCAPED form but never leaves a dangling
    backslash (which would escape the closing quote and break the build).
    """
    escaped = _c_string(text)
    if len(escaped) > limit:
        escaped = escaped[:limit]
        if escaped.endswith("\\"):
            escaped = escaped[:-1]
    return escaped


def to_c_entries(entries, module_for_address=None) -> tuple[list[dict], list[str]]:
    """Convert FreezeEntry objects into C-literal dicts.

    ``module_for_address(address) -> (module_name, base_offset) | None`` lets
    the caller map absolute addresses onto a module (built from the live
    /proc/<pid>/maps when a session exists). Returns (entries, warnings);
    unsupported entries are skipped with a warning, never raise.
    """
    c_entries: list[dict] = []
    warnings: list[str] = []
    for entry in entries:
        if entry.type_name not in _C_TYPE_BY_NAME:
            warnings.append(
                f"{entry.description!r}: type '{entry.type_name}' cannot be baked "
                "(trainers support numeric types only), skipped"
            )
            continue
        if len(entry.offsets) > _MAX_C_OFFSETS:
            warnings.append(
                f"{entry.description!r}: pointer chain deeper than {_MAX_C_OFFSETS}, skipped"
            )
            continue
        if len(c_entries) >= _MAX_C_ENTRIES:
            warnings.append(f"{entry.description!r}: trainer entry limit reached, skipped")
            continue
        value = float(entry.target_value) if entry.target_value is not None else 0.0
        if not math.isfinite(value):
            warnings.append(f"{entry.description!r}: non-finite target value, skipped")
            continue

        module_name, base_offset = "", entry.resolved_address
        match = _MODULE_OFFSET_RE.match(entry.address_expr.strip())
        if match is not None:
            module_name = match["module"]
            base_offset = int(match["offset"], 0)
        elif module_for_address is not None:
            mapped = module_for_address(entry.resolved_address)
            if mapped is not None:
                module_name, base_offset = mapped
            else:
                warnings.append(
                    f"{entry.description!r}: address {hex(entry.resolved_address)} is not in "
                    "any module (heap/stack) — baked as an absolute address, ASLR will "
                    "break it across runs"
                )
        else:
            warnings.append(
                f"{entry.description!r}: no module mapping available — baked as an absolute "
                "address, ASLR will break it across runs"
            )

        c_entries.append(
            {
                "description": _c_limited(entry.description or "entry"),
                "module_name": _c_limited(module_name),
                "base_offset": base_offset,
                "offsets": list(entry.offsets),
                "c_type": _C_TYPE_BY_NAME[entry.type_name],
                "c_frz": _C_FRZ_BY_NAME[entry.freeze_type],
                "target_value": value,
                "enabled": 1 if entry.enabled else 0,
                "hotkey": f"{len(c_entries) + 1}" if len(c_entries) < 9 else " ",
            }
        )
    return c_entries, warnings


def render_source(c_entries: list[dict], process_name: str) -> str:
    """Substitute entries and the process name into template.c."""
    if not c_entries:
        lines = [
            "    /* empty table baked by mistake: one disabled placeholder keeps C happy */",
            '    {"", "", 0, 0, {0}, VAL_INT32, FRZ_DEFAULT, 0.0, 0, \' \'},',
        ]
    else:
        lines = []
        for entry in c_entries:
            offsets = ", ".join(f"{offset}" for offset in entry["offsets"])
            lines.append(
                f'    {{"{entry["description"]}", "{entry["module_name"]}", '
                f"0x{entry['base_offset']:x}, {len(entry['offsets'])}, {{{offsets}}}, "
                f"{entry['c_type']}, {entry['c_frz']}, {entry['target_value']!r}, "
                f"{entry['enabled']}, '{entry['hotkey']}'}},"
            )
    template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    return template.replace("@@ENTRIES@@", "\n".join(lines)).replace(
        "@@PROCESS_NAME@@", f'"{_c_string(process_name)}"'
    )


def bake_trainer(
    entries,
    output_path: str,
    process_name: str,
    module_for_address=None,
    gcc_path: str | None = None,
) -> dict:
    """Render the C source, compile it with gcc, mark it executable.

    The source is kept next to the binary (``<output>.c``) so the artifact is
    inspectable and re-compilable without cheatstudio.
    """
    c_entries, warnings = to_c_entries(entries, module_for_address)
    if not entries:
        raise CheatStudioError(
            "the table is empty — there is nothing to bake",
            "add entries with freeze_add or table_load first",
        )
    if not c_entries:
        raise CheatStudioError(
            "no table entry can be baked (all skipped: non-numeric types or over-deep chains)",
            "the warnings list the reasons per entry",
            data={"warnings": warnings},
        )

    source_path = str(output_path) + ".c"
    source = render_source(c_entries, process_name)
    try:
        Path(source_path).write_text(source, encoding="utf-8")
    except OSError as exc:
        raise CheatStudioError(
            f"cannot write the trainer source to {source_path}: {exc}",
            "check the output directory permissions",
        ) from exc

    gcc = gcc_path or shutil.which("gcc")
    if gcc is None:
        raise CheatStudioError(
            "gcc not found in PATH — a C compiler is required to bake trainers",
            "install gcc (e.g. 'sudo pacman -S gcc') and retry",
        )
    try:
        proc = subprocess.run(
            [gcc, "-O2", "-s", "-o", str(output_path), source_path, "-lpthread"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheatStudioError(
            f"gcc invocation failed: {exc}", "check the compiler installation and retry"
        ) from exc
    if proc.returncode != 0:
        stderr_tail = "\n".join((proc.stderr or "").splitlines()[-10:])
        raise CheatStudioError(
            f"trainer compilation failed (gcc exit {proc.returncode}):\n{stderr_tail}",
            "attach the generated source " + source_path + " to the report",
        )

    binary = Path(output_path)
    try:
        binary.chmod(0o755)
    except OSError as exc:
        raise CheatStudioError(
            f"cannot chmod the trainer binary: {exc}", "check the output directory permissions"
        ) from exc
    magic = binary.read_bytes()[:4]
    if magic != b"\x7fELF":
        raise CheatStudioError(
            f"{output_path} was produced but is not an ELF binary",
            "check the gcc installation",
        )
    return {
        "output_path": str(binary),
        "source_path": source_path,
        "entries_baked": len(c_entries),
        "size_bytes": binary.stat().st_size,
        "warnings": warnings,
    }
