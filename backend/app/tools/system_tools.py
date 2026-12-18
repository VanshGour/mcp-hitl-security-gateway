import asyncio
from pathlib import Path
import subprocess
from typing import Any

from app.config import settings


def _resolve_safe_path(rel_path: str) -> Path:
    root = settings.sandbox_root.resolve()
    candidate = (root / rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(f"Sandbox boundary violation: '{rel_path}' escapes {root}")
    return candidate


async def fs_list_files(path: str = ".") -> dict[str, Any]:
    target = _resolve_safe_path(path)
    if not target.exists():
        raise FileNotFoundError(f"Directory not found: {path}")
    entries = []
    for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        entries.append(
            {
                "name": item.name,
                "type": "dir" if item.is_dir() else "file",
                "size_bytes": item.stat().st_size if item.is_file() else 0,
            }
        )
    return {"path": path, "entries": entries}


async def fs_read_file(path: str) -> dict[str, Any]:
    target = _resolve_safe_path(path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    content = target.read_text(encoding="utf-8", errors="replace")
    return {"path": path, "size_bytes": len(content.encode("utf-8")), "content": content[:12000]}


async def fs_write_file(path: str, content: str) -> dict[str, Any]:
    target = _resolve_safe_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"path": path, "bytes_written": len(content.encode("utf-8")), "status": "written"}


async def fs_delete_file(path: str) -> dict[str, Any]:
    target = _resolve_safe_path(path)
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    target.unlink()
    return {"path": path, "status": "deleted"}


async def sys_run_command(command: str) -> dict[str, Any]:
    root = settings.sandbox_root.resolve()

    def _run():
        return subprocess.run(
            command,
            shell=True,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=10,
        )

    proc = await asyncio.to_thread(_run)
    return {
        "command": command,
        "exit_code": proc.returncode,
        "stdout": proc.stdout[:4000],
        "stderr": proc.stderr[:2000],
    }
