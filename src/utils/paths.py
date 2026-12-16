"""
Path safety and containment utilities for CorpusAI.

Provides deterministic path containment resolution ensuring relative paths
do not escape base directories via parent traversal, absolute roots, drive qualifications,
or symlink redirection.
"""

from typing import Tuple, Union
from pathlib import Path, PureWindowsPath


# TODO Test against this. I'm pretty sure it will suffice...
def resolve_contained_path(
    base_dir: Union[str, Path],
    relative_path: str,
) -> Tuple[Path, str]:
    """Resolve a relative path while ensuring it stays inside base_dir."""

    if not isinstance(relative_path, str) or not relative_path.strip():
        raise ValueError("Invalid relative path")

    if "\x00" in relative_path:
        raise ValueError("Path cannot contain null bytes")

    path = PureWindowsPath(relative_path)

    # Reject Windows drive-qualified (C:foo, C:\foo), UNC (\\server\share), or root-relative (\foo) paths
    if path.is_absolute() or path.drive or path.root or ".." in path.parts:
        raise ValueError(f"Absolute, drive-qualified, or root-relative paths are forbidden: '{relative_path}'")

    try:
        base = Path(base_dir).resolve()
        candidate = (base / path.as_posix()).resolve()

        relative = candidate.relative_to(base)

        # Reject any component containing '..' or empty normalized segments ('.' / './.')
        if not relative.parts:
            raise ValueError("Path resolves to the base directory")

    except (OSError, RuntimeError) as err:
        raise ValueError(f"Path resolution failed: {err}") from err
    except ValueError as err:
        raise ValueError(f"Invalid or escaping path: {relative_path!r}") from err

    return candidate, relative.as_posix()
