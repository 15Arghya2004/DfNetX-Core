"""
dfnetx_core/security/paths.py
Helpers for building file paths from caller-influenced names.
"""
import os


def safe_child_path(base_dir: str, filename: str) -> str:
    """Join filename onto base_dir and refuse any result that escapes base_dir.

    The result must resolve (after symlinks) to a direct child of base_dir, so
    names containing path separators, "..", or pointing at symlinks that leave
    the directory raise ValueError.
    """
    base = os.path.realpath(base_dir)
    path = os.path.realpath(os.path.join(base, filename))
    if os.path.dirname(path) != base:
        raise ValueError("Resolved path escapes the target directory")
    return path
