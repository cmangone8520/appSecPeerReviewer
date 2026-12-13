"""Diff domain package.

Public surface::

    from app.diff import FileDiff, is_added_line, iter_added_lines, parse_diff
"""

from .models import FileDiff
from .parser import is_added_line, iter_added_lines, parse_diff

__all__ = ["FileDiff", "is_added_line", "iter_added_lines", "parse_diff"]

