"""مقارنة أرقام الإصدارات زي ما بتتكتب في ووردبريس (6.2.6، 1.10.2، 5.0-beta)."""

from __future__ import annotations

import re


def parse(version):
    """يرجع (أرقام، لاحقة) أو (None، None) لو النص مش إصدار."""
    if not version:
        return None, None
    text = str(version).strip().lstrip("vV")
    match = re.match(r"^(\d+(?:\.\d+)*)(?:[-+._]?([A-Za-z].*))?$", text)
    if not match:
        return None, None
    numbers = tuple(int(part) for part in match.group(1).split("."))
    suffix = (match.group(2) or "").lower()
    return numbers, suffix


def _pad(numbers, size):
    return numbers + (0,) * (size - len(numbers))


def compare(left, right):
    """يرجع -1 أو 0 أو 1. لو واحد منهم مش إصدار، بيرجع None."""
    left_numbers, left_suffix = parse(left)
    right_numbers, right_suffix = parse(right)
    if left_numbers is None or right_numbers is None:
        return None
    size = max(len(left_numbers), len(right_numbers))
    left_padded, right_padded = _pad(left_numbers, size), _pad(right_numbers, size)
    if left_padded != right_padded:
        return -1 if left_padded < right_padded else 1
    if left_suffix == right_suffix:
        return 0
    if not left_suffix:
        return 1
    if not right_suffix:
        return -1
    return -1 if left_suffix < right_suffix else 1


def in_range(version, start=None, start_incl=True, end=None, end_incl=True, exact=None):
    """هل الإصدار داخل النطاق؟ بيرجع True/False/None (None = مش قادرين نحكم)."""
    if exact:
        result = compare(version, exact)
        return None if result is None else result == 0
    if start:
        result = compare(version, start)
        if result is None:
            return None
        if result < 0 or (result == 0 and not start_incl):
            return False
    if end:
        result = compare(version, end)
        if result is None:
            return None
        if result > 0 or (result == 0 and not end_incl):
            return False
    if not start and not end:
        return None
    return True
