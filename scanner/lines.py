"""Reading long lines. Rules run on short pieces, so that a very long line cannot make them slow."""

from typing import List

PIECE = 500
OVERLAP = 120            # longer than what any rule needs to match, so a cut cannot hide a use
MAX_LINE = 50_000        # longer lines are bundled or generated files: reported as not read


def pieces(line: str) -> List[str]:
    """The line itself, or overlapping parts of a long one. Empty if it is too long to read."""
    line = line.rstrip("\n")
    if len(line) <= PIECE:
        return [line]
    if len(line) > MAX_LINE:
        return []
    return [line[i:i + PIECE] for i in range(0, len(line) - OVERLAP, PIECE - OVERLAP)]
