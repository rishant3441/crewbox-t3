"""Draw a QR code in the terminal with half-block characters. Nothing is written to a file."""

from __future__ import annotations

from ._vendor.qrcodegen import QrCode

BORDER = 4  # the quiet zone the QR standard asks for, in modules
_FG = {True: "30", False: "97"}  # dark module: black; light module: bright white
_BG = {True: "40", False: "107"}


def render(text: str) -> str:
    """Two modules per character cell: the upper one in the foreground, the lower in the background.

    Colours are set explicitly, so the code reads dark-on-light on any terminal theme.
    """
    code = QrCode.encode_text(text, QrCode.Ecc.MEDIUM)
    size = code.get_size()
    lines = []
    for y in range(-BORDER, size + BORDER, 2):
        cells = []
        for x in range(-BORDER, size + BORDER):
            top = code.get_module(x, y)
            bottom = code.get_module(x, y + 1) if y + 1 < size + BORDER else False
            cells.append(f"\x1b[{_FG[top]};{_BG[bottom]}m▀")
        lines.append("".join(cells) + "\x1b[0m")
    return "\n".join(lines)
