"""A tiny text-only PDF writer (stdlib only) so reports export to PDF with no
dependency. Produces a valid multi-page PDF with uncompressed, searchable text
in Helvetica."""
from __future__ import annotations


def _esc(s: str) -> str:
    out = s.encode("latin-1", "replace").decode("latin-1")
    return out.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _content(lines: list[str], size: int, leading: int) -> str:
    parts = ["BT", f"/F1 {size} Tf", f"{leading} TL", f"50 {792 - 50} Td"]
    for ln in lines:
        parts.append(f"({_esc(ln)}) Tj")
        parts.append("T*")
    parts.append("ET")
    return "\n".join(parts)


def render(lines: list[str], size: int = 10, leading: int = 14, per_page: int = 48) -> bytes:
    pages = [lines[i : i + per_page] for i in range(0, max(len(lines), 1), per_page)] or [[]]

    objs: dict[int, str] = {3: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
    page_nums = []
    num = 4
    for pl in pages:
        content = _content(pl, size, leading)
        objs[num] = f"<< /Length {len(content)} >>\nstream\n{content}\nendstream"
        objs[num + 1] = (
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {num} 0 R >>"
        )
        page_nums.append(num + 1)
        num += 2

    kids = " ".join(f"{p} 0 R" for p in page_nums)
    objs[2] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_nums)} >>"
    objs[1] = "<< /Type /Catalog /Pages 2 0 R >>"

    out = b"%PDF-1.4\n"
    offsets: dict[int, int] = {}
    for i in range(1, num):
        offsets[i] = len(out)
        out += f"{i} 0 obj\n{objs[i]}\nendobj\n".encode("latin-1")
    xref_pos = len(out)
    out += f"xref\n0 {num}\n".encode()
    out += b"0000000000 65535 f \n"
    for i in range(1, num):
        out += f"{offsets[i]:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {num} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode()
    return out
