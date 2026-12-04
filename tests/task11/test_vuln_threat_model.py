"""Задача 11 (STRIDE) — структурна проверка на fixed/task11/THREAT_MODEL.md.

Тестът не оценява качеството на анализа (това прави преподавателят в PR-а), а проверява, че:
  * няма незавършени полета (маркер TODO извън HTML коментарите);
  * има DFD (Mermaid) с поне една граница на доверие (subgraph);
  * основната STRIDE таблица има >= 8 заплахи и покрива S, T, R, I, D, E;
  * таблицата за AI асистента има >= 4 заплахи с >= 4 различни букви от STRIDE.
"""
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL = REPO_ROOT / "fixed" / "task11" / "THREAT_MODEL.md"

STRIDE = set("STRIDE")
_WORDS = {"spoofing": "S", "tampering": "T", "repudiation": "R", "information": "I",
          "disclosure": "I", "denial": "D", "elevation": "E"}
# Кирилски букви, които изглеждат като латинските T, E, I (хомоглифи).
_CYRILLIC_LOOKALIKES = {"Т": "T", "Е": "E", "І": "I", "Ѕ": "S"}


def _text():
    assert MODEL.exists(), f"липсва файлът {MODEL}"
    return MODEL.read_text(encoding="utf-8")


def _without_html_comments(text):
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def _cells(row):
    return [c.strip() for c in re.split(r"(?<!\\)\|", row.strip().strip("|"))]


def _table_after(marker, text):
    """Редовете (без заглавие и разделител) на първата Markdown таблица след маркера."""
    idx = text.find(marker)
    assert idx != -1, f"не е намерен маркерът {marker!r} — не го изтривайте от шаблона"
    rows = []
    for line in text[idx + len(marker):].splitlines():
        stripped = line.strip()
        if stripped.startswith("|"):
            rows.append(_cells(stripped))
        elif rows or stripped.startswith("#"):
            break
    assert len(rows) >= 2, f"след {marker!r} няма Markdown таблица"
    header, body = rows[0], rows[1:]
    body = [r for r in body if not all(re.fullmatch(r":?-{2,}:?", c) for c in r)]
    assert len(header) >= 6, "таблицата трябва да има 6 колони: ID | STRIDE | Елемент | Заплаха | Контрамярка | Статус"
    return body


def _letters(cell, row_id):
    for ch, latin in _CYRILLIC_LOOKALIKES.items():
        assert ch not in cell, (
            f"{row_id}: в колона STRIDE има кирилска буква {ch!r} (U+{ord(ch):04X}), която изглежда като "
            f"латинската {latin!r}. Използвайте латиница. (Хомоглифите са любим трик и в атаки "
            f"срещу skills/MCP — вижте INTRODUCTION.md.)")
    found = set(re.findall(r"(?<![A-Za-z])([STRIDE])(?![A-Za-z])", cell))
    low = cell.lower()
    found |= {letter for word, letter in _WORDS.items() if word in low}
    return found


def _validated(rows, table_name):
    ids, coverage = set(), set()
    for row in rows:
        assert len(row) >= 6, f"{table_name}: редът {row} трябва да има 6 колони"
        row_id, stride, element, threat, mitigation, status = row[:6]
        assert row_id, f"{table_name}: ред без ID: {row}"
        assert row_id not in ids, f"{table_name}: повтарящо се ID {row_id}"
        ids.add(row_id)
        letters = _letters(stride, row_id)
        assert letters, f"{row_id}: колона STRIDE трябва да съдържа поне една от буквите S, T, R, I, D, E"
        assert len(element) >= 3, f"{row_id}: посочете елемента от DFD"
        assert len(threat) >= 10, f"{row_id}: опишете заплахата по-подробно"
        assert len(mitigation) >= 10, f"{row_id}: опишете контрамярката по-подробно"
        assert status, f"{row_id}: попълнете статус / проверка"
        coverage |= letters
    return coverage


def test_threat_model_has_no_placeholders():
    text = _without_html_comments(_text())
    left = [line.strip() for line in text.splitlines() if "TODO" in line]
    assert not left, "има незавършени полета (TODO):\n" + "\n".join(left[:10])


def test_threat_model_has_dfd_with_trust_boundary():
    blocks = re.findall(r"```mermaid(.*?)```", _text(), flags=re.S)
    assert blocks, "липсва DFD като ```mermaid блок"
    # Mermaid коментарите (%%) не се броят.
    blocks = ["\n".join(ln for ln in b.splitlines() if not ln.strip().startswith("%%")) for b in blocks]
    assert any(re.search(r"^\s*subgraph\b", block, flags=re.M) for block in blocks), \
        "DFD трябва да показва поне една граница на доверие (Mermaid subgraph)"
    assert any(block.count("-->") + block.count("-.->") + block.count("==>") >= 4 for block in blocks), \
        "DFD трябва да показва потоците на данни (поне 4 стрелки)"


def test_core_stride_table_covers_all_categories():
    rows = _table_after("<!-- STRIDE-TABLE:core -->", _text())
    assert len(rows) >= 8, f"основната таблица трябва да има поне 8 заплахи (има {len(rows)})"
    coverage = _validated(rows, "STRIDE-TABLE:core")
    missing = STRIDE - coverage
    assert not missing, f"липсват заплахи за: {', '.join(sorted(missing))}"


def test_ai_extension_table():
    rows = _table_after("<!-- STRIDE-TABLE:ai -->", _text())
    assert len(rows) >= 4, f"таблицата за AI асистента трябва да има поне 4 заплахи (има {len(rows)})"
    coverage = _validated(rows, "STRIDE-TABLE:ai")
    assert len(coverage) >= 4, f"AI таблицата трябва да покрива поне 4 букви от STRIDE (покрива: {sorted(coverage)})"
