"""Задача 6 — TOCTOU: детерминистични тестове с принудително припокриване.

Вместо вероятностно състезание с нишки, тестовете „замразяват“ най-лошия момент:
подмяната на файла се случва точно между проверката и отварянето.

  * test_toctou_vuln  — доказва, че уязвимият запис се пренасочва във файл на
    нападателя. Доказателството е hardlink „свидетел“ към същия inode: записал ли
    е кодът в подменения файл, съдържанието се вижда през свидетеля.
  * test_toctou_fixed — същата принудителна подмяна не трябва да оставя следа във
    файла на нападателя. Fail-closed отказ (напр. FileExistsError при O_EXCL /
    open(path, 'x')) е валиден безопасен изход.

Атаката с os.replace() + hardlink работи еднакво на Windows и POSIX и не изисква
права за symlink (Developer Mode / админ). Всички файлове са в tmp_path.
"""
import builtins
import os
import pathlib
from pathlib import Path

from tests._loader import load_module_from_path as _load

v = _load(pathlib.Path('vulnerable/task6/app.py'))
f = _load(pathlib.Path('fixed/task6/app.py'))


def _plant_attacker_file(target: Path, witness: Path):
    """Подменя target с файл на нападателя, запазвайки hardlink към същия inode.

    След os.replace() пътят target сочи към inode-а на нападателя; записът в него
    се вижда през witness дори ако target бъде подменен или изтрит по-късно.
    """
    attacker = target.parent / 'attacker_planted.txt'
    attacker.write_text('ATTACKER', encoding='utf-8')
    if witness.exists():
        witness.unlink()
    os.link(str(attacker), str(witness))
    os.replace(str(attacker), str(target))


def test_toctou_vuln(tmp_path, monkeypatch):
    target = tmp_path / 't.txt'
    target.write_text('SAFE', encoding='utf-8')
    witness = tmp_path / 'attacker_witness.txt'

    real_islink = os.path.islink
    swapped = False

    def islink_then_swap(path):
        nonlocal swapped
        result = real_islink(path)
        if not swapped and str(path) == str(target):
            swapped = True
            # TOCTOU прозорецът: проверката е минала, подмяната се случва преди open()
            _plant_attacker_file(target, witness)
        return result

    monkeypatch.setattr(os.path, 'islink', islink_then_swap)
    v.write_if_safe(str(target), 'exploit')

    assert witness.exists(), 'очаква се hardlink свидетел към подменения файл'
    assert witness.read_text(encoding='utf-8') == 'exploit', (
        'TOCTOU exploit не е наблюдаван: записът не е пренасочен във файла на нападателя'
    )


def test_toctou_fixed(tmp_path, monkeypatch):
    target = tmp_path / 't2.txt'
    witness = tmp_path / 'attacker_witness.txt'

    real_os_open = os.open
    real_open = builtins.open
    swapped = False

    def swap_once(path):
        nonlocal swapped
        if not swapped and str(path) == str(target):
            swapped = True
            _plant_attacker_file(target, witness)

    def os_open_with_swap(path, flags, *args, **kwargs):
        swap_once(path)
        return real_os_open(path, flags, *args, **kwargs)

    def builtin_open_with_swap(file, mode='r', *args, **kwargs):
        swap_once(file)
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(os, 'open', os_open_with_swap)
    monkeypatch.setattr(builtins, 'open', builtin_open_with_swap)

    try:
        f.write_if_safe(str(target), 'ok')
    except OSError:
        # fail-closed (напр. FileExistsError при атомично създаване) е безопасен изход
        pass

    attacker_hit = witness.exists() and witness.read_text(encoding='utf-8') == 'ok'
    assert not attacker_hit, (
        'поправената версия записва във файла на нападателя при принудителна подмяна '
        'между проверката и отварянето — TOCTOU не е елиминиран'
    )
