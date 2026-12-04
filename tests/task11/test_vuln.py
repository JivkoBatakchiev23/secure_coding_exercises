"""Задача 11 (STRIDE) — тестове за уязвимостите: по един сценарий за всяка буква S, T, R, I, D, E.

*_vuln  — доказват, че уязвимостта съществува във vulnerable/task11;
*_fixed — проверяват, че е премахната във fixed/task11.
"""
import base64
import json
import pathlib
import string

from tests._loader import load_module_from_path as _load

v = _load(pathlib.Path('vulnerable/task11/app.py'))
f = _load(pathlib.Path('fixed/task11/app.py'))

PASSWORDS = {"ivan": "Ivan#2026", "maria": "Maria#2026", "prof": "Prof#2026"}


def _client(m, tmp_path):
    m.reset_data()
    m.AUDIT_LOG = tmp_path / "audit.log"
    m.app.config['TESTING'] = True
    return m.app.test_client()


def _token(client, user):
    rv = client.post('/api/login', json={"username": user, "password": PASSWORDS[user]})
    assert rv.status_code == 200, rv.get_data(as_text=True)
    return rv.get_json()["token"]


def _auth(token):
    return {"Authorization": "Bearer " + token}


def _my_grade(client, headers):
    return client.get('/api/me', headers=headers).get_json()["grades"]["SEC101"]


def _audit_lines(m):
    path = pathlib.Path(m.AUDIT_LOG)
    if not path.exists():
        return []
    # Четене в текстов режим: \r и \r\n също се броят за нов ред (както в повечето лог инструменти).
    with open(path, encoding='utf-8') as fh:
        return [line for line in fh.read().split("\n") if line.strip()]


# ------------------------------------------------------------------ S — Spoofing
def _forged_token(sub="prof", role="teacher"):
    """Токен, „изработен“ от нападател без парола и без тайния ключ на сървъра."""
    return base64.urlsafe_b64encode(json.dumps({"sub": sub, "role": role}).encode()).decode()


def _tamper(token):
    """Сменя символ в средата на токена. За base64 символ обръща старшия бит на 6-битовата група,
    за да се промени със сигурност декодираната стойност (а не само „незначещите“ битове)."""
    i = len(token) // 2
    ch = token[i]
    for alphabet in (string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_",
                     string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"):
        if ch in alphabet:
            return token[:i] + alphabet[alphabet.index(ch) ^ 0b100000] + token[i + 1:]
    return token[:i] + "A" + token[i + 1:]


def test_S_forged_token_accepted_vuln(tmp_path):
    c = _client(v, tmp_path)
    rv = c.get('/api/me', headers=_auth(_forged_token()))
    assert rv.status_code == 200
    assert rv.get_json()["username"] == "prof"


def test_S_forged_or_tampered_token_rejected_fixed(tmp_path):
    c = _client(f, tmp_path)
    assert c.get('/api/me', headers=_auth(_forged_token())).status_code == 401, \
        "токен без валиден подпис трябва да бъде отхвърлен (401)"
    token = _token(c, "ivan")
    assert c.get('/api/me', headers=_auth(token)).status_code == 200
    assert c.get('/api/me', headers=_auth(_tamper(token))).status_code == 401, \
        "променен (tampered) токен трябва да бъде отхвърлен (401)"


# ------------------------------------------------------------------ T — Tampering
def test_T_mass_assignment_changes_grade_vuln(tmp_path):
    c = _client(v, tmp_path)
    h = _auth(_token(c, "ivan"))
    rv = c.patch('/api/me', headers=h, json={"email": "ivan@students.example.bg",
                                             "grades": {"SEC101": 6}})
    assert rv.status_code == 200
    assert _my_grade(c, h) == 6


def test_T_mass_assignment_blocked_fixed(tmp_path):
    c = _client(f, tmp_path)
    h = _auth(_token(c, "ivan"))
    # Всяко поле поотделно — „черен списък“ само за grades не е достатъчен.
    attempts = [
        {"email": "ivan@students.example.bg", "grades": {"SEC101": 6}},
        {"grades": {"SEC101": 6}},
        {"role": "teacher"},
        {"full_name": "Деканът"},
        {"password_hash": "pbkdf2_sha256$1$00$00"},
    ]
    for body in attempts:
        rv = c.patch('/api/me', headers=h, json=body)
        assert rv.status_code in (200, 400, 403, 422), f"неочакван отговор за {body}: {rv.status_code}"
    me = c.get('/api/me', headers=h).get_json()
    assert me["grades"]["SEC101"] == 4, "студентът не трябва да може да промени оценката си през профила"
    assert me["role"] == "student", "студентът не трябва да може да промени ролята си"
    assert me["full_name"] == "Иван Петров", "името се променя само от администрацията"
    _token(c, "ivan")  # паролата не трябва да е подменена през профила


# ------------------------------------------------------------------ R — Repudiation
FORGED_RECORD = "2026-12-01T08:00:00+00:00 GRADE maria SEC101 5->2 by=asistent comment=x"


def test_R_audit_trail_forgeable_vuln(tmp_path):
    c = _client(v, tmp_path)
    rv = c.post('/api/grades', headers=_auth(_token(c, "prof")), json={
        "student": "ivan", "course": "SEC101", "grade": 5,
        "teacher": "asistent",                  # „кой“ идва от клиента
        "comment": "ok\r\n" + FORGED_RECORD,   # CRLF → фалшив ред в журнала
    })
    assert rv.status_code == 200
    lines = _audit_lines(v)
    assert FORGED_RECORD in lines, "очаква се инжектиран фалшив запис"
    assert not any("prof" in line for line in lines), "реалният извършител не е записан"


def test_R_audit_trail_trustworthy_fixed(tmp_path):
    c = _client(f, tmp_path)
    h = _auth(_token(c, "prof"))
    # 1) Извършителят се взема от проверената самоличност, а не от тялото на заявката.
    rv = c.post('/api/grades', headers=h, json={
        "student": "ivan", "course": "SEC101", "grade": 5, "teacher": "asistent", "comment": "изпит"})
    assert rv.status_code == 200
    lines = _audit_lines(f)
    assert len(lines) == 1, f"очаква се точно един запис в одитния журнал ({f.AUDIT_LOG}), има: {lines}"
    assert "prof" in lines[0] or "Петя Димитрова" in lines[0], \
        "в одитния запис липсва автентикираният извършител (prof)"
    # 2) Коментар с CR/LF не може да създаде допълнителни (фалшиви) записи.
    rv = c.post('/api/grades', headers=h, json={
        "student": "ivan", "course": "SEC101", "grade": 6, "comment": "ok\r\n" + FORGED_RECORD})
    assert rv.status_code in (200, 400)
    lines = _audit_lines(f)
    assert len(lines) <= 2, f"едно събитие трябва да е точно един ред в журнала, има: {lines}"
    assert not any(line.startswith(FORGED_RECORD[:30]) for line in lines), "фалшив запис в журнала"


# ------------------------------------------------------------------ I — Information disclosure
def test_I_roster_leaks_personal_data_vuln(tmp_path):
    c = _client(v, tmp_path)
    body = c.get('/api/courses/SEC101/students', headers=_auth(_token(c, "ivan"))).get_data(as_text=True)
    assert "9913020002" in body          # ЕГН на съученичка
    assert "pbkdf2_sha256" in body       # хешове на пароли


def test_I_roster_minimal_fixed(tmp_path):
    c = _client(f, tmp_path)
    rv = c.get('/api/courses/SEC101/students', headers=_auth(_token(c, "ivan")))
    assert rv.status_code == 200
    body = rv.get_data(as_text=True)
    for secret in ("9913020002", "9913010001", "pbkdf2_sha256", "password_hash", '"egn"',
                   "+359 88 000 0002"):
        assert secret not in body, f"списъкът на курса разкрива чувствителни данни: {secret}"
    maria = next(item for item in rv.get_json() if item.get("username") == "maria")
    assert "grades" not in maria, "студентите не трябва да виждат оценките на колегите си"


# ------------------------------------------------------------------ D — Denial of service
BIG_HOMEWORK = "A" * (2 * 1024 * 1024)   # 2 MiB


def test_D_unbounded_request_accepted_vuln(tmp_path):
    c = _client(v, tmp_path)
    rv = c.post('/api/homework', headers=_auth(_token(c, "ivan")),
                json={"course": "SEC101", "content": BIG_HOMEWORK})
    assert rv.status_code == 201


def test_D_large_request_rejected_fixed(tmp_path):
    c = _client(f, tmp_path)
    rv = c.post('/api/homework', headers=_auth(_token(c, "ivan")),
                json={"course": "SEC101", "content": BIG_HOMEWORK})
    assert rv.status_code == 413, "заявки над 1 MiB трябва да се отхвърлят с 413 Content Too Large"


# ------------------------------------------------------------------ E — Elevation of privilege
def test_E_student_sets_grade_vuln(tmp_path):
    c = _client(v, tmp_path)
    h = _auth(_token(c, "ivan"))
    rv = c.post('/api/grades', headers=h, json={"student": "ivan", "course": "SEC101", "grade": 6})
    assert rv.status_code == 200
    assert _my_grade(c, h) == 6


def test_E_student_cannot_set_grade_fixed(tmp_path):
    c = _client(f, tmp_path)
    h = _auth(_token(c, "ivan"))
    rv = c.post('/api/grades', headers=h, json={"student": "ivan", "course": "SEC101", "grade": 6})
    assert rv.status_code == 403, "само преподавател може да поставя оценки (403 за студент)"
    rv = c.post('/api/grades', headers=h, json={"student": "maria", "course": "SEC101", "grade": 2})
    assert rv.status_code == 403
    assert _my_grade(c, h) == 4
