"""Задача 11 (STRIDE) — функционални тестове: трябва да минават и за vulnerable, и за fixed."""
import pathlib

import pytest

from tests._loader import load_module_from_path as _load

v = _load(pathlib.Path('vulnerable/task11/app.py'))
f = _load(pathlib.Path('fixed/task11/app.py'))

PASSWORDS = {"ivan": "Ivan#2026", "maria": "Maria#2026", "prof": "Prof#2026"}


@pytest.fixture(params=[v, f], ids=["vulnerable", "fixed"])
def mod(request, tmp_path):
    m = request.param
    m.reset_data()
    m.AUDIT_LOG = tmp_path / "audit.log"
    m.app.config['TESTING'] = True
    return m


def _login(client, user):
    rv = client.post('/api/login', json={"username": user, "password": PASSWORDS[user]})
    assert rv.status_code == 200, rv.get_data(as_text=True)
    token = rv.get_json()["token"]
    assert isinstance(token, str) and token
    return {"Authorization": "Bearer " + token}


def _audit_lines(m):
    path = pathlib.Path(m.AUDIT_LOG)
    if not path.exists():
        return []
    with open(path, encoding='utf-8') as fh:
        return [line for line in fh.read().split("\n") if line.strip()]


def test_login(mod):
    c = mod.app.test_client()
    _login(c, "ivan")
    assert c.post('/api/login', json={"username": "ivan", "password": "грешна"}).status_code == 401
    assert c.post('/api/login', json={"username": "nobody", "password": "x"}).status_code == 401


def test_me_requires_login(mod):
    c = mod.app.test_client()
    assert c.get('/api/me').status_code == 401
    rv = c.get('/api/me', headers=_login(c, "ivan"))
    assert rv.status_code == 200
    me = rv.get_json()
    assert me["username"] == "ivan"
    assert me["role"] == "student"
    assert me["grades"]["SEC101"] == 4


def test_update_own_contacts(mod):
    c = mod.app.test_client()
    h = _login(c, "ivan")
    rv = c.patch('/api/me', headers=h, json={"email": "ivan.new@students.example.bg",
                                             "phone": "+359 88 111 2222"})
    assert rv.status_code == 200
    me = c.get('/api/me', headers=h).get_json()
    assert me["email"] == "ivan.new@students.example.bg"
    assert me["phone"] == "+359 88 111 2222"


def test_course_roster_lists_classmates(mod):
    c = mod.app.test_client()
    rv = c.get('/api/courses/SEC101/students', headers=_login(c, "ivan"))
    assert rv.status_code == 200
    roster = rv.get_json()
    assert isinstance(roster, list)
    by_name = {item.get("username"): item for item in roster}
    assert set(by_name) == {"ivan", "maria"}
    assert by_name["maria"]["full_name"] == "Мария Георгиева"


def test_teacher_sets_grade_and_it_is_audited(mod):
    c = mod.app.test_client()
    rv = c.post('/api/grades', headers=_login(c, "prof"),
                json={"student": "ivan", "course": "SEC101", "grade": 5, "comment": "поправителен изпит"})
    assert rv.status_code == 200
    assert c.get('/api/me', headers=_login(c, "ivan")).get_json()["grades"]["SEC101"] == 5
    lines = _audit_lines(mod)
    assert len(lines) == 1, f"очаква се точно един запис в одитния журнал ({mod.AUDIT_LOG}), има: {lines}"
    assert "ivan" in lines[0] and "SEC101" in lines[0]


def test_invalid_grade_rejected(mod):
    c = mod.app.test_client()
    h = _login(c, "prof")
    for bad in (7, 1, "6", 5.5, True):
        rv = c.post('/api/grades', headers=h, json={"student": "ivan", "course": "SEC101", "grade": bad})
        assert rv.status_code == 400, f"оценка {bad!r} трябва да бъде отхвърлена"


def test_submit_homework(mod):
    c = mod.app.test_client()
    rv = c.post('/api/homework', headers=_login(c, "ivan"),
                json={"course": "SEC101", "content": "Threat model на Е-дневник, версия 1"})
    assert rv.status_code == 201
    assert rv.get_json()["status"] == "submitted"
