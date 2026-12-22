import re
import socket

import pytest

from certmate_clone import clock, create_app

PASSWORD = "correct horse battery"
DAY = 86400


@pytest.fixture(autouse=True)
def no_internet(monkeypatch):
    """Any connection that leaves this machine is a bug in the tests."""
    real = socket.socket.connect

    def connect(self, address):
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"tests must stay offline, but tried {address}")
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


@pytest.fixture
def now(monkeypatch):
    """A clock the test can move: now.move(days=3)."""
    class Clock:
        value = clock.now()

        def move(self, days=0, seconds=0):
            self.value += int(days * DAY + seconds)

    it = Clock()
    monkeypatch.setattr(clock, "now", lambda: it.value)
    return it


class Person:
    """A browser with cookies that sends the page's CSRF token, as the real pages do."""

    def __init__(self, app):
        self.app, self.http, self.csrf = app, app.test_client(), None

    def token(self, path):
        page = self.http.get(path).text
        found = re.search(r'name="(?:csrf_token" value|csrf-token" content)="([0-9a-f]{64})"', page)
        return found.group(1)

    def setup(self, username="admin", password=PASSWORD):
        answer = self.http.post("/setup", data={"csrf_token": self.token("/setup"), "username": username,
                                                "password": password, "repeat": password})
        assert answer.status_code == 302, answer.text
        self.csrf = self.token("/")
        return self

    def login(self, username, password=PASSWORD):
        answer = self.http.post("/login", data={"csrf_token": self.token("/login"), "username": username, "password": password})
        if answer.status_code == 302:
            self.csrf = self.token("/")
        return answer

    def call(self, method, path, json=None, **kwargs):
        headers = {"X-CSRF-Token": self.csrf, **kwargs.pop("headers", {})}
        return self.http.open(path, method=method, json=json, headers=headers, **kwargs)

    def get(self, path):
        return self.call("GET", path)

    def post(self, path, json=None):
        return self.call("POST", path, json if json is not None else {})

    def certificate(self, name="www.example.com", **more):
        answer = self.post("/api/certificates", {"common_name": name, "key_type": "ecdsa-p256", **more})
        assert answer.status_code == 201, answer.text
        return answer.get_json()


@pytest.fixture
def fresh(tmp_path):
    """The app before its first run."""
    return create_app(DATA_DIR=tmp_path / "data", MASTER_KEY=None, KEY_FILE=None, WEBHOOK_WAIT=True, PROBE_TIMEOUT=2.0)


@pytest.fixture
def admin(fresh):
    return Person(fresh).setup()


@pytest.fixture
def app(admin):
    return admin.app


@pytest.fixture
def db(app):
    connection = app.core.connect()
    yield connection
    connection.close()


@pytest.fixture
def people(admin):
    """One signed-in person for each role."""
    found = {"admin": admin}
    for role in ("viewer", "operator"):
        assert admin.post("/api/users", {"username": role, "password": PASSWORD, "role": role}).status_code == 201
        found[role] = Person(admin.app)
        assert found[role].login(role).status_code == 302
    return found
