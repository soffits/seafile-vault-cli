import email
import hashlib
import json
import re
from urllib.parse import unquote

import httpx
import pytest

from seafile_vault_cli import cli
from seafile_vault_cli.client import (
    PathSecurityError,
    PermissionMode,
    RemoteExistsError,
    RemoteNotFoundError,
    SeafileVaultClient,
    SeafileVaultError,
    UploadUnconfirmedError,
)

SERVER = "https://seafile.example.com"
REPO_ID = "11111111-2222-3333-4444-555555555555"


class FakeSeafile:
    def __init__(self, files=None, folders=()):
        self.clock = 0
        self.entries = {"/": None}
        for folder in folders:
            self.entries[folder] = None
        for path, content in (files or {}).items():
            self.store(path, content)
        self.partial = {}
        self.upload_requests = 0
        self.before_commit = lambda: None
        self.lose_final_responses = 0
        self.lost_response = httpx.ReadTimeout("lost the answer")
        self.fail_file_info = False
        self.discard_commits = False
        self.reports_names = True

    def store(self, path, content):
        self.clock += 1
        self.entries[path] = (content, f"2026-01-01T00:00:{self.clock:02d}+00:00")

    def content(self, path):
        return self.entries[path][0]

    def children(self, folder):
        prefix = folder.rstrip("/") + "/"
        return {path.removeprefix(prefix): path for path in self.entries if path != "/" and path.rpartition("/")[0] + "/" == prefix}

    def describe(self, path):
        content, mtime = self.entries[path]
        return {"id": hashlib.sha1(content).hexdigest(), "mtime": mtime, "size": len(content)}

    def __call__(self, request):
        route = request.url.path.rstrip("/").rpartition("/")[2]
        path = request.url.params.get("path") or request.url.params.get("p")
        if "upload-api" in request.url.path:
            return self.upload(request)
        if route in {"dir", "upload-link"} and self.entries.get(path, b"") is not None:
            return httpx.Response(404, json={"error_msg": "Folder not found."})
        if route == "dir":
            dirents = []
            for name, child in self.children(path).items():
                if self.entries[child] is None:
                    dirents.append({"type": "dir", "name": name})
                else:
                    dirents.append({"type": "file", "name": name, **self.describe(child)})
            return httpx.Response(200, json={"dirent_list": dirents})
        if route == "upload-link":
            return httpx.Response(200, json=f"{SERVER}/seafhttp/upload-api/token?replace={request.url.params['replace']}")
        if route == "file" and self.fail_file_info:
            return httpx.Response(500, text="broken")
        if route == "file":
            if self.entries.get(path) is None:
                return httpx.Response(404, json={"error_msg": "File not found."})
            info = self.describe(path)
            info["obj_id"] = info.pop("id")
            return httpx.Response(200, json=info)
        if route == "repo-info":
            return httpx.Response(200, json={"repo_id": REPO_ID})
        if route == "file-uploaded-bytes":
            key = (request.url.params["parent_dir"], request.url.params["file_name"])
            return httpx.Response(200, json={"uploadedBytes": len(self.partial.get(key, b""))})
        raise AssertionError(request.url)

    def upload(self, request):
        self.upload_requests += 1
        header = f"Content-Type: {request.headers['content-type']}\r\n\r\n".encode()
        parts = {}
        for part in email.message_from_bytes(header + request.read()).get_payload():
            parts[part.get_param("name", header="content-disposition")] = part
        parent = parts["parent_dir"].get_payload(decode=True).decode()
        replace = parts["replace"].get_payload(decode=True) == b"1"
        content = parts["file"].get_payload(decode=True)
        name = parts["file"].get_filename()
        if "content-range" in request.headers:
            name = unquote(request.headers["content-disposition"].split('"')[1])
            start, end, total = map(int, re.findall(r"\d+", request.headers["content-range"]))
            content = self.partial.get((parent, name), b"")[:start] + content
            if end + 1 < total:
                self.partial[(parent, name)] = content
                return httpx.Response(200, json={"success": True})
            self.partial.pop((parent, name), None)
        self.before_commit()
        stored = name
        if not replace:
            stem, dot, extension = name.rpartition(".")
            stem, extension = (stem, dot + extension) if dot else (name, "")
            number = 0
            while stored in self.children(parent):
                number += 1
                stored = f"{stem} ({number}){extension}"
        if not self.discard_commits:
            self.store(f"{parent.rstrip('/')}/{stored}", content)
        if self.lose_final_responses:
            self.lose_final_responses -= 1
            if isinstance(self.lost_response, Exception):
                raise self.lost_response
            return self.lost_response
        if self.reports_names and "ret-json" in request.url.params:
            return httpx.Response(200, json=[{"name": stored, "id": hashlib.sha1(content).hexdigest(), "size": len(content)}])
        return httpx.Response(200, text=hashlib.sha1(content).hexdigest())


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr("seafile_vault_cli.client.time.sleep", lambda _seconds: None)


@pytest.fixture
def local(tmp_path):
    path = tmp_path / "game.bin"
    path.write_bytes(b"new-content")
    return path


@pytest.fixture(params=["repo_token", "account_token"])
def connect(request):
    credentials = {"repo_token": "repo-token"}
    if request.param == "account_token":
        credentials = {"account_token": "account-token", "repo_id": REPO_ID}

    def make(server):
        return SeafileVaultClient(
            SERVER,
            **credentials,
            permission_mode=PermissionMode.READ_WRITE,
            upload_chunk_size=4,
            http_client=httpx.Client(transport=httpx.MockTransport(server)),
        )

    return make


both_modes = pytest.mark.parametrize("mode", ["single", "chunked"])


@both_modes
@pytest.mark.parametrize("destination", ["/games/Some Game/", "/games/Some Game"])
def test_upload_into_an_existing_folder_keeps_the_local_name(connect, local, mode, destination):
    server = FakeSeafile(folders=["/games", "/games/Some Game"])
    result = connect(server).upload_file_path(local, destination, upload_mode=mode)
    assert result["remote_path"] == "/games/Some Game/game.bin"
    assert result["remote_parent_dir"] == "/games/Some Game"
    assert result["remote_name"] == "game.bin"
    assert server.content("/games/Some Game/game.bin") == b"new-content"
    assert list(server.children("/games")) == ["Some Game"]


def test_upload_into_the_library_root(connect, local):
    server = FakeSeafile()
    assert connect(server).upload_file_path(local, "/")["remote_path"] == "/game.bin"
    assert server.content("/game.bin") == b"new-content"


@both_modes
def test_upload_to_a_new_file_path_uses_that_name(connect, local, mode):
    server = FakeSeafile(folders=["/games"])
    assert connect(server).upload_file_path(local, "/games/other.bin", upload_mode=mode)["remote_path"] == "/games/other.bin"
    assert server.content("/games/other.bin") == b"new-content"


@pytest.mark.parametrize(
    ("destination", "error", "message"),
    [
        ("/missing/", RemoteNotFoundError, "mkdir --parents"),
        ("/taken.bin/", PathSecurityError, "is a file"),
        ("/missing/file.bin", SeafileVaultError, "404"),
    ],
)
def test_an_unusable_destination_fails_before_sending(connect, local, destination, error, message):
    server = FakeSeafile({"/taken.bin": b"old"})
    with pytest.raises(error, match=message):
        connect(server).upload_file_path(local, destination)
    assert server.upload_requests == 0


@both_modes
@pytest.mark.parametrize("destination", ["/games/", "/games/game.bin"])
def test_a_taken_name_fails_before_sending_without_overwrite(connect, local, mode, destination):
    server = FakeSeafile({"/games/game.bin": b"old"}, folders=["/games"])
    with pytest.raises(
        RemoteExistsError, match=r"/games/game\.bin \(3 bytes, 11 bytes in the local file\).*nothing was uploaded.*--overwrite"
    ):
        connect(server).upload_file_path(local, destination, upload_mode=mode)
    assert server.upload_requests == 0
    assert server.content("/games/game.bin") == b"old"


@both_modes
@pytest.mark.parametrize("destination", ["/games/", "/games/game.bin"])
@pytest.mark.parametrize("old", [b"old", b"old-content"])
def test_overwrite_replaces_the_file(connect, local, mode, destination, old):
    server = FakeSeafile({"/games/game.bin": old}, folders=["/games"])
    result = connect(server).upload_file_path(local, destination, overwrite=True, upload_mode=mode)
    assert result["remote_path"] == "/games/game.bin"
    assert server.content("/games/game.bin") == b"new-content"
    assert list(server.children("/games")) == ["game.bin"]


@pytest.mark.parametrize("overwrite", [False, True])
def test_a_folder_with_the_file_name_is_never_replaced(connect, local, overwrite):
    server = FakeSeafile({"/games/game.bin/keep.txt": b"keep"}, folders=["/games", "/games/game.bin"])
    with pytest.raises(RemoteExistsError, match="never replaces a folder"):
        connect(server).upload_file_path(local, "/games/", overwrite=overwrite)
    assert server.upload_requests == 0
    assert server.content("/games/game.bin/keep.txt") == b"keep"


@both_modes
def test_a_server_side_rename_is_reported_with_the_stored_name(connect, local, mode):
    server = FakeSeafile(folders=["/games"])
    server.before_commit = lambda: server.store("/games/game.bin", b"raced")
    with pytest.raises(UploadUnconfirmedError) as caught:
        connect(server).upload_file_path(local, "/games/", upload_mode=mode)
    message = str(caught.value)
    assert "stored it as /games/game (1).bin instead of /games/game.bin" in message
    assert "'game.bin' (5 bytes" in message
    assert "'game (1).bin' (11 bytes" in message
    assert "instead of uploading again" in message


@both_modes
def test_an_upload_that_is_not_visible_lists_what_the_server_has(connect, local, mode):
    server = FakeSeafile({"/games/game (3).bin": b"earlier", "/games/unrelated.bin": b"x"}, folders=["/games"])
    server.reports_names = False
    server.discard_commits = True
    with pytest.raises(UploadUnconfirmedError) as caught:
        connect(server).upload_file_path(local, "/games/", upload_mode=mode)
    message = str(caught.value)
    assert "accepted all 11 bytes, but /games/game.bin is not visible" in message
    assert "'game (3).bin' (7 bytes" in message
    assert "unrelated" not in message
    assert "before uploading again" in message


@both_modes
def test_overwrite_that_left_the_old_content_is_not_reported_as_success(connect, local, mode):
    server = FakeSeafile({"/games/game.bin": b"old-content"}, folders=["/games"])
    server.discard_commits = True
    with pytest.raises(UploadUnconfirmedError, match="holds different content"):
        connect(server).upload_file_path(local, "/games/", overwrite=True, upload_mode=mode)


@both_modes
@pytest.mark.parametrize("overwrite", [False, True])
@pytest.mark.parametrize("lost_response", [httpx.ReadTimeout("lost the answer"), httpx.Response(504)])
def test_a_lost_final_answer_is_settled_by_looking_at_the_server(connect, local, mode, overwrite, lost_response):
    server = FakeSeafile({"/games/game.bin": b"old-content"} if overwrite else {}, folders=["/games"])
    server.lose_final_responses = 1
    server.lost_response = lost_response
    connect(server).upload_file_path(local, "/games/", overwrite=overwrite, upload_mode=mode)
    assert server.content("/games/game.bin") == b"new-content"
    assert server.upload_requests == (1 if mode == "single" else 3)


@both_modes
def test_a_lost_final_answer_does_not_take_the_old_file_for_the_new_one(connect, local, mode):
    server = FakeSeafile({"/games/game.bin": b"old-content"}, folders=["/games"])
    server.lose_final_responses = 9
    server.discard_commits = True
    with pytest.raises(UploadUnconfirmedError, match=r"on the server, /games has 'game\.bin' \(11 bytes"):
        connect(server).upload_file_path(local, "/games/", overwrite=True, upload_mode=mode)


@both_modes
def test_a_check_that_cannot_run_warns_against_uploading_again(connect, local, mode):
    server = FakeSeafile(folders=["/games"])
    server.fail_file_info = True
    with pytest.raises(UploadUnconfirmedError, match="could not check whether /games/game.bin was stored.*before uploading again"):
        connect(server).upload_file_path(local, "/games/", upload_mode=mode)


def test_decomposed_unicode_names_match_the_composed_names_the_server_stores(connect, tmp_path):
    local = tmp_path / "Cafe\u0301.bin"
    local.write_bytes(b"new")
    server = FakeSeafile({"/menu\u00e9/Caf\u00e9.bin": b"old"}, folders=["/menu\u00e9"])
    with pytest.raises(RemoteExistsError):
        connect(server).upload_file_path(local, "/menue\u0301/")
    assert server.upload_requests == 0


def test_writing_bytes_follows_the_same_rules(connect):
    server = FakeSeafile({"/docs/note.md": b"old"}, folders=["/docs"])
    client = connect(server)
    with pytest.raises(PathSecurityError, match="a file path is required"):
        client.write_text_file("/docs/", "new")
    with pytest.raises(RemoteExistsError):
        client.write_text_file("/docs/note.md", "new")
    assert server.upload_requests == 0
    client.write_text_file("/docs/note.md", "new", overwrite=True)
    assert server.content("/docs/note.md") == b"new"


def test_cli_reports_upload_errors_with_their_own_codes(monkeypatch, capsys, connect, local):
    server = FakeSeafile({"/games/game.bin": b"old"}, folders=["/games"])
    monkeypatch.setattr(cli.SeafileVaultClient, "from_env", lambda: connect(server))
    assert cli.main(["upload", str(local), "/games/"]) == cli.EXIT_SEAFILE
    assert json.loads(capsys.readouterr().err)["error"]["code"] == "remote_exists"
    server.discard_commits = True
    assert cli.main(["upload", str(local), "/games/", "--overwrite"]) == cli.EXIT_SEAFILE
    assert json.loads(capsys.readouterr().err)["error"]["code"] == "upload_unconfirmed"
