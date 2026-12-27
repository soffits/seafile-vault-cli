import http.server
import json
import logging
import shutil
import ssl
import subprocess
import sys
import threading
from contextlib import contextmanager

import httpx
import pytest

from seafile_vault_cli.client import SeafileVaultClient
from seafile_vault_cli.connect_override import ConnectOverrideTransport, enable_notes

SERVER = "https://seafile.example.com"
PRIVATE = "100.64.0.10"


class ScriptedTransport(httpx.BaseTransport):
    def __init__(self, unreachable=(), error=httpx.ConnectTimeout):
        self.unreachable = set(unreachable)
        self.error = error
        self.calls = []

    def handle_request(self, request):
        host = request.url.host
        body = b"".join(request.stream)
        self.calls.append((host, request))
        if host in self.unreachable:
            raise self.error("did not answer")
        return httpx.Response(200, content=body or b"ok", request=request)

    def hosts(self):
        return [host for host, _ in self.calls]


def _send(transport, url=SERVER + "/api/x?y=1", method="GET", **kwargs):
    return transport.handle_request(httpx.Request(method, url, extensions={"timeout": {"connect": 30.0, "read": 30.0}}, **kwargs))


def test_override_swaps_host_keeps_host_header_and_sets_sni():
    inner = ScriptedTransport()
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    _send(transport)
    (host, request) = inner.calls[0]
    assert host == PRIVATE
    assert request.url.path == "/api/x"
    assert request.url.query == b"y=1"
    assert request.headers["host"] == "seafile.example.com"
    assert request.extensions["sni_hostname"] == "seafile.example.com"


def test_override_keeps_port_and_formats_ipv6():
    inner = ScriptedTransport()
    transport = ConnectOverrideTransport("https://seafile.example.com:8443", ["2001:db8::1"], inner=inner)
    _send(transport, "https://seafile.example.com:8443/x")
    (_, request) = inner.calls[0]
    assert str(request.url) == "https://[2001:db8::1]:8443/x"
    assert request.headers["host"] == "seafile.example.com:8443"


def test_plain_http_gets_no_sni_extension():
    inner = ScriptedTransport()
    transport = ConnectOverrideTransport("http://seafile.example.com", [PRIVATE], inner=inner)
    _send(transport, "http://seafile.example.com/x")
    assert "sni_hostname" not in inner.calls[0][1].extensions


def test_other_hosts_and_ports_are_not_redirected():
    inner = ScriptedTransport()
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    _send(transport, "https://other.example.com/x")
    _send(transport, "https://seafile.example.com:8443/x")
    _send(transport, "http://seafile.example.com/x")
    assert inner.hosts() == ["other.example.com", "seafile.example.com", "seafile.example.com"]
    assert all("sni_hostname" not in request.extensions for _, request in inner.calls)


def test_host_match_ignores_case():
    inner = ScriptedTransport()
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    _send(transport, "https://Seafile.Example.COM/x")
    assert inner.hosts() == [PRIVATE]


@pytest.mark.parametrize(("client_connect", "expected"), [(30.0, 3.0), (1.0, 1.0)])
def test_connect_timeout_is_short_for_the_override_only(client_connect, expected):
    inner = ScriptedTransport(unreachable={PRIVATE})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    transport.handle_request(httpx.Request("GET", SERVER + "/x", extensions={"timeout": {"connect": client_connect, "read": 30.0}}))
    override_request, public_request = inner.calls[0][1], inner.calls[1][1]
    assert override_request.extensions["timeout"]["connect"] == expected
    assert override_request.extensions["timeout"]["read"] == 30.0
    assert public_request.extensions["timeout"]["connect"] == client_connect


@pytest.mark.parametrize("error", [httpx.ConnectTimeout, httpx.ConnectError])
def test_unreachable_address_falls_back_to_public_route(error):
    inner = ScriptedTransport(unreachable={PRIVATE}, error=error)
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    response = _send(transport)
    assert response.status_code == 200
    assert inner.hosts() == [PRIVATE, "seafile.example.com"]
    assert inner.calls[1][1].url == httpx.URL(SERVER + "/api/x?y=1")
    assert "sni_hostname" not in inner.calls[1][1].extensions


def test_addresses_are_tried_in_order_before_the_public_route():
    inner = ScriptedTransport(unreachable={PRIVATE, "100.64.0.11"})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE, "100.64.0.11", "100.64.0.12"], inner=inner)
    _send(transport)
    assert inner.hosts() == [PRIVATE, "100.64.0.11", "100.64.0.12"]
    inner = ScriptedTransport(unreachable={PRIVATE, "100.64.0.11", "100.64.0.12"})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE, "100.64.0.11", "100.64.0.12"], inner=inner)
    _send(transport)
    assert inner.hosts() == [PRIVATE, "100.64.0.11", "100.64.0.12", "seafile.example.com"]


def test_public_route_note_appears_once_per_failure(caplog):
    inner = ScriptedTransport(unreachable={PRIVATE})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    with caplog.at_level(logging.DEBUG, logger="seafile_vault_cli.connect"):
        _send(transport)
        count = len(caplog.records)
        _send(transport)
    assert count == 2
    assert len(caplog.records) == 2


def test_unreachable_address_is_skipped_for_the_rest_of_the_run_then_retried():
    now = [100.0]
    inner = ScriptedTransport(unreachable={PRIVATE})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner, retry_after=60.0, clock=lambda: now[0])
    _send(transport)
    _send(transport)
    assert inner.hosts() == [PRIVATE, "seafile.example.com", "seafile.example.com"]
    now[0] += 61.0
    inner.unreachable.clear()
    _send(transport)
    assert inner.hosts()[-1] == PRIVATE


def test_failed_attempt_leaves_the_request_body_for_the_public_route():
    inner = ScriptedTransport(unreachable={PRIVATE})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    response = _send(transport, method="POST", content=b"payload-bytes")
    assert response.content == b"payload-bytes"
    assert inner.hosts() == [PRIVATE, "seafile.example.com"]


def test_fallback_note_is_a_debug_log_without_url_or_headers(caplog):
    inner = ScriptedTransport(unreachable={PRIVATE})
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    with caplog.at_level(logging.DEBUG, logger="seafile_vault_cli.connect"):
        transport.handle_request(httpx.Request("GET", SERVER + "/secret-path?token=abc", headers={"Authorization": "Bearer hush"}))
    text = "\n".join(record.getMessage() for record in caplog.records)
    assert f"connect address {PRIVATE} for seafile.example.com did not answer" in text
    assert "public route" in text
    assert "hush" not in text
    assert "secret-path" not in text
    assert "token=abc" not in text
    assert all(record.levelno == logging.DEBUG for record in caplog.records)


def test_verification_failure_on_the_override_is_not_a_fallback():
    inner = ScriptedTransport()

    class Mismatch(ScriptedTransport):
        def handle_request(self, request):
            self.calls.append((request.url.host, request))
            error = ssl.SSLCertVerificationError("Hostname mismatch")
            raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]") from error

    inner = Mismatch()
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    with pytest.raises(httpx.ConnectError):
        _send(transport)
    assert inner.hosts() == [PRIVATE]
    with pytest.raises(httpx.ConnectError):
        _send(transport)
    assert inner.hosts() == [PRIVATE, PRIVATE]


def test_other_errors_are_not_a_fallback():
    inner = ScriptedTransport(unreachable={PRIVATE}, error=httpx.ReadTimeout)
    transport = ConnectOverrideTransport(SERVER, [PRIVATE], inner=inner)
    with pytest.raises(httpx.ReadTimeout):
        _send(transport)
    assert inner.hosts() == [PRIVATE]


def test_close_closes_the_inner_transport():
    closed = []

    class Inner(ScriptedTransport):
        def close(self):
            closed.append(True)

    ConnectOverrideTransport(SERVER, [PRIVATE], inner=Inner()).close()
    assert closed == [True]


class RecordingHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append({"host": self.headers["Host"], "path": self.path, "authorization": self.headers.get("Authorization")})
        if self.path.startswith("/files/"):
            body, kind = b"file-bytes", "application/octet-stream"
        elif self.path.startswith("/api/v2.1/via-repo-token/download-link/"):
            body, kind = json.dumps(f"http://seafile.invalid:{self.server.server_port}/files/one").encode(), "application/json"
        elif self.path.startswith("/api/v2.1/via-repo-token/upload-link/"):
            body, kind = json.dumps(f"http://seafile.invalid:{self.server.server_port}/upload-api/one").encode(), "application/json"
        elif self.path.startswith("/api/v2.1/via-repo-token/dir/"):
            body, kind = b"[]", "application/json"
        elif self.path.startswith("/api/v2.1/via-repo-token/file/"):
            body, kind = json.dumps({"size": 4096}).encode(), "application/json"
        else:
            body, kind = json.dumps({"repo_name": "Docs"}).encode(), "application/json"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append({"host": self.headers["Host"], "path": self.path, "method": "POST"})
        self.server.posts.append(payload)
        body = json.dumps([{"name": "up.bin", "size": len(payload)}]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


@contextmanager
def serve(tls_context=None):
    server = QuietServer(("127.0.0.1", 0), RecordingHandler)
    server.seen = []
    server.posts = []
    server.sni = []
    if tls_context is not None:
        tls_context.sni_callback = lambda sock, name, ctx: server.sni.append(name)
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_client_reaches_a_host_that_only_the_override_can_resolve():
    with serve() as server:
        base = f"http://seafile.invalid:{server.server_port}"
        with SeafileVaultClient(base, "repo-token", connect_addresses=["127.0.0.1"]) as client:
            assert client.get_repo_info()["repo_name"] == "Docs"
        assert server.seen[0]["host"] == f"seafile.invalid:{server.server_port}"
        assert server.seen[0]["authorization"] == "Bearer repo-token"


def test_client_download_link_on_the_same_host_uses_the_override(tmp_path):
    with serve() as server:
        base = f"http://seafile.invalid:{server.server_port}"
        with SeafileVaultClient(base, "repo-token", connect_addresses="127.0.0.1") as client:
            result = client.download_file_path("/a.bin", tmp_path / "a.bin")
        assert result["size"] == 10
        assert (tmp_path / "a.bin").read_bytes() == b"file-bytes"
        assert [seen["path"].split("?")[0] for seen in server.seen] == ["/api/v2.1/via-repo-token/download-link/", "/files/one"]


def test_client_upload_link_on_the_same_host_streams_the_body_through_the_override(tmp_path):
    from seafile_vault_cli.client import PermissionMode

    source = tmp_path / "up.bin"
    source.write_bytes(b"u" * 4096)
    with serve() as server:
        base = f"http://seafile.invalid:{server.server_port}"
        with SeafileVaultClient(base, "repo-token", permission_mode=PermissionMode.READ_WRITE, connect_addresses=["127.0.0.1"]) as client:
            result = client.upload_file_path(source, "/up.bin", upload_mode="single")
        assert result["upload_mode"] == "single"
        assert len(server.posts) == 1
        assert b"u" * 4096 in server.posts[0]
        assert server.seen[-1]["host"] == f"seafile.invalid:{server.server_port}"


def test_from_env_reads_connect_addresses(monkeypatch):
    with serve() as server:
        monkeypatch.setenv("SEAFILE_SERVER_URL", f"http://seafile.invalid:{server.server_port}")
        monkeypatch.setenv("SEAFILE_REPO_TOKEN", "repo-token")
        monkeypatch.setenv("SEAFILE_CONNECT_ADDRESSES", "127.0.0.1")
        with SeafileVaultClient.from_env() as client:
            assert client.get_repo_info()["repo_name"] == "Docs"


def test_client_falls_back_to_the_public_route_when_the_address_does_not_answer():
    with serve() as server:
        base = f"http://localhost:{server.server_port}"
        with SeafileVaultClient(base, "repo-token", connect_addresses=["127.0.0.2"]) as client:
            assert client.get_repo_info()["repo_name"] == "Docs"
            assert client.get_repo_info()["repo_name"] == "Docs"
        assert len(server.seen) == 2
        assert server.seen[0]["host"] == f"localhost:{server.server_port}"


def test_connect_addresses_cannot_be_combined_with_a_supplied_http_client():
    from seafile_vault_cli.client import ConfigError

    with pytest.raises(ConfigError, match="http_client"):
        SeafileVaultClient(SERVER, "repo-token", connect_addresses=[PRIVATE], http_client=httpx.Client())


@pytest.fixture
def certificates(tmp_path):
    if shutil.which("openssl") is None:
        pytest.skip("openssl is required to issue test certificates")

    def issue(name):
        key, cert = tmp_path / f"{name}.key", tmp_path / f"{name}.crt"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "2",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-subj",
                f"/CN={name}",
                "-addext",
                f"subjectAltName=DNS:{name}",
            ],
            check=True,
            capture_output=True,
        )
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        trusting_client = httpx.HTTPTransport(verify=ssl.create_default_context(cafile=str(cert)))
        return server_context, trusting_client

    return issue


class CountingTransport(httpx.BaseTransport):
    def __init__(self, inner):
        self.inner = inner
        self.hosts = []

    def handle_request(self, request):
        self.hosts.append(request.url.host)
        return self.inner.handle_request(request)

    def close(self):
        self.inner.close()


def test_override_connection_is_verified_and_sent_with_sni_for_the_real_hostname(certificates):
    server_context, trusting_client = certificates("seafile.invalid")
    with serve(server_context) as server:
        counting = CountingTransport(trusting_client)
        transport = ConnectOverrideTransport(f"https://seafile.invalid:{server.server_port}", ["127.0.0.1"], inner=counting)
        with httpx.Client(transport=transport) as client:
            response = client.get(f"https://seafile.invalid:{server.server_port}/api")
        assert response.status_code == 200
        assert counting.hosts == ["127.0.0.1"]
        assert server.sni == ["seafile.invalid"]
        assert server.seen[0]["host"] == f"seafile.invalid:{server.server_port}"


def test_override_with_a_certificate_for_another_name_is_rejected_without_fallback(certificates):
    server_context, trusting_client = certificates("other.invalid")
    with serve(server_context) as server:
        counting = CountingTransport(trusting_client)
        transport = ConnectOverrideTransport(f"https://seafile.invalid:{server.server_port}", ["127.0.0.1"], inner=counting)
        with httpx.Client(transport=transport) as client, pytest.raises(httpx.ConnectError) as caught:
            client.get(f"https://seafile.invalid:{server.server_port}/api")
        assert "mismatch" in str(caught.value).lower() or "CERTIFICATE_VERIFY_FAILED" in str(caught.value)
        assert counting.hosts == ["127.0.0.1"]
        assert server.seen == []


@pytest.fixture
def restore_note_logging():
    logger = logging.getLogger("seafile_vault_cli")
    handlers, level, propagate = list(logger.handlers), logger.level, logger.propagate
    yield
    logger.handlers[:] = handlers
    logger.setLevel(level)
    logger.propagate = propagate


def test_enable_notes_prints_route_notes_to_stderr_once(capsys, restore_note_logging):
    enable_notes(sys.stderr)
    enable_notes(sys.stderr)
    _send(ConnectOverrideTransport(SERVER, [PRIVATE], inner=ScriptedTransport(unreachable={PRIVATE})))
    err = capsys.readouterr().err
    assert err.count("seafile-vault: connect address 100.64.0.10 for seafile.example.com did not answer") == 1
    assert "seafile-vault: using the public route to seafile.example.com" in err


def test_cli_stays_silent_about_the_fallback_without_verbose(monkeypatch, capsys):
    from seafile_vault_cli import cli

    with serve() as server:
        monkeypatch.setenv("SEAFILE_SERVER_URL", f"http://localhost:{server.server_port}")
        monkeypatch.setenv("SEAFILE_REPO_TOKEN", "repo-token")
        monkeypatch.setenv("SEAFILE_CONNECT_ADDRESSES", "127.0.0.2")
        assert cli.main(["repo-info"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["data"]["repo_name"] == "Docs"
    assert captured.err == ""


def test_cli_verbose_flag_reports_the_fallback_on_stderr(monkeypatch, capsys, restore_note_logging):
    from seafile_vault_cli import cli

    with serve() as server:
        monkeypatch.setenv("SEAFILE_SERVER_URL", f"http://localhost:{server.server_port}")
        monkeypatch.setenv("SEAFILE_REPO_TOKEN", "repo-token")
        monkeypatch.setenv("SEAFILE_CONNECT_ADDRESSES", "127.0.0.2")
        assert cli.main(["--verbose", "repo-info"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["data"]["repo_name"] == "Docs"
    assert "seafile-vault: connect address 127.0.0.2 for localhost did not answer" in captured.err
    assert "repo-token" not in captured.err
