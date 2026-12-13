import pytest
from core.scope import origin, resolve, safe_display_url


def test_exact_origin():
    assert origin("http://127.0.0.1:8765") == ("http", "127.0.0.1", 8765)


def test_same_origin():
    assert resolve("http://127.0.0.1:8765", "/help") == "http://127.0.0.1:8765/help"


@pytest.mark.parametrize("path", ["https://example.org/", "//example.org/", "http://127.0.0.1:9999/"])
def test_external_targets_blocked(path):
    with pytest.raises(ValueError):
        resolve("http://127.0.0.1:8765", path)


def test_approved_path_prefix():
    with pytest.raises(ValueError):
        resolve("http://127.0.0.1:8765", "/private/data", ["/api"])
    assert resolve("http://127.0.0.1:8765", "/api/profile", ["/api"]).endswith("/api/profile")


def test_query_redacted():
    displayed = safe_display_url("http://127.0.0.1/a?token=secret-value")
    assert "secret-value" not in displayed
    assert "query hidden" in displayed


def test_invalid_scheme():
    with pytest.raises(ValueError):
        origin("file:///etc/passwd")
