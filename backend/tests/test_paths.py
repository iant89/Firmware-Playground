import pytest

from app.discovery.paths import normalize


@pytest.mark.parametrize(
    "raw, expected, changed",
    [
        ("etc/passwd", "/etc/passwd", False),
        ("/etc/passwd", "/etc/passwd", False),
        ("./etc//passwd", "/etc/passwd", False),
        ("../../etc/passwd", "/etc/passwd", True),
        ("a/../../b", "/b", True),
        ("a/b/../c", "/a/c", True),
        ("dir\\file.txt", "/dir/file.txt", False),
        ("bad\x00name", "/bad?name", True),
        ("new\nline", "/new?line", True),
        (b"\xff\xfename", "/��name", False),
        ("", "/", False),
        ("..", "/", True),
    ],
)
def test_normalize(raw, expected, changed) -> None:
    assert normalize(raw) == (expected, changed)


def test_very_long_paths_are_capped() -> None:
    path, changed = normalize("/".join(["x" * 300] * 30))
    assert len(path) <= 4096 and changed
