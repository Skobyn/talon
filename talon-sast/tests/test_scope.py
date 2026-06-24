from engine.scope import PathScope


def test_exclude_wins():
    s = PathScope(include=["**"], exclude=["vendor/**", "**/*.min.js"])
    assert s.in_scope("src/app.py")
    assert not s.in_scope("vendor/x/y.js")
    assert not s.in_scope("a/b.min.js")
