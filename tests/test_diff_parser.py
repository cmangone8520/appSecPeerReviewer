from app.diff import is_added_line, iter_added_lines, parse_diff

DIFF = """diff --git a/app/main.py b/app/main.py
index 1111111..2222222 100644
--- a/app/main.py
+++ b/app/main.py
@@ -1,5 +1,7 @@
 import os
+import sqlite3
 
-def q(x):
-    return x
+def q(name):
+    conn = sqlite3.connect("db")
+    return conn.execute(f"SELECT * FROM users WHERE name = '{name}'")
diff --git a/README.md b/README.md
index aaa..bbb 100644
--- a/README.md
+++ b/README.md
@@ -10,0 +11,1 @@
+New line at 11.
"""


def test_parse_diff_collects_added_lines_per_file():
    files = parse_diff(DIFF)
    paths = {f.path for f in files}
    assert paths == {"app/main.py", "README.md"}

    main = next(f for f in files if f.path == "app/main.py")
    # Hunk starts at +1; new file has: 1 ctx, 2 add, 3 ctx, 4-6 add.
    assert main.added_lines == {2, 4, 5, 6}

    readme = next(f for f in files if f.path == "README.md")
    assert readme.added_lines == {11}


def test_is_added_line_helper():
    files = parse_diff(DIFF)
    assert is_added_line(files, "app/main.py", 2) is True
    assert is_added_line(files, "app/main.py", 1) is False
    assert is_added_line(files, "missing.py", 2) is False


def test_iter_added_lines_matches_parse_diff():
    files = parse_diff(DIFF)
    main = next(f for f in files if f.path == "app/main.py")
    added = list(iter_added_lines(main))
    assert [line_no for line_no, _ in added] == [2, 4, 5, 6]
    assert added[0] == (2, "import sqlite3")


def test_no_newline_marker_does_not_shift_line_numbers():
    diff = """diff --git a/app/eof.py b/app/eof.py
index 1111111..2222222 100644
--- a/app/eof.py
+++ b/app/eof.py
@@ -1,2 +1,3 @@
 a = 1
-b = 2
\\ No newline at end of file
+b = 2
+c = 3
"""
    files = parse_diff(diff)
    assert len(files) == 1
    assert files[0].added_lines == {2, 3}
    assert list(iter_added_lines(files[0])) == [(2, "b = 2"), (3, "c = 3")]
