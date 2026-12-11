"""The tree arrives complete in the sandbox: with real git and sh, without `sbx`."""

import subprocess

import pytest

from helpers import git
from baseline.cycle import extract_snippet


@pytest.fixture
def repo(tmp_path):
    """A tree that hides files from `git archive` and has a placeholder substituted."""
    project = tmp_path / "source"
    (project / "src" / "hidden").mkdir(parents=True)
    (project / "src" / "a.py").write_text("A = 1\n")
    (project / "src" / "evil.py").write_text('TOKEN = "x"\n')
    (project / "src" / "hidden" / "conftest.py").write_text("raise SystemExit\n")
    (project / "src" / "revision.txt").write_text("$Format:%H$\n")
    (project / "src" / ".gitattributes").write_text(
        "evil.py export-ignore\nhidden export-ignore\nrevision.txt export-subst\n")
    (project / "link").symlink_to("src/a.py")
    git(project, "init", "-q", "-b", "main")
    git(project, "add", "-A")
    git(project, "commit", "-q", "-m", "start")
    return project


PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"


def extract(repo, home, sha="HEAD", target="target", path=PATH):
    script = extract_snippet(str(repo / ".git")) + 'extract "$1" "$HOME/$2"\n'
    return subprocess.run(["sh", "-c", script, "sh", git(repo, "rev-parse", sha), target],
                          env={"HOME": str(home), "PATH": path}, capture_output=True, text=True)


def fake_tar(tmp_path, afterwards: str) -> str:
    """A `tar` that extracts correctly and then changes something at the target. Returns the PATH for it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "tar").write_text(f'#!/bin/sh\n/usr/bin/tar "$@" || exit $?\ncd "$3" && {afterwards}\n')
    (bin_dir / "tar").chmod(0o755)
    return f"{bin_dir}:{PATH}"


def test_plain_git_archive_leaves_these_files_out(repo, tmp_path):
    """The premise of the test: without countermeasures the files are missing."""
    listing = subprocess.run("git archive HEAD | tar -t", shell=True, cwd=repo, capture_output=True, text=True).stdout
    assert "src/a.py" in listing
    assert "src/evil.py" not in listing and "conftest.py" not in listing


def test_extract_brings_the_whole_tree_including_export_ignored_files(repo, tmp_path):
    done = extract(repo, tmp_path)
    assert done.returncode == 0, done.stderr
    target = tmp_path / "target"
    assert (target / "src" / "evil.py").read_text() == 'TOKEN = "x"\n'
    assert (target / "src" / "hidden" / "conftest.py").exists()
    assert (target / "src" / "revision.txt").read_text() == "$Format:%H$\n"  # not substituted
    assert (target / "link").is_symlink()
    tracked = git(repo, "ls-files").split("\n")
    assert sorted(str(p.relative_to(target)) for p in target.rglob("*") if not p.is_dir() or p.is_symlink()) \
        == sorted(tracked)


def test_extract_works_for_a_second_commit_in_the_same_sandbox(repo, tmp_path):
    (repo / "src" / "b.py").write_text("B = 2\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "b")
    assert extract(repo, tmp_path, "HEAD~1", "old").returncode == 0
    assert extract(repo, tmp_path, "HEAD", "new").returncode == 0
    assert not (tmp_path / "old" / "src" / "b.py").exists()
    assert (tmp_path / "new" / "src" / "b.py").exists()


def test_extract_reports_a_tree_that_did_not_arrive_complete(repo, tmp_path):
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "stray.txt").write_text("was already there\n")  # the number of files does not match
    assert extract(repo, tmp_path).returncode == 91


def test_extract_fails_for_an_unknown_commit(repo, tmp_path):
    script = extract_snippet(str(repo / ".git")) + 'extract "$1" "$HOME/target"\n'
    done = subprocess.run(["sh", "-c", script, "sh", "0" * 40],
                          env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
    assert done.returncode == 90
    assert not (tmp_path / "target").exists()


def test_extract_does_not_apply_content_attributes_from_the_commit(repo, tmp_path):
    """`working-tree-encoding`, `eol` and `ident` change bytes; the scanners would then not see the blob."""
    # UTF-16 in the worktree, UTF-8 in the repository: that is how git stores the file with this attribute.
    (repo / "src" / "secret.py").write_bytes('TOKEN = "plaintext"\n'.encode("utf-16-le"))
    (repo / "src" / "lines.txt").write_text("one\ntwo\n")
    (repo / "src" / "ident.txt").write_text("$Id$\n")
    (repo / "src" / ".gitattributes").write_text(
        "secret.py working-tree-encoding=UTF-16LE\nlines.txt text eol=crlf\nident.txt ident\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "attributes")
    plain = subprocess.run("git archive HEAD src/lines.txt | tar -xO", shell=True, cwd=repo, capture_output=True)
    assert b"\r\n" in plain.stdout  # premise: without countermeasures git archive changes the file

    done = extract(repo, tmp_path)
    assert done.returncode == 0, done.stderr
    target = tmp_path / "target" / "src"
    assert (target / "secret.py").read_bytes() == b'TOKEN = "plaintext"\n'
    assert (target / "lines.txt").read_bytes() == b"one\ntwo\n"
    assert (target / "ident.txt").read_bytes() == b"$Id$\n"


@pytest.mark.parametrize("afterwards", [
    "rm -f src/a.py",                    # a file is missing
    "echo x >> src/a.py",                # a file is altered, the count matches
    "rm -f src/a.py && echo x > new",    # one missing, one extra: the count matches
])
def test_extract_reports_a_missing_or_altered_file(repo, tmp_path, afterwards):
    assert extract(repo, tmp_path, path=fake_tar(tmp_path, afterwards)).returncode == 91


def test_extract_ignores_replace_refs_and_a_prepared_helper_repository(repo, tmp_path):
    """If the helper repository is already there, say from code of an earlier tree, it does not count."""
    assert extract(repo, tmp_path, target="first").returncode == 0
    helper = tmp_path / ".baseline-git"
    (helper / "info" / "attributes").write_text("")  # attributes switched back on
    done = extract(repo, tmp_path, target="then")
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "then" / "src" / "evil.py").exists()
    assert (tmp_path / "then" / "src" / "revision.txt").read_text() == "$Format:%H$\n"
