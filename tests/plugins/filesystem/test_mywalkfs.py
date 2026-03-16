from __future__ import annotations

import stat
from io import BytesIO
from typing import TYPE_CHECKING
from unittest.mock import Mock

import pytest

from dissect.target.filesystem import VirtualFile
from dissect.target.helpers import fsutil
from dissect.target.plugins.filesystem.mywalkfs import MyWalkFsPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


def _normalize_path(p) -> str:
    """Normalize path for cross-platform test compatibility."""
    return str(p).replace("\\", "/")



@pytest.fixture
def fs_with_entries(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Single comprehensive fixture with various file types for testing."""
    # Add regular files
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(bytes.fromhex("89504e470d0a1a0a")))  # PNG magic bytes
    fs_unix.map_file_fh("/path/to/some/other/file.ext", BytesIO(b""))
    fs_unix.map_file_fh("/root_file.txt", BytesIO(b"test content"))
    fs_unix.map_file_fh("/.test/test.txt", BytesIO(b""))

    # Add symlink
    fs_unix.symlink("/.test/test.txt", "/.test/test.symlink.txt")

    # Add file with xattrs
    xattr1 = Mock()
    xattr1.name = "security.capability"
    xattr1.value = bytes.fromhex("010000010020f00000f00f0f")
    xattr2 = Mock()
    xattr2.name = "example.attr"
    xattr2.value = b"some value"

    vfile = VirtualFile(fs_unix, "xattr_file", None)
    vfile.lattr = Mock(return_value=[xattr1, xattr2])
    vfile.fs.__type__ = "extfs"
    fs_unix.map_file_entry("/path/to/xattr_file", vfile)

    # Add SUID binary
    suid_vfile = VirtualFile(fs_unix, "binary", None)
    suid_vfile.lstat = Mock()
    suid_vfile.lstat.return_value = fsutil.stat_result([stat.S_IFREG | stat.S_ISUID, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    fs_unix.map_file_entry("/path/to/suid/binary", suid_vfile)

    # Add file with custom attributes
    custom_vfile = VirtualFile(fs_unix, "custom_file", None)
    custom_vfile.lstat = Mock()
    custom_vfile.lstat.return_value = fsutil.stat_result(
        [stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR, 999, 0, 1, 1000, 2000, 512, 1234567890, 1234567900, 1234567910]
    )
    fs_unix.map_file_entry("/custom_file", custom_vfile)

    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


def test_basic_functionality(fs_with_entries: Target) -> None:
    """Test basic mywalkfs plugin functionality: finds entries and populates fields."""
    results = list(fs_with_entries.my_walk_fs())
    assert len(results) > 0

    # Verify basic entries exist
    paths = {_normalize_path(r.path) for r in results}
    assert "/" in paths
    assert "/path/to/some/file" in paths
    assert "/root_file.txt" in paths
    assert "/.test/test.txt" in paths

    # Verify fields are populated
    file_entry = next(r for r in results if _normalize_path(r.path) == "/root_file.txt")
    assert file_entry.type == "file"
    assert file_entry.ino is not None
    assert file_entry.mode is not None
    assert file_entry.uid is not None
    assert file_entry.gid is not None


def test_mimetype_detection(fs_with_entries: Target) -> None:
    """Test mimetype detection when enabled."""
    results_without = list(fs_with_entries.my_walk_fs(mimetype=False))
    results_with = list(fs_with_entries.my_walk_fs(mimetype=True))

    # All entries should exist in both
    assert len(results_without) == len(results_with)

    # Mimetype should be detected for PNG
    png_entry = next(r for r in results_with if _normalize_path(r.path) == "/path/to/some/file")
    assert png_entry.mimetype == "image/png"

    # Mimetype should be None/not set when disabled
    png_entry_no_mime = next(r for r in results_without if _normalize_path(r.path) == "/path/to/some/file")
    assert png_entry_no_mime.mimetype is None


def test_file_types(fs_with_entries: Target) -> None:
    """Test correct identification of file, directory, and symlink types."""
    results = list(fs_with_entries.my_walk_fs())

    file_entry = next(r for r in results if _normalize_path(r.path) == "/root_file.txt")
    assert file_entry.type == "file"

    dir_entry = next(r for r in results if _normalize_path(r.path) == "/")
    assert dir_entry.type == "dir"

    symlink_entry = next(r for r in results if _normalize_path(r.path) == "/.test/test.symlink.txt")
    assert symlink_entry.type == "symlink"
    assert symlink_entry.link == "/.test/test.txt"


def test_extended_attributes(fs_with_entries: Target) -> None:
    """Test extraction of extended attributes."""
    results = list(fs_with_entries.my_walk_fs())

    xattr_entry = next(r for r in results if _normalize_path(r.path) == "/path/to/xattr_file")
    assert xattr_entry.fs_types == ["extfs"]
    assert xattr_entry.attr is not None
    assert len(xattr_entry.attr) == 2
    assert "security.capability=010000010020f00000f00f0f" in xattr_entry.attr
    assert "example.attr=736f6d652076616c7565" in xattr_entry.attr


def test_suid_detection(fs_with_entries: Target) -> None:
    """Test SUID bit detection."""
    results = list(fs_with_entries.my_walk_fs())

    suid_entry = next(r for r in results if _normalize_path(r.path) == "/path/to/suid/binary")
    assert suid_entry.is_suid == True
    assert suid_entry.type == "file"


def test_custom_attributes(fs_with_entries: Target) -> None:
    """Test that custom file attributes (ino, uid, gid, size, mode) are captured."""
    results = list(fs_with_entries.my_walk_fs())

    custom_entry = next(r for r in results if _normalize_path(r.path) == "/custom_file")
    assert custom_entry.ino == 999
    assert custom_entry.uid == 1000
    assert custom_entry.gid == 2000
    assert custom_entry.size == 512
    assert custom_entry.mode == (stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR)


def test_filesystem_types_populated(fs_with_entries: Target) -> None:
    """Test that fs_types and volume_identifiers are populated."""
    results = list(fs_with_entries.my_walk_fs())

    for entry in results:
        assert entry.fs_types is not None
        assert len(entry.fs_types) > 0
        assert entry.volume_identifiers is not None


def test_custom_path_walk(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test walking from a custom path instead of root."""
    fs_unix.map_file_fh("/dir1/file1.txt", BytesIO(b"file1"))
    fs_unix.map_file_fh("/dir1/subdir/file2.txt", BytesIO(b"file2"))
    fs_unix.map_file_fh("/dir2/file3.txt", BytesIO(b"file3"))

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs(path="/dir1"))
    paths = {_normalize_path(r.path) for r in results}

    assert "/dir1" in paths
    assert "/dir1/file1.txt" in paths
    assert "/dir1/subdir/file2.txt" in paths
    assert "/dir2/file3.txt" not in paths


def test_nonexistent_path(fs_with_entries: Target) -> None:
    """Test behavior when path does not exist."""
    results = list(fs_with_entries.my_walk_fs(path="/nonexistent"))
    assert len(results) == 0


def test_file_as_path(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test behavior when given a file path instead of directory."""
    fs_unix.map_file_fh("/test.txt", BytesIO(b"test"))
    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs(path="/test.txt"))
    assert len(results) == 0

