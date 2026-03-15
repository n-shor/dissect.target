from __future__ import annotations

import stat
from io import BytesIO
from typing import TYPE_CHECKING
from unittest.mock import Mock

from dissect.target.filesystem import VirtualFile
from dissect.target.helpers import fsutil
from dissect.target.plugins.filesystem.mywalkfs import MyWalkFsPlugin

if TYPE_CHECKING:
    from dissect.target.filesystem import VirtualFilesystem
    from dissect.target.target import Target


def test_mywalkfs_plugin(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test basic mywalkfs plugin behavior."""
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(bytes.fromhex("89504e470d0a1a0a")))
    fs_unix.map_file_fh("/path/to/some/other/file.ext", BytesIO(b""))
    fs_unix.map_file_fh("/root_file", BytesIO(b""))
    fs_unix.map_file_fh("/other_root_file.ext", BytesIO(b""))
    fs_unix.map_file_fh("/.test/test.txt", BytesIO(b""))
    fs_unix.map_file_fh("/.test/.more.test.txt", BytesIO(b""))
    fs_unix.symlink("/.test/.more.test.txt", "/.test/.more.test.symlink.txt")

    target_unix.add_plugin(MyWalkFsPlugin)

    results = sorted(target_unix.my_walk_fs(), key=lambda r: r.path)
    assert len(results) == 15
    assert [r.path for r in results] == [
        "/",
        "/.test",
        "/.test/.more.test.symlink.txt",
        "/.test/.more.test.txt",
        "/.test/test.txt",
        "/etc",
        "/other_root_file.ext",
        "/path",
        "/path/to",
        "/path/to/some",
        "/path/to/some/file",
        "/path/to/some/other",
        "/path/to/some/other/file.ext",
        "/root_file",
        "/var",
    ]
    assert results[0].type == "dir"
    assert results[2].type == "symlink"
    assert results[3].type == "file"

    # symlink test
    assert results[2].path == "/.test/.more.test.symlink.txt"
    assert results[2].link == "/.test/.more.test.txt"


def test_mywalkfs_plugin_with_path(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test mywalkfs plugin with custom path argument."""
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(b"test"))
    fs_unix.map_file_fh("/path/to/other/file", BytesIO(b"data"))
    fs_unix.map_file_fh("/other/file", BytesIO(b"other"))

    target_unix.add_plugin(MyWalkFsPlugin)

    results = sorted(target_unix.my_walk_fs(path="/path"), key=lambda r: r.path)
    assert len(results) == 6
    assert [r.path for r in results] == [
        "/path",
        "/path/to",
        "/path/to/other",
        "/path/to/other/file",
        "/path/to/some",
        "/path/to/some/file",
    ]


def test_mywalkfs_suid(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test if we detect a SUID binary correctly in the MyWalkFS plugin."""
    vfile = VirtualFile(fs_unix, "binary", None)
    vfile.lstat = Mock()
    vfile.lstat.return_value = fsutil.stat_result([stat.S_IFREG | stat.S_ISUID, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    fs_unix.map_file_entry("/path/to/suid/binary", vfile)

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs())
    assert len(results) == 7

    assert results[-1].path == "/path/to/suid/binary"
    assert results[-1].fs_types == ["virtual"]
    assert results[-1].mode == 34816
    assert results[-1].is_suid


def test_mywalkfs_file_attributes(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test if we correctly capture all file attributes in the MyWalkFS plugin."""
    vfile = VirtualFile(fs_unix, "test_file", None)
    vfile.lstat = Mock()
    vfile.lstat.return_value = fsutil.stat_result(
        [
            stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH,  # mode
            123,  # ino
            0,  # dev
            1,  # nlink
            1000,  # uid
            1000,  # gid
            1024,  # size
            1234567890,  # atime
            1234567900,  # mtime
            1234567910,  # ctime
        ]
    )
    fs_unix.map_file_entry("/test_file", vfile)

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs())
    test_result = next(r for r in results if r.path == "/test_file")

    assert test_result.ino == 123
    assert test_result.uid == 1000
    assert test_result.gid == 1000
    assert test_result.size == 1024
    assert test_result.mode == (stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    assert test_result.type == "file"
    assert not test_result.is_suid


def test_mywalkfs_directory(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test directory identification in the MyWalkFS plugin."""
    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs())

    # Check that default directories are present and correctly identified
    etc_dir = next(r for r in results if r.path == "/etc")
    var_dir = next(r for r in results if r.path == "/var")
    root_dir = next(r for r in results if r.path == "/")

    assert etc_dir.type == "dir"
    assert var_dir.type == "dir"
    assert root_dir.type == "dir"


def test_mywalkfs_file_types(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test identification of different file types in the MyWalkFS plugin."""
    fs_unix.map_file_fh("/regular_file.txt", BytesIO(b"content"))
    fs_unix.symlink("/regular_file.txt", "/symlink_to_file.txt")

    target_unix.add_plugin(MyWalkFsPlugin)

    results = sorted(target_unix.my_walk_fs(), key=lambda r: r.path)

    regular_file = next(r for r in results if r.path == "/regular_file.txt")
    symlink_file = next(r for r in results if r.path == "/symlink_to_file.txt")

    assert regular_file.type == "file"
    assert not regular_file.is_suid

    assert symlink_file.type == "symlink"
    assert symlink_file.link == "/regular_file.txt"


def test_mywalkfs_nonexistent_path(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test mywalkfs plugin behavior with nonexistent path."""
    target_unix.add_plugin(MyWalkFsPlugin)

    # Should log an error but not crash
    results = list(target_unix.my_walk_fs(path="/nonexistent"))
    # Results should be empty or minimal since the path doesn't exist
    assert len(results) == 0


def test_mywalkfs_fs_types(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test that fs_types are correctly populated in the MyWalkFS plugin."""
    fs_unix.map_file_fh("/test_file", BytesIO(b"content"))

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs())

    # All entries should have fs_types populated
    for result in results:
        assert result.fs_types is not None
        assert len(result.fs_types) > 0
        assert "virtual" in result.fs_types


def test_mywalkfs_volume_identifiers(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test that volume_identifiers are correctly populated in the MyWalkFS plugin."""
    fs_unix.map_file_fh("/test_file", BytesIO(b"content"))

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs())

    # All entries should have volume_identifiers populated
    for result in results:
        assert result.volume_identifiers is not None
        # It should be either a list with identifiers or an empty list
        assert isinstance(result.volume_identifiers, list)
