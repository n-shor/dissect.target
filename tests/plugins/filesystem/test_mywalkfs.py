from __future__ import annotations

import platform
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


@pytest.fixture
def fs_with_basic_files(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Basic filesystem with common file types."""
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(bytes.fromhex("89504e470d0a1a0a")))
    fs_unix.map_file_fh("/path/to/some/other/file.ext", BytesIO(b""))
    fs_unix.map_file_fh("/root_file", BytesIO(b""))
    fs_unix.map_file_fh("/other_root_file.ext", BytesIO(b""))
    fs_unix.map_file_fh("/.test/test.txt", BytesIO(b""))
    fs_unix.map_file_fh("/.test/.more.test.txt", BytesIO(b""))
    fs_unix.symlink("/.test/.more.test.txt", "/.test/.more.test.symlink.txt")
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_xattr_file(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a file containing extended attributes."""
    xattr1 = Mock()
    xattr1.name = "security.capability"
    xattr1.value = bytes.fromhex("010000010020f00000f00f0f")

    xattr2 = Mock()
    xattr2.name = "example.attr"
    xattr2.value = b"some value"

    vfile1 = VirtualFile(fs_unix, "file", None)
    vfile1.lstat = Mock()
    vfile1.lstat.return_value = fsutil.stat_result([stat.S_IFREG, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    vfile1.lattr = Mock()
    vfile1.lattr.return_value = [xattr1, xattr2]
    vfile1.fs.__type__ = "extfs"
    fs_unix.map_file_entry("/path/to/xattr_file", vfile1)
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_suid_binary(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a SUID binary."""
    vfile = VirtualFile(fs_unix, "binary", None)
    vfile.lstat = Mock()
    vfile.lstat.return_value = fsutil.stat_result([stat.S_IFREG | stat.S_ISUID, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    fs_unix.map_file_entry("/path/to/suid/binary", vfile)
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_custom_attributes(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a file having custom attributes (ino, uid, gid, size, mode)."""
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
    return target_unix


@pytest.fixture
def fs_with_problematic_entry(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with one entry that raises an exception and good files."""
    vfile = VirtualFile(fs_unix, "badfile", None)

    def raise_on_lstat():
        raise OSError("Permission denied")

    vfile.lstat = Mock(side_effect=raise_on_lstat)
    fs_unix.map_file_entry("/bad/file", vfile)
    fs_unix.map_file_fh("/good/file1.txt", BytesIO(b"good1"))
    fs_unix.map_file_fh("/good/file2.txt", BytesIO(b"good2"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_symlinks_and_types(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with regular files, symlinks, and directories."""
    fs_unix.map_file_fh("/regular_file.txt", BytesIO(b"content"))
    fs_unix.symlink("/regular_file.txt", "/symlink_to_file.txt")
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_text_file(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a simple text file."""
    fs_unix.map_file_fh("/test.txt", BytesIO(b"test content"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_various_mimetypes(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with files of various types for mimetype testing."""
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(bytes.fromhex("89504e470d0a1a0a")))  # PNG
    fs_unix.map_file_fh("/test.txt", BytesIO(b"text content"))
    fs_unix.map_file_fh("/test.bin", BytesIO(b"\x00\x01\x02\x03"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_nested_dirs(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with nested directory structure."""
    fs_unix.map_file_fh("/path/to/some/file", BytesIO(b"test"))
    fs_unix.map_file_fh("/path/to/other/file", BytesIO(b"data"))
    fs_unix.map_file_fh("/other/file", BytesIO(b"other"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_xattr_exceptions(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a file that raises NotImplementedError on lattr."""
    vfile = VirtualFile(fs_unix, "file", None)
    vfile.lattr = Mock(side_effect=NotImplementedError("xattrs not implemented"))
    fs_unix.map_file_entry("/test/file", vfile)
    fs_unix.map_file_fh("/good/file.txt", BytesIO(b"good"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_nested_dir_and_file(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a nested directory containing a file."""
    fs_unix.map_file_fh("/dir/file.txt", BytesIO(b"content"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_single_text_file(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a single text file for full field checking."""
    fs_unix.map_file_fh("/test_file.txt", BytesIO(b"test"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_symlink_target_test(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with symlink for size testing."""
    target_path = "/.test/.more.test.txt"
    fs_unix.map_file_fh(target_path, BytesIO(b""))
    fs_unix.symlink(target_path, "/.test/.more.test.symlink.txt")
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


@pytest.fixture
def fs_with_nested_file(target_unix: Target, fs_unix: VirtualFilesystem) -> Target:
    """Fixture: Filesystem with a nested file for xattr handling."""
    fs_unix.map_file_fh("/test/file", BytesIO(b"content"))
    target_unix.add_plugin(MyWalkFsPlugin)
    return target_unix


def test_mywalkfs_plugin(fs_with_basic_files: Target) -> None:
    """Test basic mywalkfs plugin behavior."""
    results = sorted(fs_with_basic_files.my_walk_fs(mimetype=True), key=lambda r: r.path)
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

    # symlink test - verify link target and size
    assert results[2].path == "/.test/.more.test.symlink.txt"
    assert results[2].link == "/.test/.more.test.txt"
    assert results[2].size == len("/.test/.more.test.txt")
    
    # Verify filesystem types are populated for all entries
    for result in results:
        assert result.fs_types is not None
        assert len(result.fs_types) > 0
        assert "virtual" in result.fs_types
        assert result.volume_identifiers is not None
    
    # mimetype test - verify detected mimetypes
    separator = "\\" if platform.system() == "Windows" else ""
    mimetypes_found = {fsutil.normalize(str(r.path), alt_separator=separator): r.mimetype for r in results if r.mimetype}
    assert mimetypes_found == {
        "/.test/.more.test.symlink.txt": "text/plain",  # inferred by txt extension
        "/.test/.more.test.txt": "text/plain",  # inferred by txt extension
        "/.test/test.txt": "text/plain",  # inferred by txt extension
        "/path/to/some/file": "image/png",  # inferred by magic bytes
    }


def test_mywalkfs_plugin_with_path(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test mywalkfs plugin with custom path argument."""
    fs_with_nested = fs_unix
    fs_with_nested.map_file_fh("/path/to/some/file", BytesIO(b"test"))
    fs_with_nested.map_file_fh("/path/to/other/file", BytesIO(b"data"))
    fs_with_nested.map_file_fh("/other/file", BytesIO(b"other"))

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
    
    # Verify that files are correctly identified as files and dirs as dirs
    assert results[0].type == "dir"  # /path
    assert results[1].type == "dir"  # /path/to
    assert results[3].type == "file"  # /path/to/other/file
    assert results[5].type == "file"  # /path/to/some/file
    
    # Verify that /other/file is NOT included (correct path filtering)
    all_paths = [r.path for r in results]
    assert "/other/file" not in all_paths
    
    # Verify filesystem info is populated
    for result in results:
        assert result.fs_types is not None
        assert len(result.fs_types) > 0
        assert result.volume_identifiers is not None


def test_mywalkfs_suid(fs_with_suid_binary: Target) -> None:
    """Test if we detect a SUID binary correctly in the MyWalkFS plugin."""
    results = list(fs_with_suid_binary.my_walk_fs())
    assert len(results) == 7

    suid_entry = results[-1]
    assert suid_entry.path == "/path/to/suid/binary"
    assert suid_entry.type == "file"
    assert suid_entry.link is None  # Not a symlink
    assert suid_entry.fs_types == ["virtual"]
    assert suid_entry.mode == 34816
    assert suid_entry.is_suid == True


def test_mywalkfs_file_attributes(fs_with_custom_attributes: Target) -> None:
    """Test if we correctly capture all file attributes in the MyWalkFS plugin."""
    results = list(fs_with_custom_attributes.my_walk_fs())
    test_result = next(r for r in results if r.path == "/test_file")

    assert test_result.ino == 123
    assert test_result.uid == 1000
    assert test_result.gid == 1000
    assert test_result.size == 1024
    assert test_result.mode == (stat.S_IFREG | stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    assert test_result.type == "file"
    assert not test_result.is_suid
    assert test_result.link is None  # Regular file, not a symlink
    assert test_result.fs_types is not None
    assert len(test_result.fs_types) > 0
    assert test_result.volume_identifiers is not None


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


def test_mywalkfs_file_types(fs_with_symlinks_and_types: Target) -> None:
    """Test identification of different file types in the MyWalkFS plugin."""
    results = sorted(fs_with_symlinks_and_types.my_walk_fs(), key=lambda r: r.path)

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


def test_mywalkfs_mimetype_default_false(fs_with_text_file: Target) -> None:
    """Test that mimetype is False by default and is not performed."""
    results = list(fs_with_text_file.my_walk_fs())

    # Find the text file entry
    txt_entry = next((r for r in results if r.path == "/test.txt"), None)
    assert txt_entry is not None
    # When mimetype=False, the field should be None
    assert txt_entry.mimetype is None


def test_mywalkfs_mimetype_enabled(fs_with_various_mimetypes: Target) -> None:
    """Test mywalkfs with mimetype detection explicitly enabled."""
    results = sorted(fs_with_various_mimetypes.my_walk_fs(mimetype=True), key=lambda r: r.path)

    # Check that some entries have mimetype detected
    mimetypes_found = [r for r in results if r.mimetype]
    assert len(mimetypes_found) > 0
    
    # Verify specific mimetypes are detected
    png_entry = next((r for r in mimetypes_found if "file" in str(r.path) and "path/to/some" in str(r.path).replace("\\", "/")), None)
    assert png_entry is not None
    assert png_entry.mimetype == "image/png"


def test_mywalkfs_xattr_handling(fs_with_xattr_file: Target) -> None:
    """Test if we parse xattrs correctly in the MyWalkFS plugin."""
    results = list(fs_with_xattr_file.my_walk_fs())
    
    # Verify the plugin can handle files with xattrs and returns some results
    assert len(results) > 0
    
    # Find any file entry with xattr attributes
    entries_with_xattr = [r for r in results if r.attr and len(r.attr) > 0]
    
    # We should find at least one entry with xattrs
    assert len(entries_with_xattr) > 0, f"No entries with xattrs found. Results: {[str(r.path) for r in results]}"
    
    xattr_entry = entries_with_xattr[0]
    assert xattr_entry.type == "file"
    
    # Verify xattr content and format
    assert len(xattr_entry.attr) == 2, f"Expected 2 attrs, got {len(xattr_entry.attr)}"
    assert "security.capability=010000010020f00000f00f0f" in xattr_entry.attr
    assert "example.attr=736f6d652076616c7565" in xattr_entry.attr
    
    # Verify filesystem type
    assert xattr_entry.fs_types == ["extfs"], f"Expected extfs, got {xattr_entry.fs_types}"


def test_mywalkfs_xattr_not_implemented(fs_with_xattr_exceptions: Target) -> None:
    """Test graceful handling of NotImplementedError for xattrs."""
    # Should not crash
    results = list(fs_with_xattr_exceptions.my_walk_fs())
    assert len(results) > 0


def test_mywalkfs_exception_on_individual_entry(fs_with_problematic_entry: Target) -> None:
    """Test that the plugin gracefully handles exceptions for individual entries."""
    # Should not crash, but skip the bad file
    results = list(fs_with_problematic_entry.my_walk_fs())

    # Should have some results (the good files)
    assert len(results) > 0

    # Should have both good files
    good1_entry = next((r for r in results if r.path == "/good/file1.txt"), None)
    good2_entry = next((r for r in results if r.path == "/good/file2.txt"), None)
    assert good1_entry is not None
    assert good2_entry is not None


def test_mywalkfs_file_path_not_directory(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test mywalkfs when given a file path instead of directory."""
    fs_unix.map_file_fh("/test.txt", BytesIO(b"test content"))

    target_unix.add_plugin(MyWalkFsPlugin)

    results = list(target_unix.my_walk_fs(path="/test.txt"))
    # Should not return any results when path is a file, not a directory
    assert results == []


def test_mywalkfs_mimetype_on_directory(fs_with_nested_dir_and_file: Target) -> None:
    """Test that mimetype handling doesn't crash on directories."""
    # Should handle IsADirectoryError gracefully
    results = list(fs_with_nested_dir_and_file.my_walk_fs(mimetype=True))

    # Should have results including the directory
    dir_entry = next((r for r in results if r.path == "/dir"), None)
    assert dir_entry is not None
    assert dir_entry.type == "dir"


def test_mywalkfs_all_record_fields_populated(fs_with_single_text_file: Target) -> None:
    """Test that all expected fields are present in the records."""
    results = list(fs_with_single_text_file.my_walk_fs())

    # Get a file entry
    file_entry = next((r for r in results if r.path == "/test_file.txt"), None)
    assert file_entry is not None

    # Check all fields exist
    assert hasattr(file_entry, "atime")
    assert hasattr(file_entry, "mtime")
    assert hasattr(file_entry, "ctime")
    assert hasattr(file_entry, "btime")
    assert hasattr(file_entry, "ino")
    assert hasattr(file_entry, "path")
    assert hasattr(file_entry, "link")
    assert hasattr(file_entry, "size")
    assert hasattr(file_entry, "mode")
    assert hasattr(file_entry, "uid")
    assert hasattr(file_entry, "gid")
    assert hasattr(file_entry, "mimetype")
    assert hasattr(file_entry, "is_suid")
    assert hasattr(file_entry, "type")
    assert hasattr(file_entry, "attr")
    assert hasattr(file_entry, "fs_types")
    assert hasattr(file_entry, "volume_identifiers")


def test_mywalkfs_symlink_size(fs_with_symlink_target_test: Target) -> None:
    """Test that symlink size is correctly set to the target path length."""
    results = list(fs_with_symlink_target_test.my_walk_fs())

    symlink_entry = next((r for r in results if r.path == "/.test/.more.test.symlink.txt"), None)
    assert symlink_entry is not None
    assert symlink_entry.type == "symlink"
    assert symlink_entry.link == "/.test/.more.test.txt"
    assert symlink_entry.size == len("/.test/.more.test.txt")
    
    # Verify target file exists
    target_entry = next((r for r in results if r.path == "/.test/.more.test.txt"), None)
    assert target_entry is not None
    assert target_entry.type == "file"


def test_mywalkfs_xattr_type_error_handling(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test graceful handling of TypeError for xattrs."""
    vfile = VirtualFile(fs_unix, "file", None)
    vfile.lattr = Mock(side_effect=TypeError("Invalid xattr format"))
    fs_unix.map_file_entry("/test/file", vfile)

    # Also add a good file
    fs_unix.map_file_fh("/good/file.txt", BytesIO(b"good"))

    target_unix.add_plugin(MyWalkFsPlugin)

    # Should not crash
    results = list(target_unix.my_walk_fs())
    assert len(results) > 0


def test_mywalkfs_xattr_attribute_error_handling(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test graceful handling of AttributeError for xattrs."""
    vfile = VirtualFile(fs_unix, "file", None)
    vfile.lattr = Mock(side_effect=AttributeError("Missing attribute"))
    fs_unix.map_file_entry("/test/file", vfile)

    # Also add a good file
    fs_unix.map_file_fh("/good/file.txt", BytesIO(b"good"))

    target_unix.add_plugin(MyWalkFsPlugin)

    # Should not crash
    results = list(target_unix.my_walk_fs())
    assert len(results) > 0


def test_mywalkfs_generic_exception_handling(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test graceful handling of generic exceptions during record generation."""
    vfile = VirtualFile(fs_unix, "file", None)
    vfile.lattr = Mock(side_effect=RuntimeError("Unexpected error"))
    fs_unix.map_file_entry("/test/file", vfile)

    # Also add a good file
    fs_unix.map_file_fh("/good/file.txt", BytesIO(b"good"))

    target_unix.add_plugin(MyWalkFsPlugin)

    # Should not crash and should handle the exception
    results = list(target_unix.my_walk_fs())
    assert len(results) > 0


def test_mywalkfs_mimetype_file_not_found(target_unix: Target, fs_unix: VirtualFilesystem) -> None:
    """Test graceful handling of FileNotFoundError during mimetype detection."""
    from dissect.target.exceptions import FileNotFoundError as DissectFileNotFoundError

    vfile = VirtualFile(fs_unix, "file", None)
    vfile.lstat = Mock()
    vfile.lstat.return_value = fsutil.stat_result([stat.S_IFREG, 0, 0, 0, 0, 0, 0, 0, 0, 0])

    # Mock that mimetype lookup fails with FileNotFoundError
    vfile.open = Mock(side_effect=DissectFileNotFoundError("File not found during mimetype"))

    fs_unix.map_file_entry("/test/file", vfile)

    # Also add a good file
    fs_unix.map_file_fh("/good/file.txt", BytesIO(b"good"))

    target_unix.add_plugin(MyWalkFsPlugin)

    # Should not crash
    results = list(target_unix.my_walk_fs(mimetype=True))
    assert len(results) > 0


def test_mywalkfs_empty_attr_list(fs_with_nested_file: Target) -> None:
    """Test that files without extended attributes have empty attr list."""
    results = list(fs_with_nested_file.my_walk_fs())

    file_entry = next((r for r in results if r.path == "/test/file"), None)
    assert file_entry is not None
    # attr should be empty list or not set
    assert file_entry.attr is None or file_entry.attr == []


