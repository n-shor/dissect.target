"""tests for the MFT attributes extraction plugin."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.filesystems.ntfs import NtfsFilesystem
from dissect.target.plugins.filesystem.ntfs.mft_attributes import (
    MftAttributesPlugin,
)
from tests._utils import absolute_path

if TYPE_CHECKING:
    from dissect.target.target import Target


@pytest.fixture
def mft_target(target_win: Target) -> Target:
    """fixture providing a target with NTFS MFT filesystem"""
    filesystem = NtfsFilesystem(mft=absolute_path("_data/plugins/filesystem/ntfs/mft/mft.raw").open("rb"))
    target_win.filesystems = [filesystem]
    target_win.add_plugin(MftAttributesPlugin)
    return target_win


def test_plugin_compatible_with_ntfs(mft_target: Target) -> None:
    """test that plugin is compatible when NTFS filesystems are present"""
    plugin = mft_target.mft_attributes
    assert plugin is not None
    assert isinstance(plugin, MftAttributesPlugin)


def test_plugin_incompatible_without_ntfs(target_win: Target) -> None:
    """test that plugin raises UnsupportedPluginError when no NTFS filesystems are found"""
    target_win.filesystems = []
    with pytest.raises(UnsupportedPluginError, match="No NTFS filesystems found"):
        target_win.add_plugin(MftAttributesPlugin)


def test_attributes_extraction_basic(mft_target: Target) -> None:
    """test basic extraction of attributes from MFT records."""
    records = list(mft_target.mft_attributes.attributes())
    assert len(records) > 0


def test_file_name_attributes_present(mft_target: Target) -> None:
    """test that FILE_NAME attributes are correctly extracted when present"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    for record in file_name_records:
        assert hasattr(record, "segment")
        assert hasattr(record, "sequence_number")
        assert hasattr(record, "attr_index")
        assert hasattr(record, "parent_directory_segment")
        assert hasattr(record, "parent_directory_sequence")
        assert hasattr(record, "name")
        assert hasattr(record, "namespace")
        assert record.segment >= 0
        assert record.sequence_number >= 0
        assert record.attr_index >= 0


def test_standard_info_attributes_present(mft_target: Target) -> None:
    """test that STANDARD_INFORMATION attributes are correctly extracted"""
    records = list(mft_target.mft_attributes.attributes())
    std_info_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/standard_info"]
    assert len(std_info_records) > 0

    for record in std_info_records:
        assert hasattr(record, "segment")
        assert hasattr(record, "sequence_number")
        assert hasattr(record, "file_attributes")
        assert hasattr(record, "security_id")
        assert record.segment >= 0
        assert record.sequence_number >= 0


def test_namespace_codes(mft_target: Target) -> None:
    """test that namespace codes are properly converted to strings"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    namespaces = {r.namespace for r in file_name_records}
    valid_namespaces = {"POSIX", "Win32", "DOS", "Win32+DOS", "Unknown"}
    assert namespaces.issubset(valid_namespaces)


def test_file_name_timestamps(mft_target: Target) -> None:
    """test that FILE_NAME attributes have valid timestamps"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    for record in file_name_records:
        assert record.creation_time is not None
        assert record.modification_time is not None
        assert record.access_time is not None
        assert record.mft_change_time is not None


def test_standard_info_timestamps(mft_target: Target) -> None:
    """test that STANDARD_INFORMATION attributes have valid timestamps"""
    records = list(mft_target.mft_attributes.attributes())
    std_info_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/standard_info"]

    for record in std_info_records:
        assert record.creation_time is not None
        assert record.modification_time is not None
        assert record.access_time is not None
        assert record.mft_change_time is not None


def test_file_name_struct_fields(mft_target: Target) -> None:
    """test that all FILE_NAME struct fields are present and valid"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    for record in file_name_records:
        assert record.allocated_size >= 0
        assert record.data_size >= 0
        assert record.packed_ea_size >= 0
        assert record.filename_length > 0


def test_standard_info_struct_fields(mft_target: Target) -> None:
    """test that all STANDARD_INFORMATION struct fields are present and valid"""
    records = list(mft_target.mft_attributes.attributes())
    std_info_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/standard_info"]

    for record in std_info_records:
        assert record.max_versions >= 0
        assert record.version_number >= 0
        assert record.class_id >= 0
        assert record.owner_id >= 0
        assert record.security_id >= 0
        assert record.quota_charged >= 0
        assert record.usn >= 0


def test_parent_directory_fields(mft_target: Target) -> None:
    """test that parent directory references (segment and sequence) are present"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    for record in file_name_records:
        assert record.parent_directory_segment >= 0
        assert record.parent_directory_sequence >= 0


def test_file_attributes_field(mft_target: Target) -> None:
    """test that file attributes are present in both types"""
    records = list(mft_target.mft_attributes.attributes())

    for segment in {r.segment for r in records}:
        segment_records = [r for r in records if r.segment == segment]

        std_info = next((r for r in segment_records if r._desc.name ==
                         "filesystem/ntfs/mft_attributes/standard_info"), None)
        file_names = [r for r in segment_records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

        if std_info:
            assert hasattr(std_info, "file_attributes")
            assert std_info.file_attributes >= 0

        for file_name in file_names:
            assert hasattr(file_name, "file_attributes")
            assert file_name.file_attributes >= 0


def test_segment_filter(mft_target: Target) -> None:
    """test filtering by specific MFT segment number"""
    all_records = list(mft_target.mft_attributes.attributes())
    if all_records:
        target_segment = all_records[0].segment
        filtered_records = list(mft_target.mft_attributes.attributes(segment=target_segment))
        assert len(filtered_records) > 0
        assert all(r.segment == target_segment for r in filtered_records)


def test_fs_index_filter_valid(mft_target: Target) -> None:
    """test filtering by filesystem index with valid index"""
    records = list(mft_target.mft_attributes.attributes(fs=0))
    assert len(records) > 0


def test_fs_index_filter_invalid(mft_target: Target) -> None:
    """test filtering by filesystem index with invalid index returns empty"""
    records = list(mft_target.mft_attributes.attributes(fs=999))
    assert len(records) == 0


def test_volume_uuid_present(mft_target: Target) -> None:
    """test that volume UUID is present in records"""
    records = list(mft_target.mft_attributes.attributes())
    for record in records:
        assert hasattr(record, "volume_uuid")


def test_segment_and_sequence_consistency_across_attributes(mft_target: Target) -> None:
    """test that records from the same MFT entry have consistent segment and sequence numbers"""
    records = list(mft_target.mft_attributes.attributes())

    segments_in_records = {r.segment for r in records}
    assert len(segments_in_records) > 0

    for segment in segments_in_records:
        segment_records = [r for r in records if r.segment == segment]

        # Verify all records for this segment share the exact same sequence number
        sequences = {r.sequence_number for r in segment_records}
        assert len(sequences) == 1, f"Segment {segment} has mismatched sequence numbers: {sequences}"


def test_attr_index_increments(mft_target: Target) -> None:
    """test that attribute indices are properly assigned"""
    records = list(mft_target.mft_attributes.attributes())
    file_name_records = [r for r in records if r._desc.name == "filesystem/ntfs/mft_attributes/filename"]

    for segment in {r.segment for r in file_name_records}:
        segment_attrs = [r for r in file_name_records if r.segment == segment]
        indices = sorted([r.attr_index for r in segment_attrs])
        assert indices == list(range(len(indices)))


def test_record_fields_accessible(mft_target: Target) -> None:
    """test that basic record fields are accessible"""
    records = list(mft_target.mft_attributes.attributes())
    assert len(records) > 0

    for record in records:
        assert hasattr(record, "segment")
        assert hasattr(record, "sequence_number")
        assert hasattr(record, "volume_uuid")
