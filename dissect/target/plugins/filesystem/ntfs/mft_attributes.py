"""NTFS MFT attributes extraction plugin.

this plugin extracts and correlates FILE_NAME and STANDARD_INFORMATION attributes
from NTFS MFT records.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import FILE_RECORD_SEGMENT_IN_USE

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.record import TargetRecordDescriptor
from dissect.target.plugin import Plugin, arg, export
from dissect.target.plugins.filesystem.ntfs.utils import get_volume_identifier

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.ntfs import MftRecord
    from flow.record import Record

    from dissect.target.filesystems.ntfs import NtfsFilesystem
    from dissect.target.target import Target


FileNameAttributeRecord = TargetRecordDescriptor(
    "filesystem/ntfs/mft_attributes/filename",
    [
        ("uint32", "segment"),
        ("uint16", "sequence_number"),
        ("uint32", "attr_index"),
        ("varint", "parent_directory_segment"),
        ("uint16", "parent_directory_sequence"),
        ("datetime", "creation_time"),
        ("datetime", "modification_time"),
        ("datetime", "mft_change_time"),
        ("datetime", "access_time"),
        ("varint", "allocated_size"),
        ("varint", "data_size"),
        ("uint32", "file_attributes"),
        ("uint32", "packed_ea_size"),
        ("varint", "filename_length"),
        ("string", "namespace"),
        ("path", "name"),
        ("string", "volume_uuid"),
    ],
)

StandardInformationAttributeRecord = TargetRecordDescriptor(
    "filesystem/ntfs/mft_attributes/standard_info",
    [
        ("uint32", "segment"),
        ("uint16", "sequence_number"),
        ("datetime", "creation_time"),
        ("datetime", "modification_time"),
        ("datetime", "mft_change_time"),
        ("datetime", "access_time"),
        ("uint32", "file_attributes"),
        ("uint32", "max_versions"),
        ("uint32", "version_number"),
        ("uint32", "class_id"),
        ("uint32", "owner_id"),
        ("uint32", "security_id"),
        ("varint", "quota_charged"),
        ("varint", "usn"),
        ("string", "volume_uuid"),
    ],
)


class MftAttributesPlugin(Plugin):
    """extract and correlate FILE_NAME and STANDARD_INFORMATION attributes from NTFS MFT"""

    __namespace__ = "mft_attributes"

    def __init__(self, target: Target):
        super().__init__(target)
        self.ntfs_filesystems = [fs for fs in self.target.filesystems if fs.__type__ == "ntfs"]

    def check_compatible(self) -> None:
        if not self.ntfs_filesystems:
            raise UnsupportedPluginError("No NTFS filesystems found")

    @export(record=[FileNameAttributeRecord, StandardInformationAttributeRecord])
    @arg("--fs", type=int, help="optional filesystem index (zero-indexed)")
    @arg("--segment", type=int, help="optional specific MFT segment number")
    def attributes(
        self, fs: int | None = None, segment: int | None = None
    ) -> Iterator[FileNameAttributeRecord | StandardInformationAttributeRecord]:
        """extract FILE_NAME and STANDARD_INFORMATION attributes from NTFS MFT records.

        this plugin correlates FILE_NAME and STANDARD_INFORMATION attributes for each MFT record.

        Args:
            fs: optional filesystem index to limit extraction to a specific NTFS filesystem.
            segment: optional specific MFT segment number to extract.
        """
        filesystems: list[NtfsFilesystem] = []

        if fs is not None:
            try:
                filesystems = [self.ntfs_filesystems[fs]]
            except IndexError:
                self.target.log.exception("NTFS filesystem with index %d does not exist", fs)
                return
        else:
            filesystems = self.ntfs_filesystems

        for filesystem in filesystems:
            volume_uuid = get_volume_identifier(filesystem)

            try:
                segments_iter = filesystem.ntfs.mft.segments()

                for record in segments_iter:
                    if segment is not None and record.segment != segment:
                        continue

                    try:
                        yield from self._extract_attributes(record, volume_uuid)
                    except Exception as e:
                        self.target.log.warning("Error processing MFT segment %d: %s", record.segment, str(e))
                        self.target.log.debug("", exc_info=e)

            except Exception:
                self.target.log.exception("Error reading MFT from filesystem.")

    def _extract_attributes(self, record: MftRecord, volume_uuid: str) -> Iterator[Record]:
        """extract FILE_NAME and STANDARD_INFORMATION attributes from a single record"""
        segment = record.segment
        is_allocated = bool(record.header.Flags & FILE_RECORD_SEGMENT_IN_USE)
        sequence_number = record.header.SequenceNumber

        if not is_allocated:
            return

        try:
            std_info_attrs = record.attributes.STANDARD_INFORMATION
            if std_info_attrs:
                std_attr = std_info_attrs[0]
                yield StandardInformationAttributeRecord(
                    segment=segment,
                    sequence_number=sequence_number,
                    creation_time=std_attr.creation_time,
                    modification_time=std_attr.last_modification_time,
                    mft_change_time=std_attr.last_change_time,
                    access_time=std_attr.last_access_time,
                    file_attributes=std_attr.file_attributes,
                    max_versions=getattr(std_attr, "max_versions", 0),
                    version_number=getattr(std_attr, "version_number", 0),
                    class_id=getattr(std_attr, "class_id", 0),
                    owner_id=getattr(std_attr, "owner_id", 0),
                    security_id=getattr(std_attr, "security_id", 0),
                    quota_charged=getattr(std_attr, "quota_charged", 0),
                    usn=getattr(std_attr, "usn", 0),
                    volume_uuid=volume_uuid,
                )
        except Exception as e:
            self.target.log.debug("Could not extract STANDARD_INFORMATION from segment %d: %s", segment, str(e))

        try:
            file_name_attrs = record.attributes.FILE_NAME
            for attr_idx, fn_attr in enumerate(file_name_attrs):
                actual_fn = fn_attr.attribute

                parent_segment = actual_fn.attr.ParentDirectory.SegmentNumberLowPart
                parent_sequence = actual_fn.attr.ParentDirectory.SequenceNumber

                yield FileNameAttributeRecord(
                    segment=segment,
                    sequence_number=sequence_number,
                    attr_index=attr_idx,
                    parent_directory_segment=parent_segment,
                    parent_directory_sequence=parent_sequence,
                    creation_time=actual_fn.creation_time,
                    modification_time=actual_fn.last_modification_time,
                    mft_change_time=actual_fn.last_change_time,
                    access_time=actual_fn.last_access_time,
                    allocated_size=actual_fn.allocated_size,
                    data_size=actual_fn.file_size,
                    file_attributes=int(actual_fn.file_attributes),
                    packed_ea_size=actual_fn.attr.EaSize,
                    filename_length=len(actual_fn.file_name),
                    namespace=self._get_namespace(actual_fn.flags & 0x03),
                    name=actual_fn.file_name,
                    volume_uuid=volume_uuid,
                )
        except Exception as e:
            self.target.log.debug("Could not extract FILE_NAME attributes from segment %d: %s", segment, str(e))

    @staticmethod
    def _get_namespace(namespace_code: int) -> str:
        """convert namespace code to human-readable string"""
        namespaces = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32+DOS"}
        return namespaces.get(namespace_code, "Unknown")
