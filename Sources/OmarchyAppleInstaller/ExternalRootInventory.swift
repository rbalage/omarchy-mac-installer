// SPDX-License-Identifier: MIT
//
// Swift mirror of `Engine/overlay/src/omarchy_external.py`: external physical
// disks as Root targets for a split Omarchy install. The boot chain (stub, ESP
// and Boot) stays on the internal disk; an external disk carries only the
// Linux Root partition.
//
// This file is the Swift (TrustCore) side of slice I2: discovery of eligible
// external disks, their free extents and the identity digest that binds a
// chosen target to the disk layout. Nothing here is wired into the plan or
// the execution path yet — the contract change is a separate step.

import CryptoKit
import Foundation

public enum ExternalRootError: Error, Equatable, Sendable {
  case invalidAlignment
  case invalidRootMinimum
  case invalidRootRecommendation
  case invalidDiskSize(String)
  case noPartitionMap(String)
  case invalidPartitionMap(String)
  case targetMismatch(String)
}

/// One external physical disk as seen by `diskutil list -plist external physical`
/// plus its `diskutil info -plist <disk>` fields.
public struct ExternalDiskCandidate: Equatable, Sendable {
  public let identifier: String
  public let sizeBytes: UInt64
  public let isInternal: Bool
  public let isWholeDisk: Bool
  public let isWritable: Bool
  public let virtualOrPhysical: String
  public let contentScheme: String
  public let partitions: [StoragePartition]

  public init(
    identifier: String,
    sizeBytes: UInt64,
    isInternal: Bool,
    isWholeDisk: Bool,
    isWritable: Bool,
    virtualOrPhysical: String,
    contentScheme: String,
    partitions: [StoragePartition]
  ) {
    self.identifier = identifier
    self.sizeBytes = sizeBytes
    self.isInternal = isInternal
    self.isWholeDisk = isWholeDisk
    self.isWritable = isWritable
    self.virtualOrPhysical = virtualOrPhysical
    self.contentScheme = contentScheme
    self.partitions = partitions.sorted { $0.offsetBytes < $1.offsetBytes }
  }
}

/// A free extent on an external disk that can hold the Root partition.
/// Mirrors the dict returned by `collect_external_root_targets` in the Python helper.
public struct ExternalRootTarget: Equatable, Sendable {
  public let diskIdentifier: String
  public let kind: String
  public let sourceIdentifier: String
  public let offsetBytes: UInt64
  public let lengthBytes: UInt64
  public let minimumInstallBytes: UInt64
  public let recommendedInstallBytes: UInt64
  public let identityDigest: String
}

public enum ExternalRootInventory {
  /// Same threshold and GPT reserves as `StorageTopology` / upstream `DiskUtil`.
  public static let freeSpaceThresholdBytes: UInt64 = 16 * 1024 * 1024
  public static let gptHeaderReserveBytes: UInt64 = 40 * 512
  public static let gptBackupReserveBytes: UInt64 = 34 * 512
  public static let gptUsableEndAlignmentBytes: UInt64 = 4_096

  /// `disk[0-9]+` and `disk[0-9]+(s[0-9]+)?` as the Python helper checks them.
  public static func isDiskIdentifier(_ value: String) -> Bool {
    guard value.hasPrefix("disk") else { return false }
    let rest = value.dropFirst(4)
    return !rest.isEmpty && rest.allSatisfy(\.isNumber)
  }

  public static func isPartitionIdentifier(_ value: String) -> Bool {
    guard value.hasPrefix("disk") else { return false }
    let rest = value.dropFirst(4)
    let parts = rest.split(separator: "s", omittingEmptySubsequences: false)
    guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) else {
      return false
    }
    return true
  }

  /// Whole external physical disks that can be written, sorted by disk number.
  /// Same filter as `external_disks()`: never the system disk, attached disk
  /// images (Virtual) or read-only disks.
  public static func eligibleDisks(
    _ disks: [ExternalDiskCandidate],
    systemDisk: String
  ) -> [ExternalDiskCandidate] {
    disks
      .filter { disk in
        isDiskIdentifier(disk.identifier)
          && disk.identifier != systemDisk
          && !disk.isInternal
          && disk.isWholeDisk
          && disk.isWritable
          && ["Physical", "Unknown"].contains(disk.virtualOrPhysical)
      }
      .sorted {
        (Int($0.identifier.dropFirst(4)) ?? 0) < (Int($1.identifier.dropFirst(4)) ?? 0)
      }
  }

  /// Ordered partitions interleaved with synthesized free-space gaps strictly
  /// greater than `freeSpaceThresholdBytes`, matching `StorageTopology.diskSegments`
  /// and upstream `DiskUtil.get_partitions`.
  public static func segments(for disk: ExternalDiskCandidate) -> [StorageDiskSegment] {
    let partitions = disk.partitions.sorted { $0.offsetBytes < $1.offsetBytes }
    guard disk.contentScheme == "GUID_partition_scheme",
      disk.sizeBytes > gptHeaderReserveBytes + gptBackupReserveBytes
    else { return partitions.map { .partition($0) } }
    let rawEnd = disk.sizeBytes - gptBackupReserveBytes
    let alignedEnd = rawEnd - (rawEnd % gptUsableEndAlignmentBytes)
    guard alignedEnd > gptHeaderReserveBytes else {
      return partitions.map { .partition($0) }
    }
    var segments = [StorageDiskSegment]()
    var cursor = gptHeaderReserveBytes
    var previous = disk.identifier
    for partition in partitions {
      if partition.offsetBytes > cursor,
        partition.offsetBytes - cursor > freeSpaceThresholdBytes
      {
        segments.append(
          .freeSpace(
            afterIdentifier: previous,
            offsetBytes: cursor,
            sizeBytes: partition.offsetBytes - cursor
          )
        )
      }
      segments.append(.partition(partition))
      previous = partition.identifier
      cursor = partition.endBytes
    }
    if alignedEnd > cursor, alignedEnd - cursor > freeSpaceThresholdBytes {
      segments.append(
        .freeSpace(
          afterIdentifier: previous,
          offsetBytes: cursor,
          sizeBytes: alignedEnd - cursor
        )
      )
    }
    return segments
  }

  /// `sha256:<hex>` binding the external disk, its existing partitions and the
  /// chosen extent. Byte-compatible with `external_target_identity_digest()`:
  /// fields are `"<utf8 length>:<field>"` joined with `|`.
  public static func identityDigest(
    diskIdentifier: String,
    diskSizeBytes: UInt64,
    partitions: [StoragePartition],
    kind: String,
    sourceIdentifier: String,
    offsetBytes: UInt64,
    lengthBytes: UInt64
  ) -> String {
    var fields: [String] = [
      "omarchy.apple.external-root-identity",
      "1",
      diskIdentifier,
      String(diskSizeBytes),
      kind,
      sourceIdentifier,
      String(offsetBytes),
      String(lengthBytes),
    ]
    for part in partitions.sorted(by: { $0.offsetBytes < $1.offsetBytes }) {
      fields.append(contentsOf: [
        part.identifier,
        part.contentType,
        part.uuid,
        String(part.offsetBytes),
        String(part.sizeBytes),
      ])
    }
    let canonical = fields.map { "\($0.utf8.count):\($0)" }.joined(separator: "|")
    let digest = SHA256.hash(data: Data(canonical.utf8))
    return "sha256:" + digest.map { String(format: "%02x", $0) }.joined()
  }

  /// Free extents of eligible external disks that can carry the Root partition.
  /// Existing partitions are never offered for replacement here (same as the
  /// Python `collect_external_root_targets`).
  public static func collectTargets(
    disks: [ExternalDiskCandidate],
    systemDisk: String,
    minimumRootBytes: UInt64,
    recommendedRootBytes: UInt64,
    partAlign: UInt64
  ) throws -> [ExternalRootTarget] {
    guard partAlign != 0 else { throw ExternalRootError.invalidAlignment }
    guard minimumRootBytes != 0 else { throw ExternalRootError.invalidRootMinimum }
    guard recommendedRootBytes >= minimumRootBytes else {
      throw ExternalRootError.invalidRootRecommendation
    }
    var targets = [ExternalRootTarget]()
    for disk in eligibleDisks(disks, systemDisk: systemDisk) {
      guard disk.sizeBytes > 0 else { throw ExternalRootError.invalidDiskSize(disk.identifier) }
      guard !disk.partitions.isEmpty else { throw ExternalRootError.noPartitionMap(disk.identifier) }
      var seen = Set<String>()
      for part in disk.partitions {
        let end = part.offsetBytes.addingReportingOverflow(part.sizeBytes)
        guard isPartitionIdentifier(part.identifier),
          part.sizeBytes > 0,
          !end.overflow,
          end.partialValue <= disk.sizeBytes,
          seen.insert(part.identifier).inserted
        else { throw ExternalRootError.invalidPartitionMap(disk.identifier) }
      }
      guard
        zip(disk.partitions, disk.partitions.dropFirst()).allSatisfy({
          $0.endBytes <= $1.offsetBytes
        })
      else { throw ExternalRootError.invalidPartitionMap(disk.identifier) }
      for segment in segments(for: disk) where segment.isFreeSpace {
        guard case .freeSpace(let afterIdentifier, let offset, let size) = segment else { continue }
        let length = size / partAlign * partAlign
        guard length >= minimumRootBytes else { continue }
        let minimum = length >= recommendedRootBytes ? recommendedRootBytes : minimumRootBytes
        let digest = identityDigest(
          diskIdentifier: disk.identifier,
          diskSizeBytes: disk.sizeBytes,
          partitions: disk.partitions,
          kind: "free",
          sourceIdentifier: afterIdentifier,
          offsetBytes: offset,
          lengthBytes: length
        )
        targets.append(
          ExternalRootTarget(
            diskIdentifier: disk.identifier,
            kind: "free",
            sourceIdentifier: afterIdentifier,
            offsetBytes: offset,
            lengthBytes: length,
            minimumInstallBytes: minimum,
            recommendedInstallBytes: recommendedRootBytes,
            identityDigest: digest
          )
        )
      }
    }
    return targets
  }

  /// Re-verifies a planned target against the live disk right before the
  /// extent is turned into the Root partition. Fails closed when the disk, the
  /// free extent or any existing partition no longer matches the plan.
  public static func verify(
    target: ExternalRootTarget,
    on disk: ExternalDiskCandidate
  ) throws -> ExternalRootTarget {
    guard disk.sizeBytes > 0 else { throw ExternalRootError.invalidDiskSize(disk.identifier) }
    guard !disk.partitions.isEmpty else { throw ExternalRootError.noPartitionMap(disk.identifier) }
    var seen = Set<String>()
    for part in disk.partitions {
      let end = part.offsetBytes.addingReportingOverflow(part.sizeBytes)
      guard isPartitionIdentifier(part.identifier),
        part.sizeBytes > 0,
        !end.overflow,
        end.partialValue <= disk.sizeBytes,
        seen.insert(part.identifier).inserted
      else { throw ExternalRootError.invalidPartitionMap(disk.identifier) }
    }
    guard
      zip(disk.partitions, disk.partitions.dropFirst()).allSatisfy({
        $0.endBytes <= $1.offsetBytes
      })
    else { throw ExternalRootError.invalidPartitionMap(disk.identifier) }
    guard target.diskIdentifier == disk.identifier else {
      throw ExternalRootError.targetMismatch("another disk")
    }
    guard target.kind == "free", isPartitionIdentifier(target.sourceIdentifier) else {
      throw ExternalRootError.targetMismatch("unsupported kind or source")
    }
    guard target.lengthBytes > 0, target.offsetBytes <= disk.sizeBytes,
      disk.sizeBytes - target.offsetBytes >= target.lengthBytes
    else { throw ExternalRootError.targetMismatch("extent past the disk") }
    guard
      segments(for: disk).contains(where: { segment in
        guard case .freeSpace(let after, let offset, let size) = segment else { return false }
        return after == target.sourceIdentifier && offset == target.offsetBytes
          && size >= target.lengthBytes
      })
    else { throw ExternalRootError.targetMismatch("extent gone") }
    let digest = identityDigest(
      diskIdentifier: disk.identifier,
      diskSizeBytes: disk.sizeBytes,
      partitions: disk.partitions,
      kind: target.kind,
      sourceIdentifier: target.sourceIdentifier,
      offsetBytes: target.offsetBytes,
      lengthBytes: target.lengthBytes
    )
    guard digest == target.identityDigest else {
      throw ExternalRootError.targetMismatch("digest mismatch")
    }
    return target
  }

  /// Builds the candidates from the `diskutil` plists: the
  /// `diskutil list -plist external physical` output, a per-disk
  /// `diskutil info -plist <disk>` dictionary and a per-partition
  /// `diskutil info -plist <partition>` dictionary, supplied by closures.
  public static func candidates(
    listPlist: Data,
    diskInfo: (String) throws -> Data,
    partitionInfo: (String) throws -> Data
  ) throws -> [ExternalDiskCandidate] {
    guard
      let root = try PropertyListSerialization.propertyList(
        from: listPlist, options: [], format: nil
      ) as? [String: Any],
      let allDisks = root["AllDisksAndPartitions"] as? [[String: Any]]
    else { throw ExternalRootError.noPartitionMap("list") }
    var result = [ExternalDiskCandidate]()
    for entry in allDisks {
      guard let identifier = entry["DeviceIdentifier"] as? String,
        let size = Self.uint64(entry["Size"]),
        let scheme = entry["Content"] as? String
      else { continue }
      guard
        let info = try PropertyListSerialization.propertyList(
          from: try diskInfo(identifier), options: [], format: nil
        ) as? [String: Any]
      else { continue }
      var partitions = [StoragePartition]()
      for raw in (entry["Partitions"] as? [[String: Any]] ?? []) {
        guard let name = raw["DeviceIdentifier"] as? String,
          let pinfo = try PropertyListSerialization.propertyList(
            from: try partitionInfo(name), options: [], format: nil
          ) as? [String: Any],
          let offset = Self.uint64(pinfo["PartitionMapPartitionOffset"]),
          let partSize = Self.uint64(pinfo["Size"]),
          let content = pinfo["Content"] as? String
        else { throw ExternalRootError.invalidPartitionMap(identifier) }
        partitions.append(
          StoragePartition(
            identifier: name,
            uuid: (pinfo["DiskUUID"] as? String) ?? "",
            contentType: content,
            offsetBytes: offset,
            sizeBytes: partSize,
            volumeName: (pinfo["VolumeName"] as? String) ?? ""
          )
        )
      }
      // Fail closed: a disk whose info does not state these is left out,
      // never treated as an external target.
      guard let isInternal = info["Internal"] as? Bool,
        let isWholeDisk = info["WholeDisk"] as? Bool,
        let isWritable = info["Writable"] as? Bool
      else { continue }
      result.append(
        ExternalDiskCandidate(
          identifier: identifier,
          sizeBytes: size,
          isInternal: isInternal,
          isWholeDisk: isWholeDisk,
          isWritable: isWritable,
          virtualOrPhysical: (info["VirtualOrPhysical"] as? String) ?? "",
          contentScheme: scheme,
          partitions: partitions
        )
      )
    }
    return result
  }

  private static func uint64(_ raw: Any?) -> UInt64? {
    switch raw {
    case let value as UInt64: return value
    case let value as Int where value >= 0: return UInt64(value)
    case let value as NSNumber: return value.uint64Value
    default: return nil
    }
  }
}
