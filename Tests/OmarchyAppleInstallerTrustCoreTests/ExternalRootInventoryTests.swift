#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class ExternalRootInventoryTests: XCTestCase {
    let gib: UInt64 = 1024 * 1024 * 1024
    let mib: UInt64 = 1024 * 1024

    func candidate(
      _ id: String,
      size: UInt64,
      isInternal: Bool = false,
      whole: Bool = true,
      writable: Bool = true,
      virtual: String = "Physical",
      scheme: String = "GUID_partition_scheme",
      partitions: [StoragePartition]
    ) -> ExternalDiskCandidate {
      ExternalDiskCandidate(
        identifier: id,
        sizeBytes: size,
        isInternal: isInternal,
        isWholeDisk: whole,
        isWritable: writable,
        virtualOrPhysical: virtual,
        contentScheme: scheme,
        partitions: partitions
      )
    }

    func part(
      _ id: String,
      offset: UInt64,
      size: UInt64,
      type: String = "Linux Filesystem",
      uuid: String = ""
    ) -> StoragePartition {
      StoragePartition(
        identifier: id,
        uuid: uuid,
        contentType: type,
        offsetBytes: offset,
        sizeBytes: size
      )
    }

    func testOnlyExternalPhysicalWritableWholeDisksAreTargets() {
      let disks = [
        candidate("disk0", size: 512 * gib, isInternal: true, partitions: []),
        candidate("disk4", size: 64 * gib, partitions: []),
        candidate("disk5", size: 64 * gib, partitions: []),
        candidate("disk6", size: 64 * gib, virtual: "Virtual", partitions: []),
        candidate("disk7", size: 64 * gib, writable: false, partitions: []),
        candidate("disk8", size: 64 * gib, whole: false, partitions: []),
      ]
      XCTAssertEqual(
        ExternalRootInventory.eligibleDisks(disks, systemDisk: "disk0").map(\.identifier),
        ["disk4", "disk5"]
      )
    }

    func testNoExternalDiskOffersNothing() throws {
      let disks = [candidate("disk0", size: 512 * gib, isInternal: true, partitions: [])]
      let targets = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: gib
      )
      XCTAssertEqual(targets, [])
    }

    func testFreeExtentsAreAlignedFilteredAndCarryRootBounds() throws {
      let disks = [
        candidate(
          "disk4", size: 64 * gib,
          partitions: [part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "AAAA-1111")]),
        candidate(
          "disk5", size: 64 * gib,
          partitions: [part("disk5s1", offset: 6 * gib, size: 30 * gib, type: "Apple_APFS")]),
      ]
      let targets = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      // disk4: the leading gap (~2 GiB) is below the 10 GiB minimum; the trailing gap
      // fits the recommendation. disk5: its leading gap (~6 GiB) is below the minimum;
      // the trailing gap (~28 GiB) fits the recommendation.
      XCTAssertEqual(
        targets.map { "\($0.diskIdentifier)/\($0.sourceIdentifier)" },
        ["disk4/disk4s1", "disk5/disk5s1"]
      )
      let large = targets[0]
      XCTAssertEqual(large.kind, "free")
      XCTAssertEqual(large.offsetBytes, 3 * gib)
      XCTAssertEqual(large.minimumInstallBytes, 20 * gib)
      XCTAssertEqual(large.recommendedInstallBytes, 20 * gib)
      // The trailing gap is the usable GPT range minus the partition end, aligned down.
      let rawEnd = 64 * gib - ExternalRootInventory.gptBackupReserveBytes
      let alignedEnd = rawEnd - rawEnd % ExternalRootInventory.gptUsableEndAlignmentBytes
      XCTAssertEqual(
        large.lengthBytes,
        (alignedEnd - 3 * gib) / mib * mib
      )
    }

    func testGapBelowRootFloorIsNotOffered() throws {
      let disks = [
        candidate(
          "disk4", size: 64 * gib,
          partitions: [part("disk4s1", offset: 1 * gib, size: 9 * gib + gib - mib, type: "EFI")])
      ]
      let targets = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: gib
      )
      // Leading gap (~1 GiB) and trailing gap (~54 GiB): the trailing gap exceeds 20 GiB,
      // so only that one is offered; the floor test holds for the leading gap.
      XCTAssertEqual(targets.count, 1)
      XCTAssertEqual(targets[0].sourceIdentifier, "disk4s1")
      XCTAssertEqual(targets[0].minimumInstallBytes, 20 * gib)

      let tiny = [
        candidate(
          "disk4", size: 20 * gib,
          partitions: [
            part("disk4s1", offset: 1 * gib, size: 17 * gib, type: "EFI"),
            part("disk4s2", offset: 18 * gib, size: 1 * gib, type: "EFI"),
          ])
      ]
      let none = try ExternalRootInventory.collectTargets(
        disks: tiny, systemDisk: "disk0",
        minimumRootBytes: 10000 * gib, recommendedRootBytes: 20000 * gib, partAlign: gib
      )
      XCTAssertEqual(none, [])
    }

    func testIdentityDigestBindsDiskPartitionsAndExtent() throws {
      let p = part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "AAAA-1111")
      let disks = [candidate("disk4", size: 64 * gib, partitions: [p])]
      let targets = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      XCTAssertEqual(targets.count, 1)
      let digest = targets[0].identityDigest
      XCTAssertTrue(digest.hasPrefix("sha256:"))
      XCTAssertEqual(digest.count, "sha256:".count + 64)

      let again = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      XCTAssertEqual(again[0].identityDigest, digest)

      let changedPart = part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "BBBB-2222")
      let changed = try ExternalRootInventory.collectTargets(
        disks: [candidate("disk4", size: 64 * gib, partitions: [changedPart])], systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      XCTAssertNotEqual(changed[0].identityDigest, digest)

      // A different disk or extent never reuses an approved digest.
      let otherDisk = ExternalRootInventory.identityDigest(
        diskIdentifier: "disk5", diskSizeBytes: 64 * gib, partitions: [p],
        kind: "free", sourceIdentifier: "disk4s1", offsetBytes: 3 * gib,
        lengthBytes: targets[0].lengthBytes
      )
      XCTAssertNotEqual(otherDisk, digest)
    }

    func testInvalidBoundsFailClosed() {
      let disks = [candidate("disk4", size: 64 * gib, partitions: [part("disk4s1", offset: 2 * gib, size: 1 * gib)])]
      XCTAssertThrowsError(
        try ExternalRootInventory.collectTargets(
          disks: disks, systemDisk: "disk0",
          minimumRootBytes: 0, recommendedRootBytes: 20 * gib, partAlign: gib)
      ) { XCTAssertEqual($0 as? ExternalRootError, .invalidRootMinimum) }
      XCTAssertThrowsError(
        try ExternalRootInventory.collectTargets(
          disks: disks, systemDisk: "disk0",
          minimumRootBytes: 20 * gib, recommendedRootBytes: 10 * gib, partAlign: gib)
      ) { XCTAssertEqual($0 as? ExternalRootError, .invalidRootRecommendation) }
      XCTAssertThrowsError(
        try ExternalRootInventory.collectTargets(
          disks: disks, systemDisk: "disk0",
          minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: 0)
      ) { XCTAssertEqual($0 as? ExternalRootError, .invalidAlignment) }
    }

    func testMalformedPartitionMapFailsClosed() {
      let cases: [[StoragePartition]] = [
        [],
        [part("disk4s1", offset: 60 * gib, size: 8 * gib)],  // past the end of the disk
        [
          part("disk4s1", offset: 1 * gib, size: 8 * gib),
          part("disk4s1", offset: 10 * gib, size: 8 * gib),
        ],
        [part("disk4s1", offset: 1 * gib, size: 0)],  // zero size
        [  // overlapping partitions
          part("disk4s1", offset: 1 * gib, size: 8 * gib),
          part("disk4s2", offset: 4 * gib, size: 8 * gib),
        ],
      ]
      for partitions in cases {
        let disks = [candidate("disk4", size: 64 * gib, partitions: partitions)]
        XCTAssertThrowsError(
          try ExternalRootInventory.collectTargets(
            disks: disks, systemDisk: "disk0",
            minimumRootBytes: 4 * gib, recommendedRootBytes: 8 * gib, partAlign: gib)
        )
      }
    }

    func testVerifyAcceptsAnUnchangedLayout() throws {
      let disks = [
        candidate(
          "disk4", size: 64 * gib,
          partitions: [part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "AAAA-1111")])
      ]
      let targets = try ExternalRootInventory.collectTargets(
        disks: disks, systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      XCTAssertEqual(targets.count, 1)
      let verified = try ExternalRootInventory.verify(target: targets[0], on: disks[0])
      XCTAssertEqual(verified, targets[0])
    }

    func testVerifyFailsClosed() throws {
      let disk = candidate(
        "disk4", size: 64 * gib,
        partitions: [part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "AAAA-1111")])
      let targets = try ExternalRootInventory.collectTargets(
        disks: [disk], systemDisk: "disk0",
        minimumRootBytes: 10 * gib, recommendedRootBytes: 20 * gib, partAlign: mib
      )
      let target = targets[0]

      func rebuilt(
        digest: String? = nil, diskId: String? = nil, kind: String? = nil, length: UInt64? = nil
      ) -> ExternalRootTarget {
        ExternalRootTarget(
          diskIdentifier: diskId ?? target.diskIdentifier,
          kind: kind ?? target.kind,
          sourceIdentifier: target.sourceIdentifier,
          offsetBytes: target.offsetBytes,
          lengthBytes: length ?? target.lengthBytes,
          minimumInstallBytes: target.minimumInstallBytes,
          recommendedInstallBytes: target.recommendedInstallBytes,
          identityDigest: digest ?? target.identityDigest
        )
      }

      XCTAssertThrowsError(
        try ExternalRootInventory.verify(
          target: rebuilt(digest: "sha256:" + String(repeating: "0", count: 64)), on: disk))
      XCTAssertThrowsError(try ExternalRootInventory.verify(target: rebuilt(diskId: "disk5"), on: disk))
      XCTAssertThrowsError(try ExternalRootInventory.verify(target: rebuilt(kind: "partition"), on: disk))
      XCTAssertThrowsError(try ExternalRootInventory.verify(target: rebuilt(length: 64 * gib), on: disk))

      // the same plan on a disk where the free extent is gone
      let gone = candidate(
        "disk4", size: 64 * gib,
        partitions: [
          part("disk4s1", offset: 2 * gib, size: 1 * gib, type: "EFI", uuid: "AAAA-1111"),
          part("disk4s2", offset: 3 * gib, size: 40 * gib, type: "EFI"),
        ]
      )
      XCTAssertThrowsError(try ExternalRootInventory.verify(target: target, on: gone))
    }

    func testDiskAndPartitionIdentifiers() {
      XCTAssertTrue(ExternalRootInventory.isDiskIdentifier("disk12"))
      XCTAssertFalse(ExternalRootInventory.isDiskIdentifier("disk4s1"))
      XCTAssertFalse(ExternalRootInventory.isDiskIdentifier("disk"))
      XCTAssertTrue(ExternalRootInventory.isPartitionIdentifier("disk4s1"))
      XCTAssertTrue(ExternalRootInventory.isPartitionIdentifier("disk4"))
      XCTAssertFalse(ExternalRootInventory.isPartitionIdentifier("disk4s"))
      XCTAssertFalse(ExternalRootInventory.isPartitionIdentifier("nvme0n1"))
    }
  }
#endif
