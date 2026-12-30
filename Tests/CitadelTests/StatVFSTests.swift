import NIO
import XCTest
@testable import Citadel

final class StatVFSTests: XCTestCase {
    private let fields: [UInt64] = [4096, 4096, 1_000_000, 500_000, 400_000, 100_000, 90_000, 80_000, 42, 1, 255]

    func testParsesRawOpenSSHLayout() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 128)
        for field in fields { buffer.writeInteger(field) }
        let stats = try SFTPStatVFS(buffer: buffer)
        XCTAssertEqual(stats.blockSize, 4096)
        XCTAssertEqual(stats.fragmentSize, 4096)
        XCTAssertEqual(stats.blocks, 1_000_000)
        XCTAssertEqual(stats.blocksAvailable, 400_000)
        XCTAssertEqual(stats.maxNameLength, 255)
        XCTAssertEqual(stats.freeBytes, 400_000 * 4096)
        XCTAssertEqual(stats.totalBytes, 1_000_000 * 4096)
    }

    func testParsesStringWrappedLayout() throws {
        var payload = ByteBufferAllocator().buffer(capacity: 128)
        for field in fields { payload.writeInteger(field) }
        var buffer = ByteBufferAllocator().buffer(capacity: 128)
        buffer.writeInteger(UInt32(payload.readableBytes))
        buffer.writeBuffer(&payload)
        let stats = try SFTPStatVFS(buffer: buffer)
        XCTAssertEqual(stats.freeBytes, 400_000 * 4096)
        XCTAssertEqual(stats.totalBytes, 1_000_000 * 4096)
    }

    func testFallsBackToBlockSizeWhenFragmentSizeIsZero() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 128)
        var fields = fields
        fields[1] = 0
        for field in fields { buffer.writeInteger(field) }
        let stats = try SFTPStatVFS(buffer: buffer)
        XCTAssertEqual(stats.freeBytes, 400_000 * 4096)
    }

    func testRejectsTruncatedPayload() {
        var buffer = ByteBufferAllocator().buffer(capacity: 16)
        buffer.writeInteger(UInt64(1))
        XCTAssertThrowsError(try SFTPStatVFS(buffer: buffer))
    }
}
