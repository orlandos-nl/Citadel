@testable import Citadel
import Logging
import NIO
import NIOSSH
import XCTest

final class SFTPRefusedTests: XCTestCase {
    /// OpenSSH without an sftp subsystem refuses the request and leaves the
    /// channel open; the version promise has to fail on the refusal itself.
    func testRefusedSubsystemFailsInsteadOfWaiting() throws {
        let channel = EmbeddedChannel()
        let responses = SFTPResponses(sftpVersion: channel.eventLoop.makePromise())
        try channel.pipeline.addHandler(
            SFTPClientInboundHandler(responses: responses, logger: Logger(label: "test"))
        ).wait()
        try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22)).wait()
        XCTAssertTrue(channel.isActive)

        channel.pipeline.fireUserInboundEventTriggered(ChannelFailureEvent())

        XCTAssertThrowsError(try responses.sftpVersion.futureResult.wait()) { error in
            guard case CitadelError.channelFailure = error else {
                return XCTFail("unexpected error: \(error)")
            }
        }
        XCTAssertFalse(channel.isActive)
    }
}
