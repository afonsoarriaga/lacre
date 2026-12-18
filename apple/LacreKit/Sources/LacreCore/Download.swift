import Foundation

/// Downloads of keys and key-server answers, which stop past a size limit (D20): a key file is
/// small, and a server mustn't be able to fill the Mac's memory.
enum Download {
    static let limit = 8 * 1024 * 1024

    static func data(_ session: URLSession, for request: URLRequest, limit: Int = limit) async throws -> (Data, Int) {
        let (bytes, response) = try await session.bytes(for: request)
        if response.expectedContentLength > Int64(limit) {
            throw URLError(.dataLengthExceedsMaximum)
        }
        var data = Data()
        data.reserveCapacity(Int(max(0, min(response.expectedContentLength, Int64(limit)))))
        for try await byte in bytes {
            data.append(byte)
            if data.count > limit {
                throw URLError(.dataLengthExceedsMaximum)
            }
        }
        return (data, (response as? HTTPURLResponse)?.statusCode ?? 0)
    }
}
