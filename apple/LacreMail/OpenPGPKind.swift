import Foundation

/// What kind of OpenPGP email a raw message is, from its top-level Content-Type (PGP/MIME,
/// RFC 3156) or an armored block in the body (inline PGP, as Mailvelope sends).
/// Only looks; nothing is decrypted or checked here.
enum OpenPGPKind: Equatable {
    case encrypted
    case signed

    init?(email data: Data) {
        let (headers, bodyStart) = Self.headerBlock(data)
        let type = Self.contentType(headers)
        if type.contains("multipart/encrypted"), type.contains("application/pgp-encrypted") {
            self = .encrypted
            return
        }
        if type.contains("multipart/signed"), type.contains("application/pgp-signature") {
            self = .signed
            return
        }
        let body = data[bodyStart...]
        if body.range(of: Data("-----BEGIN PGP MESSAGE-----".utf8)) != nil {
            self = .encrypted
        } else if body.range(of: Data("-----BEGIN PGP SIGNED MESSAGE-----".utf8)) != nil {
            self = .signed
        } else {
            return nil
        }
    }

    /// The header lines (unfolded, lowercased) and where the body starts.
    private static func headerBlock(_ data: Data) -> ([String], Data.Index) {
        let end = data.range(of: Data("\r\n\r\n".utf8)) ?? data.range(of: Data("\n\n".utf8))
        let bodyStart = end?.upperBound ?? data.endIndex
        let raw = String(decoding: data[data.startIndex..<(end?.lowerBound ?? data.endIndex)], as: UTF8.self)
        var lines: [String] = []
        for line in raw.replacingOccurrences(of: "\r\n", with: "\n").split(separator: "\n", omittingEmptySubsequences: false) {
            if let first = line.first, first == " " || first == "\t", !lines.isEmpty {
                lines[lines.count - 1] += " " + line.trimmingCharacters(in: .whitespaces)
            } else {
                lines.append(String(line))
            }
        }
        return (lines.map { $0.lowercased() }, bodyStart)
    }

    private static func contentType(_ headers: [String]) -> String {
        headers.first { $0.hasPrefix("content-type:") } ?? ""
    }
}
