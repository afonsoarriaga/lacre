import Foundation

/// An email's subject, for the name of the copy handed to Lacre: "Lunch on Friday.eml".
public enum EmailSubject {
    /// The decoded Subject header (RFC 2047 encoded words), or `nil`.
    public static func of(_ data: Data) -> String? {
        let end = data.range(of: Data("\r\n\r\n".utf8)) ?? data.range(of: Data("\n\n".utf8))
        let head = String(decoding: data[data.startIndex..<(end?.lowerBound ?? data.endIndex)], as: UTF8.self)
            .replacingOccurrences(of: "\r\n", with: "\n")
        var value: String?
        for line in head.split(separator: "\n", omittingEmptySubsequences: false) {
            if value != nil, let first = line.first, first == " " || first == "\t" {
                value! += String(line)
            } else if value != nil {
                break
            } else if line.lowercased().hasPrefix("subject:") {
                value = String(line.dropFirst("subject:".count))
            }
        }
        guard let value else { return nil }
        let subject = decodeWords(value).trimmingCharacters(in: .whitespaces)
        return subject.isEmpty ? nil : subject
    }

    /// A file name from the subject: one plain line, no slashes or colons, not too long.
    public static func fileName(_ data: Data) -> String {
        let subject = of(data) ?? ""
        let plain = subject.unicodeScalars.map { s -> String in
            if CharacterSet.controlCharacters.contains(s) || s == "/" || s == ":" || s == "\\" { return " " }
            if (0x200B...0x200F).contains(s.value) || (0x202A...0x202E).contains(s.value) || (0x2066...0x2069).contains(s.value) { return "" }
            return String(s)
        }.joined()
        let name = String(plain.split(separator: " ").joined(separator: " ").prefix(80))
            .trimmingCharacters(in: CharacterSet(charactersIn: " ."))
        return (name.isEmpty ? "Email" : name) + ".eml"
    }

    /// `=?charset?B|Q?text?=` words; the space between two of them doesn't count.
    private static func decodeWords(_ s: String) -> String {
        let pattern = /=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/
        var out = ""
        var rest = Substring(s)
        var lastWasWord = false
        while let match = rest.firstMatch(of: pattern) {
            let between = rest[rest.startIndex..<match.range.lowerBound]
            if !(lastWasWord && between.allSatisfy(\.isWhitespace)) { out += between }
            let (_, charset, kind, text) = match.output
            if let decoded = decode(String(text), kind: kind.uppercased(), charset: String(charset)) {
                out += decoded
            } else {
                out += rest[match.range]
            }
            lastWasWord = true
            rest = rest[match.range.upperBound...]
        }
        return out + rest
    }

    private static func decode(_ text: String, kind: String, charset: String) -> String? {
        let bytes: Data?
        if kind == "B" {
            bytes = Data(base64Encoded: text)
        } else {
            var data = Data()
            var chars = Array(text.utf8)[...]
            while let c = chars.popFirst() {
                if c == UInt8(ascii: "_") {
                    data.append(0x20)
                } else if c == UInt8(ascii: "="), chars.count >= 2,
                    let byte = UInt8(String(decoding: chars.prefix(2), as: UTF8.self), radix: 16)
                {
                    data.append(byte)
                    chars = chars.dropFirst(2)
                } else {
                    data.append(c)
                }
            }
            bytes = data
        }
        guard let bytes else { return nil }
        let cf = CFStringConvertIANACharSetNameToEncoding(charset.split(separator: "*").first.map(String.init) as CFString? ?? "utf-8" as CFString)
        let encoding = cf == kCFStringEncodingInvalidId
            ? String.Encoding.utf8 : String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(cf))
        return String(data: bytes, encoding: encoding)
    }
}
