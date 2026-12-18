import Foundation
import UniformTypeIdentifiers

/// The email Mail shows once Lacre has decrypted or checked it (D27): rebuilt from what Lacre
/// read, with the same rules as Lacre's own window (UX §3.3a). Plain text only, never a web
/// page; only what was encrypted or signed, never parts that came outside it.
public enum RebuiltEmail {
    /// `outer`: the email as it arrived, for the headers when the protected ones aren't there.
    public static func make(_ opened: OpenedMessage, outer: Data) -> Data {
        var text = ""
        var files: [EmailAttachment] = []
        var shown: EmailContent?
        if let email = opened.email {
            text = email.text
            // Files that came next to an inline-PGP text: only those Lacre decrypted with it
            // (each encrypted on its own, as Mailvelope sends them).
            files = email.outsideAttachments ? email.attachments.filter(\.decrypted) : email.attachments
            shown = email
        } else if let archive = opened.archive {
            text = archive.text ?? ""
            files = archive.files
        } else if let name = opened.fileName {
            files = [EmailAttachment(name: name, data: opened.text)]
        } else {
            text = String(decoding: opened.text, as: UTF8.self)
        }

        // Mail wants a whole email: every header as it came, except those about the content,
        // which is new. The subject is the one Lacre shows (from inside the encryption when
        // there is one there); the addresses inside replace the outer ones only when a good
        // signature covers them (`protectedHeaders`), and only those that are there.
        var drop: Set<String> = ["mime-version"]
        var own: [String] = []
        if let subject = shown?.subject {
            drop.insert("subject")
            own.append("Subject: \(encodedWord(subject))")
        }
        if let shown, shown.protectedHeaders {
            for (name, list) in [("From", shown.from), ("To", shown.to), ("Cc", shown.cc)] where !list.isEmpty {
                drop.insert(name.lowercased())
                own.append("\(name): \(addresses(list))")
            }
        }
        own.append("MIME-Version: 1.0")
        let headers = Headers(outer)
        let boundary = "lacre-\(UUID().uuidString)"
        own += files.isEmpty
            ? ["Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit"]
            : ["Content-Type: multipart/mixed; boundary=\"\(boundary)\""]
        let head = headers.block(keeping: drop, adding: own, length: headers.length)
        func lines(_ part: String) -> Data {
            Data((headers.eol == "\n" ? part.replacingOccurrences(of: "\r\n", with: "\n") : part).utf8)
        }
        let body = textPart(text)
        guard !files.isEmpty else {
            return Data(head.utf8) + lines(String(body.split(separator: "\r\n\r\n", maxSplits: 1).last ?? ""))
        }
        // The line break before a boundary belongs to the boundary: one more, so the text ends
        // with a line break and Mail shows the files below it, not after its last word.
        var out = "--\(boundary)\r\n" + body + "\r\n"
        for file in files {
            out += "--\(boundary)\r\n" + filePart(file)
        }
        out += "--\(boundary)--\r\n"
        return Data(head.utf8) + lines(out)
    }

    /// The same rebuilt email for another copy of the original: Mail hands over one email with
    /// CRLF line endings one time and LF the next. It gets the line endings and the header
    /// length (where Mail cuts it) of `outer`.
    public static func refit(_ rebuilt: Data, to outer: Data) -> Data {
        let target = Headers(outer)
        var source = Headers(rebuilt)
        let body = String(decoding: rebuilt[(rebuilt.startIndex + source.length)...], as: UTF8.self)
        func ending(_ s: String) -> String {
            let lf = s.replacingOccurrences(of: "\r\n", with: "\n")
            return target.eol == "\n" ? lf : lf.replacingOccurrences(of: "\n", with: "\r\n")
        }
        source.eol = target.eol
        source.fields = source.fields.map { ($0.name, ending($0.raw)) }
        let head = source.block(keeping: ["x-lacre-padding"], adding: [], length: target.length, keepContent: true)
        return Data(head.utf8) + Data(ending(body).utf8)
    }

    private static func textPart(_ text: String) -> String {
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\n", with: "\r\n")
        return "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            + lines + (lines.hasSuffix("\r\n") ? "" : "\r\n")
    }

    private static func filePart(_ file: EmailAttachment) -> String {
        let ext = (file.name as NSString).pathExtension
        let type = UTType(filenameExtension: ext)?.preferredMIMEType ?? "application/octet-stream"
        let name = file.name.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(.init(charactersIn: ".-_"))) ?? "file"
        return "Content-Type: \(type)\r\nContent-Disposition: attachment; filename*=utf-8''\(name)\r\n"
            + "Content-Transfer-Encoding: base64\r\n\r\n" + base64(file.data)
    }

    private static func base64(_ data: Data) -> String {
        data.base64EncodedString(options: [.lineLength76Characters, .endLineWithCarriageReturn, .endLineWithLineFeed]) + "\r\n"
    }

    /// RFC 2047, only when needed.
    private static func encodedWord(_ s: String) -> String {
        let plain = s.unicodeScalars.allSatisfy { $0.isASCII && $0.value >= 0x20 && $0.value != 0x7F }
        return plain ? s : "=?utf-8?B?\(Data(s.utf8).base64EncodedString())?="
    }

    /// An address list for a header. Names are always a quoted string or an encoded word, so a
    /// name like `Alice <alice@bank.example>, x` can't read as another address (RFC 5322).
    /// Addresses with characters an address can't have are left out.
    private static func addresses(_ list: [EmailAddress]) -> String {
        list.compactMap { a in
            guard let email = a.email, !email.contains(where: { " <>,;\"\\()[]:\r\n\t".contains($0) }) else {
                return nil
            }
            guard let name = a.name, !name.isEmpty else { return email }
            return "\(displayName(name)) <\(email)>"
        }.joined(separator: ", ")
    }

    /// RFC 2047 when it isn't ASCII, otherwise an RFC 5322 quoted string.
    static func displayName(_ name: String) -> String {
        let plain = name.unicodeScalars.allSatisfy { $0.isASCII && $0.value >= 0x20 && $0.value != 0x7F }
        guard plain else { return encodedWord(name) }
        return "\"" + name.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// The email's header lines as they came, folded lines kept together.
    private struct Headers {
        var fields: [(name: String, raw: String)] = []
        /// Bytes from the start to the body, the blank line included.
        var length = 0
        /// The email's line ending: CRLF, or LF as Mail sometimes stores emails.
        var eol = "\r\n"

        init(_ data: Data) {
            let end = data.range(of: Data("\r\n\r\n".utf8)) ?? data.range(of: Data("\n\n".utf8))
            length = (end?.upperBound ?? data.endIndex) - data.startIndex
            if let end, data[end.lowerBound] == UInt8(ascii: "\n") { eol = "\n" }
            let head = String(decoding: data[data.startIndex..<(end?.lowerBound ?? data.endIndex)], as: UTF8.self)
                .replacingOccurrences(of: "\r\n", with: "\n")
            for line in head.split(separator: "\n", omittingEmptySubsequences: false) {
                if let first = line.first, first == " " || first == "\t", !fields.isEmpty {
                    fields[fields.count - 1].raw += eol + line
                } else if let colon = line.firstIndex(of: ":") {
                    fields.append((line[..<colon].lowercased(), String(line)))
                }
            }
        }

        /// The header block, blank line included, exactly `length` bytes long: the original
        /// headers except `drop` and the Content-… ones, then `adding`, then padding.
        ///
        /// Mail shows a decoded email by cutting it where the original email's headers ended
        /// (its log: "Header range … body range retrieved"), so the decrypted email's headers
        /// must end at the same byte. Headers Mail doesn't show (Received, ARC, DKIM, …) go
        /// first if there isn't room; an X-Lacre-Padding header fills the rest.
        func block(keeping drop: Set<String>, adding: [String], length: Int, keepContent: Bool = false) -> String {
            let optional: Set<String> = [
                "received", "arc-seal", "arc-message-signature", "arc-authentication-results",
                "dkim-signature", "x-received", "x-google-smtp-source", "x-gm-message-state",
                "authentication-results", "received-spf", "x-forwarded-to", "x-forwarded-for",
            ]
            var kept = fields.filter { !drop.contains($0.name) && (keepContent || !$0.name.hasPrefix("content-")) }
            let added = adding.map { $0 + eol }.joined()
            func size(_ kept: [(name: String, raw: String)]) -> Int {
                kept.reduce(0) { $0 + $1.raw.utf8.count + eol.utf8.count } + added.utf8.count + eol.utf8.count
            }
            let minPadding = "X-Lacre-Padding: .".utf8.count + eol.utf8.count
            while size(kept) + minPadding > length,
                let i = kept.lastIndex(where: { optional.contains($0.name) || $0.name.hasPrefix("x-") })
            {
                kept.remove(at: i)
            }
            var head = kept.map { $0.raw + eol }.joined() + added
            let missing = length - size(kept)
            if missing >= minPadding {
                // "X-Lacre-Padding: ....", folded every 900 characters (eol and a space).
                var fill = missing - "X-Lacre-Padding: ".utf8.count - eol.utf8.count
                var line = "X-Lacre-Padding: "
                var first = true
                while fill > 0 {
                    if !first {
                        line += eol + " "
                        fill -= eol.utf8.count + 1
                    }
                    let n = min(max(fill, 1), 900)
                    line += String(repeating: ".", count: n)
                    fill -= n
                    first = false
                }
                head += line + eol
            }
            return head + eol
        }
    }
}
