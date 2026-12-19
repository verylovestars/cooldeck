import Foundation

/// Syntax validation only. A QR record neither authenticates a board nor grants ownership.
struct EnrollmentQR {
    let boardID: String
    let secret: Data

    enum Invalid: LocalizedError {
        case record
        var errorDescription: String? { "This is not a supported CoolDeck QR record. Use the original device recovery QR." }
    }

    static func parse(_ text: String) throws -> EnrollmentQR {
        guard text.utf8.count <= 512 else { throw Invalid.record }
        let bytes = Array(text.utf8)
        var cursor = 0
        func whitespace() {
            while cursor < bytes.count && [9, 10, 13, 32].contains(bytes[cursor]) { cursor += 1 }
        }
        func consume(_ byte: UInt8) throws {
            whitespace()
            guard cursor < bytes.count, bytes[cursor] == byte else { throw Invalid.record }
            cursor += 1
        }
        func string() throws -> String {
            whitespace()
            let start = cursor
            try consume(34)
            while cursor < bytes.count {
                let byte = bytes[cursor]
                cursor += 1
                if byte == 92 {
                    guard cursor < bytes.count else { throw Invalid.record }
                    cursor += 1
                } else if byte == 34 {
                    guard let value = try? JSONDecoder().decode(String.self, from: Data(bytes[start..<cursor])) else { throw Invalid.record }
                    return value
                }
            }
            throw Invalid.record
        }
        try consume(123)
        var fields: [String: String] = [:]
        for index in 0..<3 {
            if index > 0 { try consume(44) }
            let key = try string()
            guard ["version", "board_id", "bootstrap_secret"].contains(key), fields[key] == nil else { throw Invalid.record }
            try consume(58)
            if key == "version" {
                try consume(49)
                fields[key] = "1"
            } else {
                fields[key] = try string()
            }
        }
        try consume(125)
        whitespace()
        guard cursor == bytes.count,
              let boardID = fields["board_id"], boardID.utf8.count == 32,
              boardID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let encoded = fields["bootstrap_secret"], encoded.utf8.count == 43,
              encoded.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }),
              let secret = Data(base64Encoded: encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "="), secret.count == 32,
              secret.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == encoded
        else { throw Invalid.record }
        return EnrollmentQR(boardID: boardID, secret: secret)
    }
}
