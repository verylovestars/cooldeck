import Foundation

// Compile with EnrollmentQR.swift, then pass protocol/fixtures.json.
// Prints counts only; never prints QR input or decoded credentials.
let fixtureURL = URL(fileURLWithPath: CommandLine.arguments[1])
let document = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
let fixtures = document["qr"] as! [String: Any]
let valid = fixtures["valid"] as! String
let parsed = try EnrollmentQR.parse(valid)
precondition(parsed.boardID == "00112233445566778899aabbccddeeff")
precondition(parsed.secret.map { String(format: "%02x", $0) }.joined() == fixtures["secret_hex"] as! String)
let invalid = (fixtures["invalid"] as! [String]) + [
    valid.replacingOccurrences(of: "\"version\":1", with: "\"version\":1.0"),
    valid.replacingOccurrences(of: "\"version\":1", with: "\"version\":true"),
    valid.replacingOccurrences(of: "\"version\":1", with: "\"version\":1,\"ver\\u0073ion\":1"),
    valid.replacingOccurrences(of: "\"version\":1", with: "\"version\":1,\"unknown\":1"),
    valid.replacingOccurrences(of: "Hh8\"", with: "Hh9\""),
    valid.replacingOccurrences(of: "Hh8\"", with: "Hh8=\""),
    valid + "false",
    String(repeating: " ", count: 513) + valid
]
for input in invalid {
    do {
        _ = try EnrollmentQR.parse(input)
        fatalError("Invalid QR accepted")
    } catch EnrollmentQR.Invalid.record {
        // Expected protocol rejection.
    }
}
_ = try EnrollmentQR.parse(" \n" + valid + "\t")
let reordered = "{\"bootstrap_secret\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"board_id\":\"00112233445566778899aabbccddeeff\",\"version\":1}"
_ = try EnrollmentQR.parse(reordered)
print("QR parity passed: 3 valid records and \(invalid.count) rejection cases")
