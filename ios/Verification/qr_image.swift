import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation

@main
struct QRImageRegression {
    static func main() throws {
        let fixtures = try JSONSerialization.jsonObject(
            with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        ) as! [String: Any]
        let record = (fixtures["qr"] as! [String: Any])["valid"] as! String
        let generator = CIFilter.qrCodeGenerator()
        generator.message = Data(record.utf8)
        generator.correctionLevel = "M"
        guard let image = generator.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
              let png = CIContext().pngRepresentation(
                of: image,
                format: .RGBA8,
                colorSpace: CGColorSpaceCreateDeviceRGB()
              ) else {
            fatalError("Could not create public QR fixture")
        }
        let decoded = try EnrollmentQRImage.payload(from: png)
        let parsed = try EnrollmentQR.parse(decoded)
        if CommandLine.arguments.count > 2 {
            try png.write(to: URL(fileURLWithPath: CommandLine.arguments[2]), options: .atomic)
        }
        precondition(parsed.boardID == "00112233445566778899aabbccddeeff")

        for bad in [Data(), Data("not an image".utf8), Data(repeating: 0, count: 20 * 1024 * 1024 + 1)] {
            do {
                _ = try EnrollmentQRImage.payload(from: bad)
                fatalError("Invalid QR image accepted")
            } catch { }
        }
        print("PASS: selected-image QR decode and empty, malformed, oversized rejection")
    }
}
