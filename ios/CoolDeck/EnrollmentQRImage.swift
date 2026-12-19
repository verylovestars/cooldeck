import Foundation
import Vision

/// Decodes one QR payload from a user-selected image. It never interprets or logs the payload.
enum EnrollmentQRImage {
    enum Failure: LocalizedError {
        case unsupported
        var errorDescription: String? {
            "No single supported recovery QR was found in that image. Choose a clear image containing only your board’s QR code."
        }
    }


    static func payload(from imageData: Data) throws -> String {
        guard !imageData.isEmpty, imageData.count <= 20 * 1024 * 1024 else { throw Failure.unsupported }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try VNImageRequestHandler(data: imageData).perform([request])
        let payloads = Set((request.results ?? []).compactMap(\.payloadStringValue))
        guard payloads.count == 1, let payload = payloads.first, payload.utf8.count <= 512 else {
            throw Failure.unsupported
        }
        return payload
    }
}
