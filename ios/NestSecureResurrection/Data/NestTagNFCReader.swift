import Foundation
import NestGuardCore
import Security
#if canImport(CoreNFC)
import CoreNFC
#endif

/// Reads a Nest Tag (Nevis) over iOS CoreNFC ISO-7816 using the read-only pairing sequence:
/// 1. SELECT \xFFNestAuth\x00\x02 -> token ID & serial
/// 2. 80 02 00 00 00 -> 65-byte uncompressed NIST P-256 public key
/// 3. 80 03 00 00 10 <16B random challenge> 00 -> DER ECDSA signature proving key ownership
final class NestTagNFCReader: NSObject {
    static var isReadingAvailable: Bool {
        #if canImport(CoreNFC)
        return NFCTagReaderSession.readingAvailable
        #else
        return false
        #endif
    }

    #if canImport(CoreNFC)
    private var session: NFCTagReaderSession?
    #endif
    private var completion: ((NestTagScanResult) -> Void)?

    func beginScan(completion: @escaping (NestTagScanResult) -> Void) {
        #if canImport(CoreNFC)
        guard NFCTagReaderSession.readingAvailable else {
            completion(NestTagScanResult(error: "NFC tag scanning is not available on this device or requires signing with a paid Apple Developer account."))
            return
        }
        self.completion = completion
        let session = NFCTagReaderSession(pollingOption: [.iso14443], delegate: self, queue: nil)
        session?.alertMessage = "Hold your Nest Tag near the top of your iPhone."
        self.session = session
        session?.begin()
        #else
        completion(NestTagScanResult(error: "NFC scanning is unavailable on this platform."))
        #endif
    }
}

#if canImport(CoreNFC)
extension NestTagNFCReader: NFCTagReaderSessionDelegate {
    func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

    func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        let cb = completion
        completion = nil
        self.session = nil
        if let nfcErr = error as? NFCReaderError, nfcErr.code == .readerSessionInvalidationErrorUserCanceled {
            return
        }
        DispatchQueue.main.async {
            cb?(NestTagScanResult(error: error.localizedDescription))
        }
    }

    func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let first = tags.first, case let .iso7816(isoTag) = first else {
            session.invalidate(errorMessage: "That doesn't look like a Nest Tag.")
            return
        }
        session.connect(to: first) { [weak self] err in
            guard let self else { return }
            if let err {
                session.invalidate(errorMessage: err.localizedDescription)
                return
            }
            Task {
                let result = await self.readNestTag(isoTag)
                let cb = self.completion
                self.completion = nil
                self.session = nil
                if result.isReady {
                    session.alertMessage = "Nest Tag scanned!"
                    session.invalidate()
                } else {
                    session.invalidate(errorMessage: result.error ?? "Couldn't read Nest Tag.")
                }
                await MainActor.run {
                    cb?(result)
                }
            }
        }
    }

    private func sendAPDU(_ tag: NFCISO7816Tag, cla: UInt8, ins: UInt8, p1: UInt8, p2: UInt8, data: Data = Data(), le: Int = 256) async throws -> (Data, UInt16) {
        let apdu = NFCISO7816APDU(instructionClass: cla, instructionCode: ins, p1Parameter: p1, p2Parameter: p2, data: data, expectedResponseLength: le)
        let (resp, sw1, sw2) = try await tag.sendCommand(apdu: apdu)
        return (resp, (UInt16(sw1) << 8) | UInt16(sw2))
    }

    private func readNestTag(_ tag: NFCISO7816Tag) async -> NestTagScanResult {
        do {
            let aid = Data([0xFF, 0x4E, 0x65, 0x73, 0x74, 0x41, 0x75, 0x74, 0x68, 0x00, 0x02])
            let (desc, swSel) = try await sendAPDU(tag, cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00, data: aid, le: 256)
            guard swSel == 0x9000, desc.count >= 19 else {
                return NestTagScanResult(error: "That doesn't look like a Nest Tag.")
            }
            let deviceId = desc[10..<18].map { String(format: "%02x", $0) }.joined()
            let serialLen = Int(desc[18])
            let serial: String
            if desc.count >= 19 + serialLen {
                serial = String(data: desc[19..<(19 + serialLen)], encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            } else {
                serial = ""
            }

            let (pubKey, swPub) = try await sendAPDU(tag, cla: 0x80, ins: 0x02, p1: 0x00, p2: 0x00, le: 256)
            guard swPub == 0x9000, pubKey.count == 65, pubKey[0] == 0x04 else {
                return NestTagScanResult(deviceId: deviceId, serial: serial, error: "Couldn't read the security key from this Nest Tag.")
            }

            var challengeBytes = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, challengeBytes.count, &challengeBytes)
            let challenge = Data(challengeBytes)
            let (sig, swSig) = try await sendAPDU(tag, cla: 0x80, ins: 0x03, p1: 0x00, p2: 0x00, data: challenge, le: 256)
            guard swSig == 0x9000, sig.count >= 8, sig[0] == 0x30 else {
                return NestTagScanResult(deviceId: deviceId, serial: serial, error: "Hold the tag flat against your iPhone a moment longer and try again.")
            }

            return NestTagScanResult(
                deviceId: deviceId,
                serial: serial,
                publicKeyHex: pubKey.map { String(format: "%02x", $0) }.joined(),
                challengeHex: challenge.map { String(format: "%02x", $0) }.joined(),
                signatureHex: sig.map { String(format: "%02x", $0) }.joined()
            )
        } catch {
            return NestTagScanResult(error: "Moved too soon. Hold your Nest Tag flat against your iPhone until it finishes.")
        }
    }
}
#endif
