import CryptoKit
import Foundation

// MARK: - Constants & Errors

public enum WoBLEConstants {
    public static let serviceUUIDString = "0000FEAF-0000-1000-8000-00805F9B34FB"
    public static let serviceShortUUIDString = "FEAF"
    public static let c1UUIDString = "18EE2EF5-263D-4559-959F-4F9C429F9D11" // Client -> Guard (write)
    public static let c2UUIDString = "18EE2EF5-263D-4559-959F-4F9C429F9D12" // Guard -> Client (indicate/notify)
    public static let handshakeReq = Data([0x6E, 0x6C, 0x23, 0x00, 0x00, 0x00, 0xF7, 0x00, 0x06])
    /// OpenWeave IdentifyRequestMessage (16 bytes): fabric=Any, modes=Any, vendor=0xFFFF, product=0xFFFF.
    public static let identifyReqPayload = Data([
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF,
    ])

    public static let nestVendorID: UInt16 = 0x235A
    public static let nestGuardProductID: UInt16 = 0x000C

    public static let localNodeID: UInt64 = 0x0000000000000099
    public static let sessionKeyID: UInt16 = 0x2001
    public static let paseProtocolConfig: UInt32 = 0x235A0001
}

public enum GuardBLEProvisionError: Error, LocalizedError, Equatable, Sendable {
    case invalidInput(String)
    case bluetoothUnavailable(String)
    case authenticationFailed(String)
    case exchangeError(String)
    case statusReport(profile: UInt32, code: UInt16)
    case timeout(String)
    case disconnected

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg): return msg
        case .bluetoothUnavailable(let msg): return msg
        case .authenticationFailed(let msg): return msg
        case .exchangeError(let msg): return msg
        case .statusReport(let profile, let code):
            if profile == 0x00000004 {
                return "Wrong 6-character Entry Key or authentication rejected. Check the label on the bottom of your Nest Guard."
            }
            if profile == 0x00000003 {
                switch code {
                case 0x0002:
                    return "Wi-Fi network not found. Check your 2.4 GHz network name (SSID) and try again."
                case 0x0003:
                    return "Wrong Wi-Fi password or Nest Guard could not authenticate with your router."
                case 0x0004:
                    return "Nest Guard connected to Wi-Fi but did not receive an IP address from your router."
                case 0x0008:
                    return "Nest Guard's saved Wi-Fi list is full. Factory-reset the Guard and try again."
                default:
                    return String(
                        format: "Nest Guard could not join that Wi-Fi network (code 0x%04x). Check the 2.4 GHz Wi-Fi name and password.",
                        code
                    )
                }
            }
            return String(format: "Nest Guard returned an error (profile 0x%08x, code 0x%04x).", profile, code)
        case .timeout(let msg): return msg
        case .disconnected: return "Nest Guard disconnected during setup."
        }
    }
}

public struct FEAFGuardInfo: Equatable, Sendable {
    public let vendorID: UInt16
    public let productID: UInt16
    public let nodeID: UInt64
    public let nodeIDHex: String
    public let statusFlags: UInt8?

    public init(vendorID: UInt16, productID: UInt16, nodeID: UInt64, nodeIDHex: String, statusFlags: UInt8?) {
        self.vendorID = vendorID
        self.productID = productID
        self.nodeID = nodeID
        self.nodeIDHex = nodeIDHex
        self.statusFlags = statusFlags
    }
}

public struct WeaveDecodedMessage: Equatable, Sendable {
    public let ver: UInt8
    public let enc: UInt8
    public let keyID: UInt16
    public let mid: UInt32
    public let src: UInt64
    public let dst: UInt64
    public let prof: UInt32
    public let mtype: UInt8
    public let eid: UInt16
    public let body: Data
    public let micOk: Bool
}

public struct ZKPProof: Equatable, Sendable {
    public let gx: WeaveBigUInt
    public let gr: WeaveBigUInt
    public let b: WeaveBigUInt
}

// MARK: - Pure-Swift Unsigned Arbitrary-Precision Integer (MODP-1024 J-PAKE)

public struct WeaveBigUInt: Equatable, Comparable, Hashable, Sendable {
    /// Little-endian base-2^32 limbs, with no trailing zero limbs (zero is empty array).
    public private(set) var words: [UInt32]

    public static let zero = WeaveBigUInt(words: [])
    public static let one = WeaveBigUInt(words: [1])

    public init(words: [UInt32]) {
        var w = words
        while w.last == 0 { w.removeLast() }
        self.words = w
    }

    public init(_ value: UInt64) {
        if value == 0 {
            self.words = []
        } else {
            let lo = UInt32(truncatingIfNeeded: value)
            let hi = UInt32(truncatingIfNeeded: value >> 32)
            self.words = hi == 0 ? [lo] : [lo, hi]
        }
    }

    public init?(hex: String) {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }
        let padded = cleaned.count % 2 == 1 ? "0" + cleaned : cleaned
        var bytes = Data()
        bytes.reserveCapacity(padded.count / 2)
        var idx = padded.startIndex
        while idx < padded.endIndex {
            let next = padded.index(idx, offsetBy: 2)
            guard let byte = UInt8(padded[idx..<next], radix: 16) else { return nil }
            bytes.append(byte)
            idx = next
        }
        self.init(bigEndianData: bytes)
    }

    public init(bigEndianData data: Data) {
        let trimmed = data.drop(while: { $0 == 0 })
        if trimmed.isEmpty {
            self.init(words: [])
            return
        }
        let bytes = Array(trimmed)
        let wordCount = (bytes.count + 3) / 4
        var w = [UInt32](repeating: 0, count: wordCount)
        for i in 0..<bytes.count {
            let b = UInt32(bytes[bytes.count - 1 - i])
            w[i / 4] |= b << ((i % 4) * 8)
        }
        self.init(words: w)
    }

    public init(littleEndianData data: Data) {
        if data.isEmpty {
            self.init(words: [])
            return
        }
        let bytes = Array(data)
        let wordCount = (bytes.count + 3) / 4
        var w = [UInt32](repeating: 0, count: wordCount)
        for i in 0..<bytes.count {
            w[i / 4] |= UInt32(bytes[i]) << ((i % 4) * 8)
        }
        self.init(words: w)
    }

    public var isZero: Bool { words.isEmpty }

    public var bitWidth: Int {
        guard let last = words.last else { return 0 }
        return (words.count - 1) * 32 + (32 - last.leadingZeroBitCount)
    }

    public func bit(at index: Int) -> Bool {
        let wi = index / 32
        guard wi < words.count else { return false }
        return ((words[wi] >> (index % 32)) & 1) != 0
    }

    public func toBigEndianData() -> Data {
        if words.isEmpty { return Data() }
        var out = [UInt8]()
        out.reserveCapacity(words.count * 4)
        for wi in stride(from: words.count - 1, through: 0, by: -1) {
            let w = words[wi]
            out.append(UInt8((w >> 24) & 0xFF))
            out.append(UInt8((w >> 16) & 0xFF))
            out.append(UInt8((w >> 8) & 0xFF))
            out.append(UInt8(w & 0xFF))
        }
        let firstNonZero = out.firstIndex(where: { $0 != 0 }) ?? out.count
        return Data(out[firstNonZero...])
    }

    public func toLittleEndianFixed(_ size: Int) throws -> Data {
        let be = toBigEndianData()
        guard be.count <= size else {
            throw GuardBLEProvisionError.exchangeError("BigUInt (\(be.count) bytes) exceeds fixed size \(size)")
        }
        var out = [UInt8](repeating: 0, count: size)
        let beArr = Array(be)
        for i in 0..<beArr.count {
            out[i] = beArr[beArr.count - 1 - i]
        }
        return Data(out)
    }

    public static func < (lhs: WeaveBigUInt, rhs: WeaveBigUInt) -> Bool {
        if lhs.words.count != rhs.words.count {
            return lhs.words.count < rhs.words.count
        }
        for i in stride(from: lhs.words.count - 1, through: 0, by: -1) {
            if lhs.words[i] != rhs.words[i] {
                return lhs.words[i] < rhs.words[i]
            }
        }
        return false
    }

    public static func + (lhs: WeaveBigUInt, rhs: WeaveBigUInt) -> WeaveBigUInt {
        let n = max(lhs.words.count, rhs.words.count)
        var out = [UInt32](repeating: 0, count: n + 1)
        var carry: UInt64 = 0
        for i in 0..<n {
            let a = i < lhs.words.count ? UInt64(lhs.words[i]) : 0
            let b = i < rhs.words.count ? UInt64(rhs.words[i]) : 0
            let sum = a + b + carry
            out[i] = UInt32(truncatingIfNeeded: sum)
            carry = sum >> 32
        }
        if carry != 0 { out[n] = UInt32(carry) }
        return WeaveBigUInt(words: out)
    }

    /// Requires lhs >= rhs.
    public static func - (lhs: WeaveBigUInt, rhs: WeaveBigUInt) -> WeaveBigUInt {
        precondition(lhs >= rhs, "WeaveBigUInt subtraction underflow")
        var out = lhs.words
        var borrow: Int64 = 0
        for i in 0..<out.count {
            let a = Int64(out[i])
            let b = i < rhs.words.count ? Int64(rhs.words[i]) : 0
            var diff = a - b - borrow
            if diff < 0 {
                diff += (1 << 32)
                borrow = 1
            } else {
                borrow = 0
            }
            out[i] = UInt32(diff)
        }
        return WeaveBigUInt(words: out)
    }

    public static func * (lhs: WeaveBigUInt, rhs: WeaveBigUInt) -> WeaveBigUInt {
        if lhs.isZero || rhs.isZero { return .zero }
        var out = [UInt32](repeating: 0, count: lhs.words.count + rhs.words.count)
        for i in 0..<lhs.words.count {
            let a = UInt64(lhs.words[i])
            var carry: UInt64 = 0
            for j in 0..<rhs.words.count {
                let prod = a * UInt64(rhs.words[j]) + UInt64(out[i + j]) + carry
                out[i + j] = UInt32(truncatingIfNeeded: prod)
                carry = prod >> 32
            }
            out[i + rhs.words.count] = UInt32(truncatingIfNeeded: UInt64(out[i + rhs.words.count]) + carry)
        }
        return WeaveBigUInt(words: out)
    }

    /// Returns `(quotient, remainder)` using fast in-place binary long division on 32-bit limbs.
    public func quotientAndRemainder(dividingBy divisor: WeaveBigUInt) -> (quotient: WeaveBigUInt, remainder: WeaveBigUInt) {
        precondition(!divisor.isZero, "Division by zero")
        if self < divisor { return (.zero, self) }
        if self == divisor { return (.one, .zero) }

        let totalBits = self.bitWidth
        var qWords = [UInt32](repeating: 0, count: self.words.count)
        var rem = [UInt32]()
        rem.reserveCapacity(divisor.words.count + 1)
        let dWords = divisor.words

        for bitIndex in stride(from: totalBits - 1, through: 0, by: -1) {
            // rem = (rem << 1) | bit(bitIndex)
            var carry: UInt32 = self.bit(at: bitIndex) ? 1 : 0
            for i in 0..<rem.count {
                let nextCarry = rem[i] >> 31
                rem[i] = (rem[i] << 1) | carry
                carry = nextCarry
            }
            if carry != 0 {
                rem.append(carry)
            }
            // Compare rem >= divisor
            if Self.compareWords(rem, dWords) >= 0 {
                Self.subtractWordsInPlace(&rem, dWords)
                qWords[bitIndex / 32] |= (1 << (bitIndex % 32))
            }
        }
        return (WeaveBigUInt(words: qWords), WeaveBigUInt(words: rem))
    }

    public static func % (lhs: WeaveBigUInt, rhs: WeaveBigUInt) -> WeaveBigUInt {
        lhs.quotientAndRemainder(dividingBy: rhs).remainder
    }

    public func modMul(_ other: WeaveBigUInt, modulus: WeaveBigUInt) -> WeaveBigUInt {
        (self * other) % modulus
    }

    public func modPow(exponent: WeaveBigUInt, modulus: WeaveBigUInt) -> WeaveBigUInt {
        precondition(!modulus.isZero, "Modulus must be nonzero")
        if modulus == .one { return .zero }
        var result = WeaveBigUInt.one
        var base = self % modulus
        let bits = exponent.bitWidth
        for i in 0..<bits {
            if exponent.bit(at: i) {
                result = (result * base) % modulus
            }
            if i + 1 < bits {
                base = (base * base) % modulus
            }
        }
        return result
    }

    public static func randomBelow(_ bound: WeaveBigUInt) -> WeaveBigUInt {
        precondition(!bound.isZero, "Bound must be positive")
        let bits = bound.bitWidth
        let byteLen = (bits + 7) / 8
        let topBits = bits % 8
        let topMask: UInt8 = topBits == 0 ? 0xFF : UInt8((1 << topBits) - 1)
        var rng = SystemRandomNumberGenerator()
        var bytes = [UInt8](repeating: 0, count: byteLen)
        while true {
            for i in 0..<byteLen {
                bytes[i] = UInt8.random(in: 0...255, using: &rng)
            }
            bytes[0] &= topMask
            let candidate = WeaveBigUInt(bigEndianData: Data(bytes))
            if candidate < bound {
                return candidate
            }
        }
    }

    private static func compareWords(_ a: [UInt32], _ b: [UInt32]) -> Int {
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for i in stride(from: a.count - 1, through: 0, by: -1) {
            if a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        }
        return 0
    }

    private static func subtractWordsInPlace(_ a: inout [UInt32], _ b: [UInt32]) {
        var borrow: Int64 = 0
        for i in 0..<a.count {
            let av = Int64(a[i])
            let bv = i < b.count ? Int64(b[i]) : 0
            var diff = av - bv - borrow
            if diff < 0 {
                diff += (1 << 32)
                borrow = 1
            } else {
                borrow = 0
            }
            a[i] = UInt32(diff)
        }
        while a.last == 0 { a.removeLast() }
    }
}

// MARK: - OpenWeave PASE Config-1 & AES-128-CTR

public enum WeavePASECrypto {
    public static let P = WeaveBigUInt(hex:
        "E0A67598CD1B763BC98C8ABB333E5DDA0CD3AA0E5E1FB5BA8A7B4EABC10BA338" +
        "FAE06DD4B90FDA70D7CF0CB0C638BE3341BEC0AF8A7330A3307DED2299A0EE60" +
        "6DF035177A239C34A912C202AA5F83B9C4A7CF0235B5316BFC6EFB9A24841125" +
        "8B30B839AF172440F32563056CB67A861158DDD90E6A894C72A5BBEF9E286C6B"
    )!
    public static let Q = WeaveBigUInt(hex: "E950511EAB424B9A19A2AEB4E159B7844C589C4F")!
    public static let G = WeaveBigUInt(hex:
        "D29D5121B0423C2769AB21843E5A3240FF19CACC792264E3BB6BE4F78EDD1B15" +
        "C4DFF7F1D905431F0AB16790E1F773B5CE01C804E509066A9919F5195F4ABC58" +
        "189FD9FF987389CB5BEDF21B4DAB4F8B76A055FFE2770988FE2EC2DE11AD9221" +
        "9F0B351869AC24DA3D7BA87011A701CE8EE7BFE49486ED4527B7186CA4610A75"
    )!

    private static let sbox: [UInt8] = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ]
    private static let rcon: [UInt8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]

    private static func xtime(_ a: UInt8) -> UInt8 {
        (a & 0x80) != 0 ? ((a << 1) ^ 0x1B) : (a << 1)
    }

    private static func expandKey128(_ key: [UInt8]) -> [[UInt8]] {
        var w = [[UInt8]]()
        w.reserveCapacity(44)
        for i in stride(from: 0, to: 16, by: 4) {
            w.append([key[i], key[i + 1], key[i + 2], key[i + 3]])
        }
        for i in 4..<44 {
            var temp = w[i - 1]
            if i % 4 == 0 {
                temp = [sbox[Int(temp[1])] ^ rcon[(i / 4) - 1], sbox[Int(temp[2])], sbox[Int(temp[3])], sbox[Int(temp[0])]]
            }
            w.append([w[i - 4][0] ^ temp[0], w[i - 4][1] ^ temp[1], w[i - 4][2] ^ temp[2], w[i - 4][3] ^ temp[3]])
        }
        var rkeys = [[UInt8]]()
        rkeys.reserveCapacity(11)
        for r in 0..<11 {
            var rk = [UInt8]()
            rk.reserveCapacity(16)
            for c in 0..<4 {
                rk.append(contentsOf: w[r * 4 + c])
            }
            rkeys.append(rk)
        }
        return rkeys
    }

    /// Encrypt a single 16-byte block with AES-128-ECB (FIPS-197).
    public static func aes128ECBBlock(key16: Data, block16: Data) throws -> Data {
        guard key16.count == 16 else { throw GuardBLEProvisionError.invalidInput("AES-128 key must be 16 bytes") }
        guard block16.count == 16 else { throw GuardBLEProvisionError.invalidInput("AES block must be 16 bytes") }
        let rkeys = expandKey128(Array(key16))
        let blk = Array(block16)
        var s = (0..<16).map { blk[$0] ^ rkeys[0][$0] }
        for rnd in 1...10 {
            s = [
                sbox[Int(s[0])], sbox[Int(s[5])], sbox[Int(s[10])], sbox[Int(s[15])],
                sbox[Int(s[4])], sbox[Int(s[9])], sbox[Int(s[14])], sbox[Int(s[3])],
                sbox[Int(s[8])], sbox[Int(s[13])], sbox[Int(s[2])], sbox[Int(s[7])],
                sbox[Int(s[12])], sbox[Int(s[1])], sbox[Int(s[6])], sbox[Int(s[11])],
            ]
            if rnd < 10 {
                for c in stride(from: 0, to: 16, by: 4) {
                    let a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3]
                    let t = a0 ^ a1 ^ a2 ^ a3
                    s[c] = a0 ^ t ^ xtime(a0 ^ a1)
                    s[c + 1] = a1 ^ t ^ xtime(a1 ^ a2)
                    s[c + 2] = a2 ^ t ^ xtime(a2 ^ a3)
                    s[c + 3] = a3 ^ t ^ xtime(a3 ^ a0)
                }
            }
            let rk = rkeys[rnd]
            for i in 0..<16 { s[i] ^= rk[i] }
        }
        return Data(s)
    }

    /// Weave v1 AES-128-CTR: counter = BE(srcNode:64) | BE(msgID:32) | BE(blockIdx:32).
    public static func weaveAES128CTR(key16: Data, srcNode: UInt64, msgID: UInt32, data: Data) throws -> Data {
        guard key16.count == 16 else { throw GuardBLEProvisionError.invalidInput("AES-128 key must be 16 bytes") }
        let bytes = Array(data)
        var out = [UInt8](repeating: 0, count: bytes.count)
        var blkIdx: UInt32 = 0
        var off = 0
        while off < bytes.count {
            var ctr = Data(capacity: 16)
            var beSrc = srcNode.bigEndian
            var beMid = msgID.bigEndian
            var beBlk = blkIdx.bigEndian
            withUnsafeBytes(of: &beSrc) { ctr.append(contentsOf: $0) }
            withUnsafeBytes(of: &beMid) { ctr.append(contentsOf: $0) }
            withUnsafeBytes(of: &beBlk) { ctr.append(contentsOf: $0) }
            let ks = Array(try aes128ECBBlock(key16: key16, block16: ctr))
            let len = min(16, bytes.count - off)
            for i in 0..<len {
                out[off + i] = bytes[off + i] ^ ks[i]
            }
            off += 16
            blkIdx &+= 1
        }
        return Data(out)
    }

    public static func sha1(_ data: Data) -> Data {
        Data(Insecure.SHA1.hash(data: data))
    }

    public static func hmacSHA1(key: Data, data: Data) -> Data {
        let sym = SymmetricKey(data: key)
        return Data(HMAC<Insecure.SHA1>.authenticationCode(for: data, using: sym))
    }

    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= x ^ y
        }
        return diff == 0
    }

    public static func weaveBNHashBytes(_ n: WeaveBigUInt) -> Data {
        if n.isZero { return Data([0x00, 0x00]) }
        var out = Data([0x00])
        out.append(n.toBigEndianData())
        return out
    }

    public static func bignumSHA1(_ n: WeaveBigUInt) -> Data {
        sha1(weaveBNHashBytes(n))
    }

    public static func jpakeZKPHash(zkpg: WeaveBigUInt, gr: WeaveBigUInt, gx: WeaveBigUInt, name: String) -> WeaveBigUInt {
        var hasher = Insecure.SHA1()
        let items: [Data] = [
            zkpg.toBigEndianData(),
            gr.toBigEndianData(),
            gx.toBigEndianData(),
            Data(name.utf8),
        ]
        for item in items {
            var beLen = UInt16(item.count).bigEndian
            withUnsafeBytes(of: &beLen) { hasher.update(bufferPointer: $0) }
            hasher.update(data: item)
        }
        return WeaveBigUInt(bigEndianData: Data(hasher.finalize()))
    }

    public static func jpakeGenZKP(x: WeaveBigUInt, zkpg: WeaveBigUInt, name: String) -> ZKPProof {
        let gx = zkpg.modPow(exponent: x, modulus: P)
        let r = WeaveBigUInt.randomBelow(Q)
        let gr = zkpg.modPow(exponent: r, modulus: P)
        let h = jpakeZKPHash(zkpg: zkpg, gr: gr, gx: gx, name: name)
        let xhModQ = (x * h) % Q
        let b: WeaveBigUInt
        if r >= xhModQ {
            b = r - xhModQ
        } else {
            b = (r + Q) - xhModQ
        }
        return ZKPProof(gx: gx, gr: gr, b: b)
    }

    public static func jpakeVerifyZKP(gx: WeaveBigUInt, gr: WeaveBigUInt, b: WeaveBigUInt, zkpg: WeaveBigUInt, peerName: String) -> Bool {
        guard gx > .one && gx < P else { return false }
        guard gr > .zero && gr < P else { return false }
        guard b < Q else { return false }
        guard gx.modPow(exponent: Q, modulus: P) == .one else { return false }
        guard gr.modPow(exponent: Q, modulus: P) == .one else { return false }
        let h = jpakeZKPHash(zkpg: zkpg, gr: gr, gx: gx, name: peerName)
        let lhs = zkpg.modPow(exponent: b, modulus: P).modMul(gx.modPow(exponent: h % Q, modulus: P), modulus: P)
        return lhs == gr
    }

    public static func hkdfSHA1(salt: Data, ikm: Data, length: Int, info: Data = Data()) -> Data {
        let prk = hmacSHA1(key: salt, data: ikm)
        var out = Data()
        out.reserveCapacity(length + 20)
        var t = Data()
        var counter: UInt8 = 1
        while out.count < length {
            var input = Data()
            input.append(t)
            input.append(info)
            input.append(counter)
            t = hmacSHA1(key: prk, data: input)
            out.append(t)
            counter &+= 1
        }
        return out.prefix(length)
    }
}

// MARK: - Weave TLV & Advertisement Parsers

public enum WeaveProtocolHelpers {
    public static func parseFEAFGuardInfo(_ raw: Data) -> FEAFGuardInfo? {
        let bytes = Array(raw)
        guard bytes.count >= 16, bytes[0] == 0x10 else { return nil }
        let vendorID = UInt16(bytes[4]) | (UInt16(bytes[5]) << 8)
        let productID = UInt16(bytes[6]) | (UInt16(bytes[7]) << 8)
        var nodeID: UInt64 = 0
        for i in 0..<8 {
            nodeID |= UInt64(bytes[8 + i]) << (8 * i)
        }
        guard vendorID == WoBLEConstants.nestVendorID,
              productID == WoBLEConstants.nestGuardProductID,
              nodeID != 0
        else { return nil }
        let flags: UInt8? = bytes.count >= 17 ? bytes[16] : nil
        return FEAFGuardInfo(
            vendorID: vendorID,
            productID: productID,
            nodeID: nodeID,
            nodeIDHex: String(format: "%016llx", nodeID),
            statusFlags: flags
        )
    }

    /// Encode OpenWeave NetworkProvisioning NetworkInfo TLV for WPA2-Personal Wi-Fi.
    public static func buildWiFiNetworkInfo(ssid: String, password: String) throws -> Data {
        let ssidBytes = Data(ssid.utf8)
        let passBytes = Data(password.utf8)
        guard (1...32).contains(ssidBytes.count) else {
            throw GuardBLEProvisionError.invalidInput("Wi-Fi SSID must be 1–32 UTF-8 bytes")
        }
        guard (8...63).contains(passBytes.count) else {
            throw GuardBLEProvisionError.invalidInput("WPA2 Wi-Fi password must be 8–63 UTF-8 bytes")
        }
        let profile: UInt32 = 0x00030000
        var out = Data()

        func appendProfileTag(_ control: UInt8, _ tagNum: UInt16) {
            out.append(control)
            var leProf = profile.littleEndian
            var leTag = tagNum.littleEndian
            withUnsafeBytes(of: &leProf) { out.append(contentsOf: $0) }
            withUnsafeBytes(of: &leTag) { out.append(contentsOf: $0) }
        }

        appendProfileTag(0xD5, 32) // Start Structure (profile, 32)
        appendProfileTag(0xC4, 34); out.append(1) // NetworkType = WiFi (1)
        appendProfileTag(0xCC, 64); out.append(UInt8(ssidBytes.count)); out.append(ssidBytes) // WiFiSSID
        appendProfileTag(0xC4, 65); out.append(2) // WiFiMode = Managed (2)
        appendProfileTag(0xC4, 66); out.append(1) // WiFiRole = Station (1)
        appendProfileTag(0xC4, 67); out.append(4) // WiFiSecurityType = WPA2Personal (4)
        appendProfileTag(0xD0, 68); out.append(UInt8(passBytes.count)); out.append(passBytes) // WiFiKey
        out.append(0x18) // End of Container
        return out
    }

    public static func parseAddNetworkComplete(_ raw: Data) throws -> UInt32 {
        guard raw.count == 4 else {
            throw GuardBLEProvisionError.exchangeError("AddNetworkComplete must be 4 bytes (got \(raw.count))")
        }
        let b = Array(raw)
        return UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
    }

    /// Extract the 64-bit Fabric ID (tag 11) from an IdentifyResponse envelope.
    public static func parseIdentifyFabricID(_ raw: Data) throws -> UInt64 {
        let bytes = Array(raw)
        var offset = 0
        func take(_ len: Int) throws -> [UInt8] {
            guard len >= 0, offset + len <= bytes.count else {
                throw GuardBLEProvisionError.exchangeError("Truncated Identify response")
            }
            let slice = Array(bytes[offset..<(offset + len)])
            offset += len
            return slice
        }

        let envelope: [UInt8] = [0xD5, 0x00, 0x00, 0x0E, 0x00, 0x01, 0x00]
        guard try take(7) == envelope else {
            throw GuardBLEProvisionError.exchangeError("Unexpected Identify response envelope")
        }
        var fabricID: UInt64 = 0
        while true {
            let control = try take(1)[0]
            if control == 0x18 {
                guard offset == bytes.count else {
                    throw GuardBLEProvisionError.exchangeError("Trailing data in Identify response")
                }
                return fabricID
            }
            if (0x24...0x27).contains(control) {
                let tag = try take(1)[0]
                let len = 1 << Int(control - 0x24)
                let valBytes = try take(len)
                var val: UInt64 = 0
                for i in 0..<valBytes.count {
                    val |= UInt64(valBytes[i]) << (8 * i)
                }
                if tag == 11 { fabricID = val }
            } else if control == 0x28 || control == 0x29 {
                _ = try take(1)
            } else if control == 0x2C || control == 0x30 || control == 0x31 {
                _ = try take(1)
                let len = Int(try take(1)[0])
                _ = try take(len)
            } else {
                throw GuardBLEProvisionError.exchangeError(String(format: "Unsupported Identify TLV control 0x%02x", control))
            }
        }
    }
}

// MARK: - Weave Session Framing & Encryption

public final class WeaveSession: @unchecked Sendable {
    public let localNode: UInt64
    public let peerNode: UInt64
    public let sessionKeyID: UInt16
    public var dataKey: Data?
    public var integrityKey: Data?
    private var msgID: UInt32 = 100
    private var exchID: UInt16 = 0x1000

    public init(localNode: UInt64, peerNode: UInt64, sessionKeyID: UInt16 = WoBLEConstants.sessionKeyID) {
        self.localNode = localNode
        self.peerNode = peerNode
        self.sessionKeyID = sessionKeyID
    }

    public func nextMID() -> UInt32 {
        msgID &+= 1
        return msgID
    }

    public func nextEID() -> UInt16 {
        exchID &+= 1
        return exchID
    }

    public func encodePlain(profile: UInt32, messageType: UInt8, payload: Data, eid: UInt16? = nil) -> Data {
        let useEID = eid ?? nextEID()
        var out = Data()
        appendLE(&out, UInt16(0x1300))
        appendLE(&out, nextMID())
        appendLE(&out, localNode)
        appendLE(&out, peerNode)
        out.append(0x11)
        out.append(messageType)
        appendLE(&out, useEID)
        appendLE(&out, profile)
        out.append(payload)
        return out
    }

    public func encodeEncrypted(profile: UInt32, messageType: UInt8, payload: Data, eid: UInt16? = nil) throws -> Data {
        guard let dk = dataKey, let ik = integrityKey else {
            throw GuardBLEProvisionError.authenticationFailed("Session keys are not established")
        }
        let useEID = eid ?? nextEID()
        let mid = nextMID()

        var header = Data()
        appendLE(&header, UInt16(0x1310))
        appendLE(&header, mid)
        appendLE(&header, localNode)
        appendLE(&header, peerNode)
        appendLE(&header, sessionKeyID)

        var inner = Data()
        inner.append(0x11)
        inner.append(messageType)
        appendLE(&inner, useEID)
        appendLE(&inner, profile)
        inner.append(payload)

        var macInput = Data()
        appendLE(&macInput, localNode)
        appendLE(&macInput, peerNode)
        macInput.append(inner)

        let mic = WeavePASECrypto.hmacSHA1(key: ik, data: macInput)
        var innerPlusMic = inner
        innerPlusMic.append(mic)

        let enc = try WeavePASECrypto.weaveAES128CTR(key16: dk, srcNode: localNode, msgID: mid, data: innerPlusMic)
        var out = header
        out.append(enc)
        return out
    }

    public func decode(_ raw: Data) throws -> WeaveDecodedMessage {
        let bytes = Array(raw)
        guard bytes.count >= 6 else {
            throw GuardBLEProvisionError.exchangeError("Malformed Weave message (too short)")
        }
        let headerField = readLE16(bytes, 0)
        let mid = readLE32(bytes, 2)
        let version = UInt8((headerField >> 12) & 0xF)
        let encryption = UInt8((headerField >> 4) & 0xF)
        var offset = 6
        var src = peerNode
        var dst = localNode
        if (headerField & 0x0200) != 0 {
            guard offset + 8 <= bytes.count else { throw GuardBLEProvisionError.exchangeError("Truncated src node") }
            src = readLE64(bytes, offset)
            offset += 8
        }
        if (headerField & 0x0100) != 0 {
            guard offset + 8 <= bytes.count else { throw GuardBLEProvisionError.exchangeError("Truncated dst node") }
            dst = readLE64(bytes, offset)
            offset += 8
        }
        var keyID: UInt16 = 0
        if encryption != 0 {
            guard offset + 2 <= bytes.count else { throw GuardBLEProvisionError.exchangeError("Truncated key ID") }
            keyID = readLE16(bytes, offset)
            offset += 2
        }
        let rest = Data(bytes[offset...])
        var micOk = false
        let inner: Data
        if encryption == 1 {
            guard rest.count >= 28, let dk = dataKey, let ik = integrityKey else {
                throw GuardBLEProvisionError.authenticationFailed("Encrypted response truncated or keys unavailable")
            }
            let plaintext = try WeavePASECrypto.weaveAES128CTR(key16: dk, srcNode: src, msgID: mid, data: rest)
            inner = plaintext.prefix(plaintext.count - 20)
            let receivedMic = plaintext.suffix(20)
            var macInput = Data()
            appendLE(&macInput, src)
            appendLE(&macInput, dst)
            macInput.append(inner)
            let expectedMic = WeavePASECrypto.hmacSHA1(key: ik, data: macInput)
            micOk = WeavePASECrypto.constantTimeEqual(receivedMic, expectedMic)
        } else if encryption == 0 {
            inner = rest
        } else {
            throw GuardBLEProvisionError.authenticationFailed("Unsupported encryption type \(encryption)")
        }
        let ib = Array(inner)
        guard ib.count >= 8 else {
            throw GuardBLEProvisionError.exchangeError("Truncated Weave exchange header")
        }
        let mtype = ib[1]
        let eid = readLE16(ib, 2)
        let prof = readLE32(ib, 4)
        return WeaveDecodedMessage(
            ver: version,
            enc: encryption,
            keyID: keyID,
            mid: mid,
            src: src,
            dst: dst,
            prof: prof,
            mtype: mtype,
            eid: eid,
            body: Data(ib[8...]),
            micOk: micOk
        )
    }

    public func decodePASE(_ raw: Data, expectedEID: UInt16, expectedTypes: Set<UInt8>) throws -> WeaveDecodedMessage {
        let decoded = try decode(raw)
        guard decoded.enc == 0 else {
            throw GuardBLEProvisionError.authenticationFailed("PASE negotiation must use plaintext frames")
        }
        guard decoded.src == peerNode && decoded.dst == localNode else {
            throw GuardBLEProvisionError.authenticationFailed("PASE response peer identity mismatch")
        }
        guard decoded.eid == expectedEID else {
            throw GuardBLEProvisionError.exchangeError("PASE response exchange mismatch")
        }
        if decoded.prof == 0 && decoded.mtype == 1 {
            if decoded.body.count >= 6 {
                let b = Array(decoded.body)
                let srProf = UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
                let srCode = UInt16(b[4]) | (UInt16(b[5]) << 8)
                if srProf == 0x00000004 || srProf == 0 {
                    throw GuardBLEProvisionError.authenticationFailed(
                        "Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard."
                    )
                }
                throw GuardBLEProvisionError.statusReport(profile: srProf, code: srCode)
            }
            throw GuardBLEProvisionError.authenticationFailed(
                "Wrong 6-character Entry Key. Check the label on the bottom of your Nest Guard."
            )
        }
        guard decoded.prof == 0x00000004 && expectedTypes.contains(decoded.mtype) else {
            throw GuardBLEProvisionError.exchangeError("Unexpected PASE response profile or message type")
        }
        return decoded
    }

    public func decodeAuthenticated(_ raw: Data, expectedEID: UInt16) throws -> WeaveDecodedMessage {
        let decoded = try decode(raw)
        guard decoded.enc == 1 && decoded.keyID == sessionKeyID && decoded.micOk else {
            throw GuardBLEProvisionError.authenticationFailed("Response lacks a valid authenticated session MIC")
        }
        guard decoded.src == peerNode && decoded.dst == localNode else {
            throw GuardBLEProvisionError.authenticationFailed("Response peer identity mismatch")
        }
        guard decoded.eid == expectedEID else {
            throw GuardBLEProvisionError.exchangeError(String(format: "Expected exchange 0x%04x, got 0x%04x", expectedEID, decoded.eid))
        }
        return decoded
    }
}

// MARK: - WoBLE (Weave over BLE / BTP) Framer

public enum WoBLERxEvent: Equatable, Sendable {
    case ready
    case frame
    case frag
    case ack
}

public struct WoBLERxResult: Equatable, Sendable {
    public let event: WoBLERxEvent
    public let payload: Data?
    public let needsImmediateAck: Bool
}

public final class WoBLEFramer {
    public var maxFrag: Int
    public private(set) var ready: Bool = false
    public private(set) var remoteWin: Int = 3
    public private(set) var txSeq: UInt8 = 0
    public private(set) var lastAckedTx: Int = -1
    private var rxBuf = Data()
    public private(set) var rxExpected: Int = 0
    public private(set) var rxLastSeq: UInt8 = 0
    public private(set) var hasUnackedRx: Bool = false
    public private(set) var rxUnacked: Int = 0

    public init(maxFrag: Int = 120) {
        self.maxFrag = maxFrag
    }

    /// True when the peer's receive window is about to fill from unacknowledged ack-only packets.
    public var shouldScheduleAckForAckOnly: Bool {
        hasUnackedRx && rxUnacked >= max(remoteWin - 1, 1)
    }

    public func canSendNext(seq: UInt8? = nil) -> Bool {
        let nextSeq = Int(seq ?? txSeq)
        let unacked: Int = if lastAckedTx < 0 {
            nextSeq + 1
        } else {
            (nextSeq - lastAckedTx) & 0xFF
        }
        return unacked < remoteWin
    }

    public func prepareWeaveMessage(_ rawWeave: Data) -> Data {
        var msg = Data(capacity: 2 + rawWeave.count)
        appendLE(&msg, UInt16(rawWeave.count))
        msg.append(rawWeave)
        return msg
    }

    /// Build one BTP fragment lazily at `offset`, piggybacking an ACK on any fragment if needed.
    public func buildFragment(msg: Data, offset: Int) -> (seq: UInt8, packet: Data, consumed: Int) {
        let first = offset == 0
        let includeAck = hasUnackedRx
        var flags: UInt8 = first ? 0x01 : 0x02
        if includeAck { flags |= 0x08 }
        let hdrSize = 1 + (includeAck ? 1 : 0) + 1 + (first ? 2 : 0)
        let chunkLen = max(1, min(maxFrag - hdrSize, msg.count - offset))
        if offset + chunkLen >= msg.count { flags |= 0x04 }

        var frag = Data(capacity: hdrSize + chunkLen)
        frag.append(flags)
        if includeAck {
            frag.append(rxLastSeq)
            hasUnackedRx = false
            rxUnacked = 0
        }
        let seq = txSeq
        frag.append(seq)
        txSeq = txSeq &+ 1
        if first {
            appendLE(&frag, UInt16(msg.count))
        }
        frag.append(msg[offset..<(offset + chunkLen)])
        return (seq, frag, chunkLen)
    }

    public func encodeWeaveFrame(_ rawWeave: Data) -> [(seq: UInt8, packet: Data)] {
        let msg = prepareWeaveMessage(rawWeave)
        var packets: [(UInt8, Data)] = []
        var offset = 0
        while offset < msg.count {
            let frag = buildFragment(msg: msg, offset: offset)
            packets.append((frag.seq, frag.packet))
            offset += frag.consumed
        }
        return packets
    }

    public func buildStandaloneAck() -> (seq: UInt8, packet: Data) {
        let seq = txSeq
        txSeq = txSeq &+ 1
        hasUnackedRx = false
        rxUnacked = 0
        return (seq, Data([0x08, rxLastSeq, seq]))
    }

    public func handleRxPacket(_ packet: Data) -> WoBLERxResult {
        let bytes = Array(packet)
        if bytes.isEmpty {
            return WoBLERxResult(event: .ack, payload: nil, needsImmediateAck: false)
        }
        if !ready && bytes.count == 6 && bytes[0] == 0x6E && bytes[1] == 0x6C {
            remoteWin = max(Int(bytes[5]), 2)
            let selFrag = Int(readLE16(bytes, 3))
            if selFrag >= 20 {
                maxFrag = selFrag
            }
            // BTP: the handshake response counts as the Guard's sequence number 0
            // and must be acknowledged by the central.
            rxLastSeq = 0
            hasUnackedRx = true
            rxUnacked = 1
            ready = true
            return WoBLERxResult(event: .ready, payload: packet, needsImmediateAck: false)
        }

        let flags = bytes[0]
        var idx = 1
        if (flags & 0x08) != 0 {
            if idx < bytes.count {
                let acked = Int(bytes[idx])
                idx += 1
                if lastAckedTx < 0 || acked > lastAckedTx || (lastAckedTx - acked) > 128 {
                    lastAckedTx = acked
                }
            }
        }
        if idx >= bytes.count {
            return WoBLERxResult(event: .ack, payload: nil, needsImmediateAck: false)
        }

        let seq = bytes[idx]
        idx += 1
        rxLastSeq = seq
        hasUnackedRx = true
        rxUnacked += 1
        let isData = (flags & 0x07) != 0
        if !isData {
            return WoBLERxResult(event: .ack, payload: nil, needsImmediateAck: false)
        }

        if (flags & 0x01) != 0 {
            if idx + 2 > bytes.count {
                return WoBLERxResult(event: .frag, payload: nil, needsImmediateAck: false)
            }
            rxExpected = Int(readLE16(bytes, idx))
            idx += 2
            rxBuf.removeAll(keepingCapacity: true)
        }

        if idx < bytes.count {
            rxBuf.append(contentsOf: bytes[idx...])
        }

        if (flags & 0x04) == 0 {
            return WoBLERxResult(event: .frag, payload: nil, needsImmediateAck: true)
        }

        let payload: Data
        if rxBuf.count >= 2 {
            let rb = Array(rxBuf)
            let wlen = Int(readLE16(rb, 0))
            payload = Data(rb[2..<min(rb.count, 2 + wlen)])
        } else {
            payload = rxBuf
        }
        return WoBLERxResult(event: .frame, payload: payload, needsImmediateAck: false)
    }
}

// MARK: - PASE Initiator State Machine

public final class PASEInitiator: @unchecked Sendable {
    public let session: WeaveSession
    public let paseEID: UInt16
    private let entryCode: Data
    private let localCtx: String
    private let peerCtx: String
    private let xa: WeaveBigUInt
    private let xb: WeaveBigUInt
    private let zkpA: ZKPProof
    private let zkpB: ZKPProof
    private var expectedRespConf: Data?

    public init(peerNode: UInt64, entryKey: String) throws {
        let clean = entryKey.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard clean.count == 6, clean.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else {
            throw GuardBLEProvisionError.authenticationFailed("Entry Key must be exactly 6 letters or numbers.")
        }
        self.entryCode = Data(clean.utf8)
        let localNode = WoBLEConstants.localNodeID
        let keyID = WoBLEConstants.sessionKeyID
        let cfg = WoBLEConstants.paseProtocolConfig
        self.session = WeaveSession(localNode: localNode, peerNode: peerNode, sessionKeyID: keyID)
        self.paseEID = session.nextEID()
        self.localCtx = String(format: "I,%016llX,%016llX,%04X,1,1,T,%08X,00", localNode, peerNode, keyID, cfg)
        self.peerCtx = String(format: "R,%016llX,%016llX,%04X,1,1,T,%08X,00", peerNode, localNode, keyID, cfg)
        self.xa = WeaveBigUInt.randomBelow(WeavePASECrypto.Q)
        self.xb = WeaveBigUInt.one + WeaveBigUInt.randomBelow(WeavePASECrypto.Q - .one)
        self.zkpA = WeavePASECrypto.jpakeGenZKP(x: xa, zkpg: WeavePASECrypto.G, name: localCtx)
        self.zkpB = WeavePASECrypto.jpakeGenZKP(x: xb, zkpg: WeavePASECrypto.G, name: localCtx)
    }

    public func buildStep1Frame() throws -> Data {
        let control: UInt32 = UInt32(WoBLEConstants.sessionKeyID) | (1 << 16) | (1 << 20) | 0x80000000
        let sizes: UInt32 = 32 | (32 << 8) | (5 << 16)
        var step1 = Data()
        appendLE(&step1, control)
        appendLE(&step1, sizes)
        appendLE(&step1, WoBLEConstants.paseProtocolConfig)
        step1.append(try zkpA.gx.toLittleEndianFixed(128))
        step1.append(try zkpB.gx.toLittleEndianFixed(128))
        step1.append(try zkpA.gr.toLittleEndianFixed(128))
        step1.append(try zkpA.b.toLittleEndianFixed(20))
        step1.append(try zkpB.gr.toLittleEndianFixed(128))
        step1.append(try zkpB.b.toLittleEndianFixed(20))
        return session.encodePlain(profile: 0x00000004, messageType: 1, payload: step1, eid: paseEID)
    }

    public func processResponderFrames(r1Raw: Data, r2Raw: Data) throws -> Data {
        let r1 = try session.decodePASE(r1Raw, expectedEID: paseEID, expectedTypes: [2])
        let r2 = try session.decodePASE(r2Raw, expectedEID: paseEID, expectedTypes: [3])

        func take(_ bytes: [UInt8], _ offset: inout Int, _ len: Int) throws -> Data {
            guard len >= 0, offset + len <= bytes.count else {
                throw GuardBLEProvisionError.exchangeError("Truncated PASE responder payload")
            }
            let slice = Data(bytes[offset..<(offset + len)])
            offset += len
            return slice
        }

        let b1 = Array(r1.body)
        guard b1.count >= 4 else { throw GuardBLEProvisionError.exchangeError("Truncated PASE R1") }
        let size1 = readLE32(b1, 0)
        let gxSz = Int(size1 & 0xFF) * 4
        let grSz = Int((size1 >> 8) & 0xFF) * 4
        let zkpSz = Int((size1 >> 16) & 0xFF) * 4
        var off = 4
        let gxc = WeaveBigUInt(littleEndianData: try take(b1, &off, gxSz))
        let gxd = WeaveBigUInt(littleEndianData: try take(b1, &off, gxSz))
        let grc = WeaveBigUInt(littleEndianData: try take(b1, &off, grSz))
        let bc = WeaveBigUInt(littleEndianData: try take(b1, &off, zkpSz))
        let grd = WeaveBigUInt(littleEndianData: try take(b1, &off, grSz))
        let bd = WeaveBigUInt(littleEndianData: try take(b1, &off, zkpSz))

        let b2 = Array(r2.body)
        guard b2.count >= 4 else { throw GuardBLEProvisionError.exchangeError("Truncated PASE R2") }
        let size2 = readLE32(b2, 0)
        let gx2Sz = Int(size2 & 0xFF) * 4
        let gr2Sz = Int((size2 >> 8) & 0xFF) * 4
        let zkp2Sz = Int((size2 >> 16) & 0xFF) * 4
        off = 4
        let xResp = WeaveBigUInt(littleEndianData: try take(b2, &off, gx2Sz))
        let grResp = WeaveBigUInt(littleEndianData: try take(b2, &off, gr2Sz))
        let bResp = WeaveBigUInt(littleEndianData: try take(b2, &off, zkp2Sz))

        let p = WeavePASECrypto.P
        let q = WeavePASECrypto.Q
        let baseResp = gxc.modMul(zkpA.gx, modulus: p).modMul(zkpB.gx, modulus: p)
        let v1 = WeavePASECrypto.jpakeVerifyZKP(gx: gxc, gr: grc, b: bc, zkpg: WeavePASECrypto.G, peerName: peerCtx)
        let v2 = WeavePASECrypto.jpakeVerifyZKP(gx: gxd, gr: grd, b: bd, zkpg: WeavePASECrypto.G, peerName: peerCtx)
        let v3 = WeavePASECrypto.jpakeVerifyZKP(gx: xResp, gr: grResp, b: bResp, zkpg: baseResp, peerName: peerCtx)
        guard v1 && v2 && v3 else {
            throw GuardBLEProvisionError.authenticationFailed("PASE ZKP verification failed. Check the 6-character Entry Key.")
        }

        let secret = WeaveBigUInt(bigEndianData: entryCode)
        let gxdXb = gxd.modPow(exponent: xb, modulus: p)
        let shared = xResp.modMul(gxdXb.modPow(exponent: q - secret, modulus: p), modulus: p).modPow(exponent: xb, modulus: p)
        let baseInit = zkpA.gx.modMul(gxc, modulus: p).modMul(gxd, modulus: p)
        let zkpInit = WeavePASECrypto.jpakeGenZKP(x: (xb * secret) % q, zkpg: baseInit, name: localCtx)

        var salt = WeavePASECrypto.bignumSHA1(zkpInit.gr)
        salt.append(WeavePASECrypto.bignumSHA1(grResp))
        let km = WeavePASECrypto.hkdfSHA1(salt: salt, ikm: WeavePASECrypto.weaveBNHashBytes(shared), length: 56)
        session.dataKey = km.subdata(in: 0..<16)
        session.integrityKey = km.subdata(in: 16..<36)
        let confKey = km.subdata(in: 36..<56)
        let respConf = WeavePASECrypto.sha1(confKey)
        let initConf = WeavePASECrypto.sha1(respConf)
        self.expectedRespConf = respConf

        let step2Sizes: UInt32 = 32 | (32 << 8) | (5 << 16) | (5 << 24)
        var step2 = Data()
        appendLE(&step2, step2Sizes)
        step2.append(try zkpInit.gx.toLittleEndianFixed(128))
        step2.append(try zkpInit.gr.toLittleEndianFixed(128))
        step2.append(try zkpInit.b.toLittleEndianFixed(20))
        step2.append(initConf)
        return session.encodePlain(profile: 0x00000004, messageType: 4, payload: step2, eid: paseEID)
    }

    public func verifyResponderConfirmation(r3Raw: Data) throws -> WeaveSession {
        let r3 = try session.decodePASE(r3Raw, expectedEID: paseEID, expectedTypes: [5])
        guard let expected = expectedRespConf, WeavePASECrypto.constantTimeEqual(r3.body, expected) else {
            throw GuardBLEProvisionError.authenticationFailed("Wrong 6-character Entry Key. Check the bottom of your Nest Guard.")
        }
        return session
    }
}

// MARK: - Little-Endian Helpers

private func appendLE<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
}

private func readLE16(_ bytes: [UInt8], _ off: Int) -> UInt16 {
    UInt16(bytes[off]) | (UInt16(bytes[off + 1]) << 8)
}

private func readLE32(_ bytes: [UInt8], _ off: Int) -> UInt32 {
    UInt32(bytes[off]) | (UInt32(bytes[off + 1]) << 8) | (UInt32(bytes[off + 2]) << 16) | (UInt32(bytes[off + 3]) << 24)
}

private func readLE64(_ bytes: [UInt8], _ off: Int) -> UInt64 {
    var val: UInt64 = 0
    for i in 0..<8 {
        val |= UInt64(bytes[off + i]) << (8 * i)
    }
    return val
}
