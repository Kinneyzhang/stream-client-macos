import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

public struct DecodedFrameOutput: @unchecked Sendable {
    public let frameId: UInt32
    public let pixelBuffer: CVPixelBuffer
    public let isHDR10: Bool
    public let isKeyFrame: Bool
}

public enum AnnexBNALUParser {
    /// Splits an Annex-B byte stream (`00 00 01` or `00 00 00 01` start codes) into raw NAL units.
    public static func splitNALUs(_ data: Data) -> [Data] {
        let bytes = [UInt8](data)
        let n = bytes.count
        var starts: [(startCodePos: Int, payloadPos: Int)] = []
        var i = 0
        while i + 2 < n {
            if bytes[i] == 0 && bytes[i + 1] == 0 {
                if bytes[i + 2] == 1 {
                    starts.append((i, i + 3))
                    i += 3
                    continue
                } else if i + 3 < n && bytes[i + 2] == 0 && bytes[i + 3] == 1 {
                    starts.append((i, i + 4))
                    i += 4
                    continue
                }
            }
            i += 1
        }
        var nalus: [Data] = []
        nalus.reserveCapacity(starts.count)
        for idx in 0..<starts.count {
            let payloadStart = starts[idx].payloadPos
            let payloadEnd = (idx + 1 < starts.count) ? starts[idx + 1].startCodePos : n
            if payloadEnd > payloadStart {
                nalus.append(Data(bytes[payloadStart..<payloadEnd]))
            }
        }
        return nalus
    }
}

/// Hardware-accelerated low-latency VideoToolbox decoder supporting:
/// - H.264/AVC (8-bit NV12 SDR)
/// - HEVC Main (8-bit NV12 SDR)
/// - HEVC Main 10 (10-bit P010 HDR10 PQ / BT.2020)
public final class VideoToolboxDecoder: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.stream.videotoolbox", qos: .userInteractive)
    private var session: VTDecompressionSession?
    private var formatDesc: CMVideoFormatDescription?
    private var activeCodec: UInt16 = 0
    private var activeHDR10: Bool = false

    private var cachedH264SPS: Data?
    private var cachedH264PPS: Data?
    private var cachedHEVCVPS: Data?
    private var cachedHEVCSPS: Data?
    private var cachedHEVCPPS: Data?

    public var onDecodedFrame: (@Sendable (DecodedFrameOutput) -> Void)?
    public var onRequestIDR: (@Sendable () -> Void)?

    public init() {}

    deinit {
        invalidateSync()
    }

    public func reset() {
        queue.sync {
            teardownSession()
            cachedH264SPS = nil
            cachedH264PPS = nil
            cachedHEVCVPS = nil
            cachedHEVCSPS = nil
            cachedHEVCPPS = nil
        }
    }

    public func invalidateSync() {
        queue.sync {
            teardownSession()
        }
    }

    public func decodeAccessUnit(
        frameId: UInt32,
        isKeyFrame: Bool,
        codec: UInt16,
        isHDR10: Bool,
        annexB: Data
    ) {
        queue.async { [weak self] in
            self?.decodeLocked(
                frameId: frameId,
                isKeyFrame: isKeyFrame,
                codec: codec,
                isHDR10: isHDR10,
                annexB: annexB
            )
        }
    }

    /// Synchronous decode helper useful for unit tests and deterministic verification.
    @discardableResult
    public func decodeAccessUnitSync(
        frameId: UInt32,
        isKeyFrame: Bool,
        codec: UInt16,
        isHDR10: Bool,
        annexB: Data
    ) -> DecodedFrameOutput? {
        final class CaptureBox: @unchecked Sendable {
            var value: DecodedFrameOutput?
        }
        let box = CaptureBox()
        queue.sync {
            let prev = self.onDecodedFrame
            self.onDecodedFrame = { out in
                box.value = out
                prev?(out)
            }
            defer { self.onDecodedFrame = prev }
            self.decodeLocked(
                frameId: frameId,
                isKeyFrame: isKeyFrame,
                codec: codec,
                isHDR10: isHDR10,
                annexB: annexB
            )
        }
        return box.value
    }

    private func decodeLocked(
        frameId: UInt32,
        isKeyFrame: Bool,
        codec: UInt16,
        isHDR10: Bool,
        annexB: Data
    ) {
        if activeCodec != codec || activeHDR10 != isHDR10 {
            teardownSession()
            cachedH264SPS = nil
            cachedH264PPS = nil
            cachedHEVCVPS = nil
            cachedHEVCSPS = nil
            cachedHEVCPPS = nil
            activeCodec = codec
            activeHDR10 = isHDR10
        }

        let nalus = AnnexBNALUParser.splitNALUs(annexB)
        guard !nalus.isEmpty else { return }

        var paramSetsChanged = false
        var vclNALUs: [Data] = []
        vclNALUs.reserveCapacity(nalus.count)

        if codec == 2 { // HEVC
            for nalu in nalus {
                guard let first = nalu.first else { continue }
                let naluType = (first >> 1) & 0x3F
                switch naluType {
                case 32: // VPS
                    if cachedHEVCVPS != nalu { cachedHEVCVPS = nalu; paramSetsChanged = true }
                case 33: // SPS
                    if cachedHEVCSPS != nalu { cachedHEVCSPS = nalu; paramSetsChanged = true }
                case 34: // PPS
                    if cachedHEVCPPS != nalu { cachedHEVCPPS = nalu; paramSetsChanged = true }
                case 35: // AUD
                    continue
                default:
                    vclNALUs.append(nalu)
                }
            }
            if paramSetsChanged || formatDesc == nil {
                guard let vps = cachedHEVCVPS, let sps = cachedHEVCSPS, let pps = cachedHEVCPPS else {
                    if !isKeyFrame { onRequestIDR?() }
                    return
                }
                if !rebuildHEVCSession(vps: vps, sps: sps, pps: pps, isHDR10: isHDR10) {
                    onRequestIDR?()
                    return
                }
            }
        } else { // H.264
            for nalu in nalus {
                guard let first = nalu.first else { continue }
                let naluType = first & 0x1F
                switch naluType {
                case 7: // SPS
                    if cachedH264SPS != nalu { cachedH264SPS = nalu; paramSetsChanged = true }
                case 8: // PPS
                    if cachedH264PPS != nalu { cachedH264PPS = nalu; paramSetsChanged = true }
                case 9: // AUD
                    continue
                default:
                    vclNALUs.append(nalu)
                }
            }
            if paramSetsChanged || formatDesc == nil {
                guard let sps = cachedH264SPS, let pps = cachedH264PPS else {
                    if !isKeyFrame { onRequestIDR?() }
                    return
                }
                if !rebuildH264Session(sps: sps, pps: pps) {
                    onRequestIDR?()
                    return
                }
            }
        }

        guard !vclNALUs.isEmpty, let session, let formatDesc else { return }

        // Convert VCL NALUs to 4-byte big-endian length-prefixed AVCC/HVCC block.
        let totalLen = vclNALUs.reduce(0) { $0 + 4 + $1.count }
        var avcc = Data(capacity: totalLen)
        for nalu in vclNALUs {
            var beLen = UInt32(nalu.count).bigEndian
            withUnsafeBytes(of: &beLen) { avcc.append(contentsOf: $0) }
            avcc.append(nalu)
        }

        var blockBuffer: CMBlockBuffer?
        let statusBlock = avcc.withUnsafeBytes { raw -> OSStatus in
            var bb: CMBlockBuffer?
            let st = CMBlockBufferCreateWithMemoryBlock(
                allocator: kCFAllocatorDefault,
                memoryBlock: nil,
                blockLength: totalLen,
                blockAllocator: kCFAllocatorDefault,
                customBlockSource: nil,
                offsetToData: 0,
                dataLength: totalLen,
                flags: 0,
                blockBufferOut: &bb
            )
            guard st == kCMBlockBufferNoErr, let bb else { return st }
            let cp = CMBlockBufferReplaceDataBytes(
                with: raw.baseAddress!,
                blockBuffer: bb,
                offsetIntoDestination: 0,
                dataLength: totalLen
            )
            blockBuffer = bb
            return cp
        }
        guard statusBlock == kCMBlockBufferNoErr, let blockBuffer else { return }

        var sampleBuffer: CMSampleBuffer?
        var sampleSize = totalLen
        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp: CMTime(value: Int64(frameId), timescale: 1_000_000),
            decodeTimeStamp: .invalid
        )
        let statusSample = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: blockBuffer,
            formatDescription: formatDesc,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBuffer
        )
        guard statusSample == noErr, let sampleBuffer else { return }

        var infoFlags = VTDecodeInfoFlags()
        let decodeStatus = VTDecompressionSessionDecodeFrame(
            session,
            sampleBuffer: sampleBuffer,
            flags: [],
            infoFlagsOut: &infoFlags
        ) { [weak self] status, _, imageBuffer, _, _ in
            guard let self else { return }
            guard status == noErr, let imageBuffer else {
                self.onRequestIDR?()
                return
            }
            let out = DecodedFrameOutput(
                frameId: frameId,
                pixelBuffer: imageBuffer,
                isHDR10: isHDR10,
                isKeyFrame: isKeyFrame
            )
            self.onDecodedFrame?(out)
        }

        if decodeStatus != noErr {
            teardownSession()
            onRequestIDR?()
        }
    }

    private func rebuildH264Session(sps: Data, pps: Data) -> Bool {
        var desc: CMFormatDescription?
        let status: OSStatus = sps.withUnsafeBytes { spsRaw in
            pps.withUnsafeBytes { ppsRaw in
                guard let spsPtr = spsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let ppsPtr = ppsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return -1
                }
                let ptrs = [spsPtr, ppsPtr]
                let sizes = [spsRaw.count, ppsRaw.count]
                return CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: 2,
                    parameterSetPointers: ptrs,
                    parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4,
                    formatDescriptionOut: &desc
                )
            }
        }
        guard status == noErr, let desc else { return false }
        return createSession(formatDesc: desc, isHDR10: false)
    }

    private func rebuildHEVCSession(vps: Data, sps: Data, pps: Data, isHDR10: Bool) -> Bool {
        var desc: CMFormatDescription?
        let status: OSStatus = vps.withUnsafeBytes { vpsRaw in
            sps.withUnsafeBytes { spsRaw in
                pps.withUnsafeBytes { ppsRaw in
                    guard let vpsPtr = vpsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let spsPtr = spsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let ppsPtr = ppsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                        return -1
                    }
                    let ptrs = [vpsPtr, spsPtr, ppsPtr]
                    let sizes = [vpsRaw.count, spsRaw.count, ppsRaw.count]
                    return CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: 3,
                        parameterSetPointers: ptrs,
                        parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4,
                        extensions: nil,
                        formatDescriptionOut: &desc
                    )
                }
            }
        }
        guard status == noErr, let desc else { return false }
        return createSession(formatDesc: desc, isHDR10: isHDR10)
    }

    private func createSession(formatDesc: CMVideoFormatDescription, isHDR10: Bool) -> Bool {
        if let existing = session, VTDecompressionSessionCanAcceptFormatDescription(existing, formatDescription: formatDesc) {
            self.formatDesc = formatDesc
            return true
        }
        teardownSession()

        let pixelFormat: OSType = isHDR10
            ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
            : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange

        let decoderSpec: [CFString: Any] = [
            kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: true,
        ]
        let dstAttrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: pixelFormat,
            kCVPixelBufferMetalCompatibilityKey: true,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as CFDictionary,
        ]

        var newSession: VTDecompressionSession?
        let st = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            formatDescription: formatDesc,
            decoderSpecification: decoderSpec as CFDictionary,
            imageBufferAttributes: dstAttrs as CFDictionary,
            outputCallback: nil,
            decompressionSessionOut: &newSession
        )
        guard st == noErr, let newSession else { return false }
        VTSessionSetProperty(newSession, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        self.formatDesc = formatDesc
        self.session = newSession
        return true
    }

    private func teardownSession() {
        if let s = session {
            VTDecompressionSessionInvalidate(s)
            session = nil
        }
        formatDesc = nil
    }
}
