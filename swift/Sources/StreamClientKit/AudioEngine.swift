import AVFoundation
import AudioToolbox
import CoreAudio
import Foundation

/// Bounded low-latency PCM ring buffer for 48 kHz stereo Int16 -> Float32 CoreAudio playout.
/// Keeps at most 4 x 20 ms blocks (80 ms) so latency stays tight even after jitter bursts.
final class StereoPCMRingBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private let capacitySamples: Int
    private var buffer: [Int16]
    private var readIndex: Int = 0
    private var writeIndex: Int = 0
    private var count: Int = 0

    init(maxBlocks20ms: Int = 4) {
        self.capacitySamples = maxBlocks20ms * 960 * 2
        self.buffer = [Int16](repeating: 0, count: capacitySamples)
    }

    func reset() {
        lock.lock()
        readIndex = 0
        writeIndex = 0
        count = 0
        lock.unlock()
    }

    func push(interleavedInt16: UnsafeBufferPointer<Int16>, resetFirst: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if resetFirst {
            readIndex = 0
            writeIndex = 0
            count = 0
        }
        let n = interleavedInt16.count
        guard n > 0 else { return }
        if count + n > capacitySamples {
            let dropCount = min(count, (count + n) - capacitySamples)
            readIndex = (readIndex + dropCount) % capacitySamples
            count -= dropCount
        }
        for i in 0..<n {
            buffer[writeIndex] = interleavedInt16[i]
            writeIndex = (writeIndex + 1) % capacitySamples
        }
        count = min(count + n, capacitySamples)
    }

    func popStereoFloat(left: UnsafeMutablePointer<Float>, right: UnsafeMutablePointer<Float>, frames: Int) {
        lock.lock()
        let scale: Float = 1.0 / 32768.0
        let availableFrames = count / 2
        let toRead = min(frames, availableFrames)
        for f in 0..<toRead {
            let l = buffer[readIndex]
            readIndex = (readIndex + 1) % capacitySamples
            let r = buffer[readIndex]
            readIndex = (readIndex + 1) % capacitySamples
            left[f] = Float(l) * scale
            right[f] = Float(r) * scale
        }
        count -= toRead * 2
        lock.unlock()

        if toRead < frames {
            for f in toRead..<frames {
                left[f] = 0
                right[f] = 0
            }
        }
    }
}

/// CoreAudio 48 kHz stereo output + AVAudioEngine VoiceProcessingIO 48 kHz mono 20 ms microphone capture.
public final class StreamAudioEngine: @unchecked Sendable {
    private let ring = StereoPCMRingBuffer(maxBlocks20ms: 4)
    private var outputUnit: AudioUnit?
    private var outputRunning = false

    private var micEngine: AVAudioEngine?
    private var micAccumulator: [Int16] = []
    private let micLock = NSLock()
    public var onMicFrame20ms: (@Sendable ([Int16]) -> Void)?

    public init() {}

    deinit {
        stopPlayback()
        stopMicrophone()
    }

    public func enqueuePlaybackPCM(_ samples: UnsafeBufferPointer<Int16>, decoderReset: Bool) {
        ring.push(interleavedInt16: samples, resetFirst: decoderReset)
    }

    public func resetPlaybackBuffer() {
        ring.reset()
    }

    public func startPlayback() throws {
        if outputRunning { return }
        var desc = AudioComponentDescription(
            componentType: kAudioUnitType_Output,
            componentSubType: kAudioUnitSubType_DefaultOutput,
            componentManufacturer: kAudioUnitManufacturer_Apple,
            componentFlags: 0,
            componentFlagsMask: 0
        )
        guard let comp = AudioComponentFindNext(nil, &desc) else {
            throw CoreBridgeError.message("CoreAudio DefaultOutput component not found")
        }
        var unit: AudioUnit?
        let stNew = AudioComponentInstanceNew(comp, &unit)
        guard stNew == noErr, let unit else {
            throw CoreBridgeError.message("AudioComponentInstanceNew failed: \(stNew)")
        }

        // Non-interleaved 48 kHz stereo Float32 into DefaultOutput input bus 0.
        var asbd = AudioStreamBasicDescription(
            mSampleRate: 48_000,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked | kAudioFormatFlagIsNonInterleaved,
            mBytesPerPacket: 4,
            mFramesPerPacket: 1,
            mBytesPerFrame: 4,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 32,
            mReserved: 0
        )
        let stFmt = AudioUnitSetProperty(
            unit,
            kAudioUnitProperty_StreamFormat,
            kAudioUnitScope_Input,
            0,
            &asbd,
            UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        )
        guard stFmt == noErr else {
            AudioComponentInstanceDispose(unit)
            throw CoreBridgeError.message("AudioUnitSetProperty(StreamFormat) failed: \(stFmt)")
        }

        var cb = AURenderCallbackStruct(
            inputProc: { inRefCon, _, _, _, inNumberFrames, ioData -> OSStatus in
                guard let ioData else { return noErr }
                let ring = Unmanaged<StereoPCMRingBuffer>.fromOpaque(inRefCon).takeUnretainedValue()
                let abl = UnsafeMutableAudioBufferListPointer(ioData)
                guard abl.count >= 2,
                      let lPtr = abl[0].mData?.assumingMemoryBound(to: Float.self),
                      let rPtr = abl[1].mData?.assumingMemoryBound(to: Float.self) else {
                    return noErr
                }
                ring.popStereoFloat(left: lPtr, right: rPtr, frames: Int(inNumberFrames))
                return noErr
            },
            inputProcRefCon: Unmanaged.passUnretained(ring).toOpaque()
        )
        let stCb = AudioUnitSetProperty(
            unit,
            kAudioUnitProperty_SetRenderCallback,
            kAudioUnitScope_Input,
            0,
            &cb,
            UInt32(MemoryLayout<AURenderCallbackStruct>.size)
        )
        guard stCb == noErr else {
            AudioComponentInstanceDispose(unit)
            throw CoreBridgeError.message("AudioUnitSetProperty(RenderCallback) failed: \(stCb)")
        }

        let stInit = AudioUnitInitialize(unit)
        guard stInit == noErr else {
            AudioComponentInstanceDispose(unit)
            throw CoreBridgeError.message("AudioUnitInitialize failed: \(stInit)")
        }
        let stStart = AudioOutputUnitStart(unit)
        guard stStart == noErr else {
            AudioUnitUninitialize(unit)
            AudioComponentInstanceDispose(unit)
            throw CoreBridgeError.message("AudioOutputUnitStart failed: \(stStart)")
        }
        outputUnit = unit
        outputRunning = true
    }

    public func stopPlayback() {
        if let unit = outputUnit {
            AudioOutputUnitStop(unit)
            AudioUnitUninitialize(unit)
            AudioComponentInstanceDispose(unit)
            outputUnit = nil
        }
        outputRunning = false
        ring.reset()
    }

    /// Starts 48 kHz mono microphone capture with macOS Voice Processing (AEC/NS/AGC)
    /// and emits exact 960-sample (20 ms) Int16 chunks for Opus VoIP uplink.
    public func startMicrophone() throws {
        if micEngine != nil { return }
        let engine = AVAudioEngine()
        let inputNode = engine.inputNode
        // Enable Apple hardware voice processing (AEC/NS/AGC) where available.
        try? inputNode.setVoiceProcessingEnabled(true)

        let hwFormat = inputNode.outputFormat(forBus: 0)
        guard hwFormat.sampleRate > 0, hwFormat.channelCount > 0 else {
            throw CoreBridgeError.message("No available microphone input format")
        }
        guard let targetFormat = AVAudioFormat(
            commonFormat: .pcmFormatInt16,
            sampleRate: 48_000,
            channels: 1,
            interleaved: true
        ), let converter = AVAudioConverter(from: hwFormat, to: targetFormat) else {
            throw CoreBridgeError.message("Failed to initialize 48 kHz mono microphone converter")
        }

        micLock.lock()
        micAccumulator.removeAll(keepingCapacity: true)
        micLock.unlock()

        inputNode.installTap(onBus: 0, bufferSize: 960, format: hwFormat) { [weak self] buffer, _ in
            guard let self else { return }
            let ratio = 48_000.0 / hwFormat.sampleRate
            let outCapacity = AVAudioFrameCount(max(960, Int((Double(buffer.frameLength) * ratio).rounded(.up)) + 32))
            guard let outBuf = AVAudioPCMBuffer(pcmFormat: targetFormat, frameCapacity: outCapacity) else {
                return
            }
            var error: NSError?
            var consumed = false
            converter.convert(to: outBuf, error: &error) { _, outStatus in
                if consumed {
                    outStatus.pointee = .noDataNow
                    return nil
                }
                consumed = true
                outStatus.pointee = .haveData
                return buffer
            }
            guard error == nil, outBuf.frameLength > 0, let int16Ptr = outBuf.int16ChannelData?[0] else {
                return
            }
            let count = Int(outBuf.frameLength)
            var framesToEmit: [[Int16]] = []
            self.micLock.lock()
            self.micAccumulator.append(contentsOf: UnsafeBufferPointer(start: int16Ptr, count: count))
            while self.micAccumulator.count >= 960 {
                framesToEmit.append(Array(self.micAccumulator.prefix(960)))
                self.micAccumulator.removeFirst(960)
            }
            self.micLock.unlock()
            for chunk in framesToEmit {
                self.onMicFrame20ms?(chunk)
            }
        }

        engine.prepare()
        try engine.start()
        micEngine = engine
    }

    public func stopMicrophone() {
        if let engine = micEngine {
            engine.inputNode.removeTap(onBus: 0)
            engine.stop()
            micEngine = nil
        }
        micLock.lock()
        micAccumulator.removeAll(keepingCapacity: false)
        micLock.unlock()
    }
}
