import AppKit
import ApplicationServices
import Carbon.HIToolbox
import Foundation

@MainActor
public protocol InputTransportSink: AnyObject {
    func sendKey(usage: UInt16, pressed: Bool, modifiers: UInt8)
    func sendPointerMove(x: UInt16, y: UInt16)
    func sendPointerButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool)
    func sendScroll(at: (UInt16, UInt16)?, vertical: Int16, horizontal: Int16)
}

/// Complete macOS CGKeyCode -> USB HID Usage Page 0x07 translator with:
/// - Configurable Cmd / Ctrl / Option remapping presets
/// - Strict 8-bit post-edge HID modifier bitmask consistency (0xE0..0xE7)
/// - Mouse button remapping (L=1, Middle=2, Right=3, Back=4, Forward=5)
/// - Smooth trackpad & wheel scroll accumulator (120 units/notch, positive vertical = UP)
/// - Clean focus-loss release of all held keys & buttons
/// - Optional CGEventTap global shortcut capture (Accessibility) with emergency ungrab hotkey
@MainActor
public final class InputController {
    public weak var sink: (any InputTransportSink)?
    public var preset: KeyMappingPreset = .macOSNative {
        didSet {
            if preset != oldValue {
                releaseAllHeldInputs()
            }
        }
    }
    public var onPointerPredicted: ((UInt16, UInt16) -> Void)?
    public var onShortcutCaptureToggled: ((Bool) -> Void)?
    public var onEscapeHatchTriggered: (() -> Void)?

    // Track held HID usages (0x04..0xE7) and held protocol mouse buttons (1..5)
    private(set) public var heldUsages: Set<UInt16> = []
    private(set) public var heldButtons: Set<UInt8> = []
    private(set) public var currentModifiers: UInt8 = 0
    private var lastPointerNorm: (UInt16, UInt16) = (0, 0)
    private var lastPointerSendTime: CFAbsoluteTime = 0
    private var pendingPointerNorm: (UInt16, UInt16)?
    private var pointerFlushWork: DispatchWorkItem?
    private let pointerSendInterval: CFTimeInterval = 1.0 / 60.0

    // Sub-unit accumulators for precise trackpad scrolling
    private var scrollAccumV: Double = 0
    private var scrollAccumH: Double = 0

    // Optional CGEventTap for intercepting macOS system shortcuts (Cmd+Tab, Cmd+Space, Cmd+Q, etc.)
    private final class TapResources: @unchecked Sendable {
        var eventTap: CFMachPort?
        var runLoopSource: CFRunLoopSource?
        func tearDown() {
            if let src = runLoopSource {
                CFRunLoopRemoveSource(CFRunLoopGetMain(), src, .commonModes)
                runLoopSource = nil
            }
            if let tap = eventTap {
                CGEvent.tapEnable(tap: tap, enable: false)
                eventTap = nil
            }
        }
    }
    private let tapResources = TapResources()
    private(set) public var isCapturingSystemShortcuts: Bool = false
    private weak var targetWindow: NSWindow?

    public init() {}

    deinit {
        tapResources.tearDown()
    }

    public static func hasAccessibilityPermission(prompt: Bool = false) -> Bool {
        let key = "AXTrustedCheckOptionPrompt" as CFString
        let opts = [key: prompt] as CFDictionary
        return AXIsProcessTrustedWithOptions(opts)
    }

    @discardableResult
    public func setSystemShortcutCapture(enabled: Bool, for window: NSWindow?) -> Bool {
        targetWindow = window
        if !enabled {
            stopEventTap()
            return true
        }
        guard Self.hasAccessibilityPermission(prompt: true) else {
            stopEventTap()
            return false
        }
        return startEventTap()
    }

    private func startEventTap() -> Bool {
        stopEventTap()
        let mask: CGEventMask =
            (1 << CGEventType.keyDown.rawValue)
            | (1 << CGEventType.keyUp.rawValue)
            | (1 << CGEventType.flagsChanged.rawValue)

        let refcon = Unmanaged.passUnretained(self).toOpaque()
        guard let tap = CGEvent.tapCreate(
            tap: .cgSessionEventTap,
            place: .headInsertEventTap,
            options: .defaultTap,
            eventsOfInterest: mask,
            callback: { _, type, cgEvent, userInfo -> Unmanaged<CGEvent>? in
                guard let userInfo else { return Unmanaged.passUnretained(cgEvent) }
                let keyCode = UInt16(cgEvent.getIntegerValueField(.keyboardEventKeycode))
                let flags = cgEvent.flags
                let isRepeat = cgEvent.getIntegerValueField(.keyboardEventAutorepeat) != 0
                let rawType = type.rawValue
                let controller = Unmanaged<InputController>.fromOpaque(userInfo).takeUnretainedValue()
                let suppress: Bool = MainActor.assumeIsolated {
                    controller.handleCGEventTap(
                        rawType: rawType,
                        keyCode: keyCode,
                        flags: flags,
                        isRepeat: isRepeat
                    )
                }
                return suppress ? nil : Unmanaged.passUnretained(cgEvent)
            },
            userInfo: refcon
        ) else {
            isCapturingSystemShortcuts = false
            onShortcutCaptureToggled?(false)
            return false
        }

        let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: tap, enable: true)
        tapResources.eventTap = tap
        tapResources.runLoopSource = source
        isCapturingSystemShortcuts = true
        onShortcutCaptureToggled?(true)
        return true
    }

    public func stopEventTap() {
        tapResources.tearDown()
        if isCapturingSystemShortcuts {
            isCapturingSystemShortcuts = false
            onShortcutCaptureToggled?(false)
        }
    }

    private func handleCGEventTap(
        rawType: UInt32,
        keyCode: UInt16,
        flags: CGEventFlags,
        isRepeat: Bool
    ) -> Bool {
        guard let type = CGEventType(rawValue: rawType) else { return false }
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            if let tap = tapResources.eventTap {
                CGEvent.tapEnable(tap: tap, enable: true)
            }
            return false
        }
        // Only intercept while our stream window is actively focused!
        guard let win = targetWindow, win.isKeyWindow, NSApp.isActive else {
            return false
        }

        // Emergency escape hatch: Ctrl + Option + Shift + Escape immediately releases grab!
        if type == .keyDown,
           keyCode == UInt16(kVK_Escape),
           flags.contains([.maskControl, .maskAlternate, .maskShift]) {
            releaseAllHeldInputs()
            stopEventTap()
            onEscapeHatchTriggered?()
            return true
        }

        switch type {
        case .keyDown:
            if !isRepeat {
                handleKeyEdge(macKeyCode: keyCode, pressed: true)
            }
            return true
        case .keyUp:
            handleKeyEdge(macKeyCode: keyCode, pressed: false)
            return true
        case .flagsChanged:
            handleModifierKeyCode(macKeyCode: keyCode, cgFlags: flags)
            return true
        default:
            return false
        }
    }

    /// Processes AppKit NSEvents delivered from MetalVideoView.
    public func handleNSEvent(_ event: NSEvent, normalizedPoint: (UInt16, UInt16)) {
        switch event.type {
        case .keyDown:
            if isCapturingSystemShortcuts { return }
            if !event.isARepeat {
                handleKeyEdge(macKeyCode: event.keyCode, pressed: true)
            }
        case .keyUp:
            if isCapturingSystemShortcuts { return }
            handleKeyEdge(macKeyCode: event.keyCode, pressed: false)
        case .flagsChanged:
            if isCapturingSystemShortcuts { return }
            handleModifierKeyCode(macKeyCode: event.keyCode, nsFlags: event.modifierFlags)
        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
            lastPointerNorm = normalizedPoint
            onPointerPredicted?(normalizedPoint.0, normalizedPoint.1)
            sendPointerMoveCoalesced(normalizedPoint)
        case .leftMouseDown:
            flushPendingPointerMove()
            sendButton(1, pressed: true, at: normalizedPoint)
        case .leftMouseUp:
            flushPendingPointerMove()
            sendButton(1, pressed: false, at: normalizedPoint)
        case .rightMouseDown:
            flushPendingPointerMove()
            // CRITICAL protocol remap: macOS right=1 -> protocol Right=3!
            sendButton(3, pressed: true, at: normalizedPoint)
        case .rightMouseUp:
            flushPendingPointerMove()
            sendButton(3, pressed: false, at: normalizedPoint)
        case .otherMouseDown:
            flushPendingPointerMove()
            if let protoBtn = Self.mapOtherMouseButton(event.buttonNumber) {
                sendButton(protoBtn, pressed: true, at: normalizedPoint)
            }
        case .otherMouseUp:
            flushPendingPointerMove()
            if let protoBtn = Self.mapOtherMouseButton(event.buttonNumber) {
                sendButton(protoBtn, pressed: false, at: normalizedPoint)
            }
        case .scrollWheel:
            flushPendingPointerMove()
            handleScroll(
                deltaY: Double(event.scrollingDeltaY),
                deltaX: Double(event.scrollingDeltaX),
                isPrecise: event.hasPreciseScrollingDeltas,
                isDirectionInverted: event.isDirectionInvertedFromDevice,
                at: normalizedPoint
            )
        default:
            break
        }
    }

    private func sendPointerMoveCoalesced(_ point: (UInt16, UInt16)) {
        let now = CFAbsoluteTimeGetCurrent()
        let elapsed = now - lastPointerSendTime
        if elapsed >= pointerSendInterval {
            pointerFlushWork?.cancel()
            pointerFlushWork = nil
            pendingPointerNorm = nil
            lastPointerSendTime = now
            sink?.sendPointerMove(x: point.0, y: point.1)
            return
        }
        pendingPointerNorm = point
        if pointerFlushWork == nil {
            let delay = max(0.001, pointerSendInterval - elapsed)
            let work = DispatchWorkItem { [weak self] in
                Task { @MainActor [weak self] in
                    self?.flushPendingPointerMove()
                }
            }
            pointerFlushWork = work
            DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        }
    }

    private func flushPendingPointerMove() {
        pointerFlushWork?.cancel()
        pointerFlushWork = nil
        if let pt = pendingPointerNorm {
            pendingPointerNorm = nil
            lastPointerSendTime = CFAbsoluteTimeGetCurrent()
            sink?.sendPointerMove(x: pt.0, y: pt.1)
        }
    }

    public static func mapOtherMouseButton(_ macButtonNumber: Int) -> UInt8? {
        switch macButtonNumber {
        case 2: return 2 // Middle click
        case 3: return 4 // Side / Back (X1)
        case 4: return 5 // Extra / Forward (X2)
        default: return nil
        }
    }

    public func sendButton(_ button: UInt8, pressed: Bool, at point: (UInt16, UInt16)) {
        lastPointerNorm = point
        onPointerPredicted?(point.0, point.1)
        if pressed {
            guard heldButtons.insert(button).inserted else { return }
        } else {
            guard heldButtons.remove(button) != nil else { return }
        }
        sink?.sendPointerButton(x: point.0, y: point.1, button: button, pressed: pressed)
    }

    public func handleScroll(
        deltaY: Double,
        deltaX: Double,
        isPrecise: Bool,
        isDirectionInverted: Bool,
        at point: (UInt16, UInt16)
    ) {
        lastPointerNorm = point
        // Protocol: positive vertical = scroll UP, 120 = 1 discrete wheel detent.
        let sign = isDirectionInverted ? -1.0 : 1.0
        let scale = isPrecise ? 4.0 : 120.0
        scrollAccumV += deltaY * scale * sign
        scrollAccumH += (-deltaX) * scale * sign

        let v = Int16(clamping: Int(scrollAccumV.rounded(.towardZero)))
        let h = Int16(clamping: Int(scrollAccumH.rounded(.towardZero)))
        guard v != 0 || h != 0 else { return }
        scrollAccumV -= Double(v)
        scrollAccumH -= Double(h)
        sink?.sendScroll(at: point, vertical: v, horizontal: h)
    }

    public func handleKeyEdge(macKeyCode: UInt16, pressed: Bool) {
        guard let usage = Self.hidUsage(forMacKeyCode: macKeyCode, preset: preset) else {
            return
        }
        emitKeyEdge(usage: usage, pressed: pressed)
    }

    private func handleModifierKeyCode(macKeyCode: UInt16, nsFlags: NSEvent.ModifierFlags) {
        guard let usage = Self.hidUsage(forMacKeyCode: macKeyCode, preset: preset) else { return }
        let pressed: Bool
        switch Int(macKeyCode) {
        case kVK_Control: pressed = nsFlags.contains(.control) && !heldUsages.contains(usage) ? true : (nsFlags.contains(.control) ? true : false)
        case kVK_RightControl: pressed = nsFlags.contains(.control) && !heldUsages.contains(usage)
        case kVK_Shift: pressed = nsFlags.contains(.shift) && !heldUsages.contains(usage)
        case kVK_RightShift: pressed = nsFlags.contains(.shift) && !heldUsages.contains(usage)
        case kVK_Option: pressed = nsFlags.contains(.option) && !heldUsages.contains(usage)
        case kVK_RightOption: pressed = nsFlags.contains(.option) && !heldUsages.contains(usage)
        case kVK_Command: pressed = nsFlags.contains(.command) && !heldUsages.contains(usage)
        case kVK_RightCommand: pressed = nsFlags.contains(.command) && !heldUsages.contains(usage)
        case kVK_CapsLock:
            // CapsLock on macOS fires flagsChanged on toggle; emit down+up tap.
            emitKeyEdge(usage: usage, pressed: true)
            emitKeyEdge(usage: usage, pressed: false)
            return
        default: return
        }
        // Refine left/right modifier release cleanly using raw device-dependent masks.
        let exactPressed = Self.exactModifierPressed(macKeyCode: macKeyCode, rawFlags: nsFlags.rawValue) ?? pressed
        emitKeyEdge(usage: usage, pressed: exactPressed)
    }

    private func handleModifierKeyCode(macKeyCode: UInt16, cgFlags: CGEventFlags) {
        guard let usage = Self.hidUsage(forMacKeyCode: macKeyCode, preset: preset) else { return }
        if Int(macKeyCode) == kVK_CapsLock {
            emitKeyEdge(usage: usage, pressed: true)
            emitKeyEdge(usage: usage, pressed: false)
            return
        }
        let fallback = !heldUsages.contains(usage)
        let exactPressed = Self.exactModifierPressed(macKeyCode: macKeyCode, rawFlags: UInt(cgFlags.rawValue)) ?? fallback
        emitKeyEdge(usage: usage, pressed: exactPressed)
    }

    /// Uses macOS NX device-dependent left/right modifier bits (IOKit/hidsystem/IOLLEvent.h).
    private static func exactModifierPressed(macKeyCode: UInt16, rawFlags: UInt) -> Bool? {
        switch Int(macKeyCode) {
        case kVK_Control: return (rawFlags & 0x0000_0001) != 0       // NX_DEVICELCTLKEYMASK
        case kVK_Shift: return (rawFlags & 0x0000_0002) != 0         // NX_DEVICELSHIFTKEYMASK
        case kVK_RightShift: return (rawFlags & 0x0000_0004) != 0    // NX_DEVICERSHIFTKEYMASK
        case kVK_Command: return (rawFlags & 0x0000_0008) != 0       // NX_DEVICELCMDKEYMASK
        case kVK_RightCommand: return (rawFlags & 0x0000_0010) != 0  // NX_DEVICERCMDKEYMASK
        case kVK_Option: return (rawFlags & 0x0000_0020) != 0        // NX_DEVICELALTKEYMASK
        case kVK_RightOption: return (rawFlags & 0x0000_0040) != 0   // NX_DEVICERALTKEYMASK
        case kVK_RightControl: return (rawFlags & 0x0000_2000) != 0  // NX_DEVICERCTLKEYMASK
        default: return nil
        }
    }

    public func emitKeyEdge(usage: UInt16, pressed: Bool) {
        if pressed {
            guard heldUsages.insert(usage).inserted else { return }
        } else {
            guard heldUsages.remove(usage) != nil else { return }
        }
        if (0xE0...0xE7).contains(usage) {
            let bit = UInt8(1 << (usage - 0xE0))
            if pressed {
                currentModifiers |= bit
            } else {
                currentModifiers &= ~bit
            }
        }
        sink?.sendKey(usage: usage, pressed: pressed, modifiers: currentModifiers)
    }

    /// Cleanly releases all held keys & mouse buttons (called on window focus loss, switch, or stop).
    public func releaseAllHeldInputs() {
        let keys = Array(heldUsages)
        for usage in keys {
            emitKeyEdge(usage: usage, pressed: false)
        }
        let buttons = Array(heldButtons)
        for btn in buttons {
            sendButton(btn, pressed: false, at: lastPointerNorm)
        }
        scrollAccumV = 0
        scrollAccumH = 0
    }

    /// Maps Carbon macOS virtual key code + remapping preset -> USB HID Usage Page 0x07 code.
    public static func hidUsage(forMacKeyCode keyCode: UInt16, preset: KeyMappingPreset) -> UInt16? {
        guard let base = baseMacToHID[keyCode] else { return nil }
        switch preset {
        case .macOSNative:
            return base
        case .swapCmdCtrl:
            switch base {
            case 0xE3: return 0xE0 // LGui -> LCtrl
            case 0xE7: return 0xE4 // RGui -> RCtrl
            case 0xE0: return 0xE3 // LCtrl -> LGui
            case 0xE4: return 0xE7 // RCtrl -> RGui
            default: return base
            }
        case .cmdToCtrlOnly:
            switch base {
            case 0xE3: return 0xE0
            case 0xE7: return 0xE4
            default: return base
            }
        case .linuxMetaDirect:
            switch base {
            case 0xE3: return 0xE2 // LGui -> LAlt
            case 0xE2: return 0xE3 // LAlt -> LGui
            case 0xE7: return 0xE6 // RGui -> RAlt
            case 0xE6: return 0xE7 // RAlt -> RGui
            default: return base
            }
        }
    }

    /// Complete macOS kVK_* -> USB HID Usage Page 0x07 table (aligned with stream-host/src/eis.rs:482-498).
    private static let baseMacToHID: [UInt16: UInt16] = [
        // Letters
        UInt16(kVK_ANSI_A): 0x04, UInt16(kVK_ANSI_B): 0x05, UInt16(kVK_ANSI_C): 0x06,
        UInt16(kVK_ANSI_D): 0x07, UInt16(kVK_ANSI_E): 0x08, UInt16(kVK_ANSI_F): 0x09,
        UInt16(kVK_ANSI_G): 0x0A, UInt16(kVK_ANSI_H): 0x0B, UInt16(kVK_ANSI_I): 0x0C,
        UInt16(kVK_ANSI_J): 0x0D, UInt16(kVK_ANSI_K): 0x0E, UInt16(kVK_ANSI_L): 0x0F,
        UInt16(kVK_ANSI_M): 0x10, UInt16(kVK_ANSI_N): 0x11, UInt16(kVK_ANSI_O): 0x12,
        UInt16(kVK_ANSI_P): 0x13, UInt16(kVK_ANSI_Q): 0x14, UInt16(kVK_ANSI_R): 0x15,
        UInt16(kVK_ANSI_S): 0x16, UInt16(kVK_ANSI_T): 0x17, UInt16(kVK_ANSI_U): 0x18,
        UInt16(kVK_ANSI_V): 0x19, UInt16(kVK_ANSI_W): 0x1A, UInt16(kVK_ANSI_X): 0x1B,
        UInt16(kVK_ANSI_Y): 0x1C, UInt16(kVK_ANSI_Z): 0x1D,
        // Number row
        UInt16(kVK_ANSI_1): 0x1E, UInt16(kVK_ANSI_2): 0x1F, UInt16(kVK_ANSI_3): 0x20,
        UInt16(kVK_ANSI_4): 0x21, UInt16(kVK_ANSI_5): 0x22, UInt16(kVK_ANSI_6): 0x23,
        UInt16(kVK_ANSI_7): 0x24, UInt16(kVK_ANSI_8): 0x25, UInt16(kVK_ANSI_9): 0x26,
        UInt16(kVK_ANSI_0): 0x27,
        // Control & punctuation
        UInt16(kVK_Return): 0x28, UInt16(kVK_Escape): 0x29, UInt16(kVK_Delete): 0x2A,
        UInt16(kVK_Tab): 0x2B, UInt16(kVK_Space): 0x2C,
        UInt16(kVK_ANSI_Minus): 0x2D, UInt16(kVK_ANSI_Equal): 0x2E,
        UInt16(kVK_ANSI_LeftBracket): 0x2F, UInt16(kVK_ANSI_RightBracket): 0x30,
        UInt16(kVK_ANSI_Backslash): 0x31, UInt16(kVK_ANSI_Semicolon): 0x33,
        UInt16(kVK_ANSI_Quote): 0x34, UInt16(kVK_ANSI_Grave): 0x35,
        UInt16(kVK_ANSI_Comma): 0x36, UInt16(kVK_ANSI_Period): 0x37,
        UInt16(kVK_ANSI_Slash): 0x38, UInt16(kVK_CapsLock): 0x39,
        // Function keys
        UInt16(kVK_F1): 0x3A, UInt16(kVK_F2): 0x3B, UInt16(kVK_F3): 0x3C, UInt16(kVK_F4): 0x3D,
        UInt16(kVK_F5): 0x3E, UInt16(kVK_F6): 0x3F, UInt16(kVK_F7): 0x40, UInt16(kVK_F8): 0x41,
        UInt16(kVK_F9): 0x42, UInt16(kVK_F10): 0x43, UInt16(kVK_F11): 0x44, UInt16(kVK_F12): 0x45,
        UInt16(kVK_F13): 0x68, UInt16(kVK_F14): 0x69, UInt16(kVK_F15): 0x6A, UInt16(kVK_F16): 0x6B,
        UInt16(kVK_F17): 0x6C, UInt16(kVK_F18): 0x6D, UInt16(kVK_F19): 0x6E, UInt16(kVK_F20): 0x6F,
        // Navigation
        UInt16(kVK_Help): 0x49, UInt16(kVK_Home): 0x4A, UInt16(kVK_PageUp): 0x4B,
        UInt16(kVK_ForwardDelete): 0x4C, UInt16(kVK_End): 0x4D, UInt16(kVK_PageDown): 0x4E,
        UInt16(kVK_RightArrow): 0x4F, UInt16(kVK_LeftArrow): 0x50,
        UInt16(kVK_DownArrow): 0x51, UInt16(kVK_UpArrow): 0x52,
        // Keypad
        UInt16(kVK_ANSI_KeypadClear): 0x53, UInt16(kVK_ANSI_KeypadDivide): 0x54,
        UInt16(kVK_ANSI_KeypadMultiply): 0x55, UInt16(kVK_ANSI_KeypadMinus): 0x56,
        UInt16(kVK_ANSI_KeypadPlus): 0x57, UInt16(kVK_ANSI_KeypadEnter): 0x58,
        UInt16(kVK_ANSI_Keypad1): 0x59, UInt16(kVK_ANSI_Keypad2): 0x5A,
        UInt16(kVK_ANSI_Keypad3): 0x5B, UInt16(kVK_ANSI_Keypad4): 0x5C,
        UInt16(kVK_ANSI_Keypad5): 0x5D, UInt16(kVK_ANSI_Keypad6): 0x5E,
        UInt16(kVK_ANSI_Keypad7): 0x5F, UInt16(kVK_ANSI_Keypad8): 0x60,
        UInt16(kVK_ANSI_Keypad9): 0x61, UInt16(kVK_ANSI_Keypad0): 0x62,
        UInt16(kVK_ANSI_KeypadDecimal): 0x63, UInt16(kVK_ISO_Section): 0x64,
        UInt16(kVK_ANSI_KeypadEquals): 0x67,
        // Media volume keys
        UInt16(kVK_Mute): 0x7F, UInt16(kVK_VolumeUp): 0x80, UInt16(kVK_VolumeDown): 0x81,
        // Modifiers (0xE0..0xE7)
        UInt16(kVK_Control): 0xE0, UInt16(kVK_Shift): 0xE1,
        UInt16(kVK_Option): 0xE2, UInt16(kVK_Command): 0xE3,
        UInt16(kVK_RightControl): 0xE4, UInt16(kVK_RightShift): 0xE5,
        UInt16(kVK_RightOption): 0xE6, UInt16(kVK_RightCommand): 0xE7,
    ]
}
