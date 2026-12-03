import Foundation
import Network

/// Watches macOS network path changes via NWPathMonitor and triggers debounced
/// QUIC UDP rebind/migration checks at 300 ms and 1500 ms (matching Android RouteChangeMonitor).
public final class NetworkRouteMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.stream.network-monitor")
    private var monitor: NWPathMonitor?
    private var lastSignature: String?
    private var pendingWork: [DispatchWorkItem] = []
    public var onRouteChanged: (@Sendable () -> Void)?

    public init() {}

    deinit {
        stop()
    }

    public func start() {
        stop()
        let mon = NWPathMonitor()
        mon.pathUpdateHandler = { [weak self] path in
            self?.handlePathUpdate(path)
        }
        mon.start(queue: queue)
        monitor = mon
    }

    public func stop() {
        queue.sync {
            pendingWork.forEach { $0.cancel() }
            pendingWork.removeAll()
            monitor?.cancel()
            monitor = nil
            lastSignature = nil
        }
    }

    private func handlePathUpdate(_ path: NWPath) {
        guard path.status == .satisfied else { return }
        let ifaces = path.availableInterfaces
            .filter { path.usesInterfaceType($0.type) }
            .map { "\($0.name):\($0.index)" }
            .sorted()
            .joined(separator: ",")
        let sig = "\(path.isExpensive)|\(path.isConstrained)|\(ifaces)"

        if lastSignature == nil {
            lastSignature = sig
            return
        }
        guard sig != lastSignature else { return }
        lastSignature = sig

        pendingWork.forEach { $0.cancel() }
        pendingWork.removeAll()

        for delayMs in [300, 1500] {
            let item = DispatchWorkItem { [weak self] in
                self?.onRouteChanged?()
            }
            pendingWork.append(item)
            queue.asyncAfter(deadline: .now() + .milliseconds(delayMs), execute: item)
        }
    }
}
