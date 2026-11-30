import AVFoundation
import NestGuardCore
import SwiftUI
import UIKit

struct QRScannerSheet: View {
    let onScanned: (PairingQRPayload) -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var errorMessage: String?
    @State private var torchOn = false
    @State private var permissionDenied = false

    var body: some View {
        NavigationStack {
            ZStack {
                if permissionDenied {
                    ContentUnavailableView {
                        Label("Camera Access Needed", systemImage: "camera.fill")
                    } description: {
                        Text("Allow camera access in iPhone Settings to scan the setup QR code from your server.")
                    } actions: {
                        if let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                            Link("Open Settings", destination: settingsURL)
                                .buttonStyle(.borderedProminent)
                        }
                    }
                } else {
                    CameraQRPreview(
                        torchOn: $torchOn,
                        onCodeDetected: { raw in
                            do {
                                let payload = try PairingQRParser.parse(raw)
                                Haptics.success()
                                onScanned(payload)
                                dismiss()
                                return true
                            } catch {
                                errorMessage = error.localizedDescription
                                Haptics.error()
                                return false
                            }
                        },
                        onPermissionDenied: {
                            permissionDenied = true
                        }
                    )
                    .ignoresSafeArea()

                    // Viewfinder reticle overlay
                    VStack(spacing: 20) {
                        Spacer()
                        RoundedRectangle(cornerRadius: 22)
                            .strokeBorder(Color.white, lineWidth: 3)
                            .frame(width: 230, height: 230)
                            .shadow(color: .black.opacity(0.45), radius: 10)

                        VStack(spacing: 6) {
                            Text("Point at your server's setup QR code")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.white)
                            Text("Printed by setup.sh or shown in the Web Setup Portal")
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.85))
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))

                        if let errorMessage {
                            Text(errorMessage)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(Color.red.opacity(0.88), in: Capsule())
                                .padding(.horizontal, 20)
                        }
                        Spacer()
                    }
                    .padding(.bottom, 20)
                }
            }
            .navigationTitle("Scan Server QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                if !permissionDenied {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            torchOn.toggle()
                        } label: {
                            Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                        }
                    }
                }
            }
        }
    }
}

private struct CameraQRPreview: UIViewControllerRepresentable {
    @Binding var torchOn: Bool
    let onCodeDetected: (String) -> Bool
    let onPermissionDenied: () -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let vc = QRScannerViewController()
        vc.onCodeDetected = onCodeDetected
        vc.onPermissionDenied = onPermissionDenied
        return vc
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {
        uiViewController.setTorch(on: torchOn)
    }
}

private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCodeDetected: ((String) -> Bool)?
    var onPermissionDenied: (() -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var lastScanTime: Date = .distantPast
    private var didComplete = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        checkPermissionAndConfigure()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        setTorch(on: false)
        if session.isRunning {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.session.stopRunning()
            }
        }
    }

    func setTorch(on: Bool) {
        guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
        do {
            try device.lockForConfiguration()
            device.torchMode = on ? .on : .off
            device.unlockForConfiguration()
        } catch {}
    }

    private func checkPermissionAndConfigure() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.configureSession()
                    } else {
                        self?.onPermissionDenied?()
                    }
                }
            }
        default:
            DispatchQueue.main.async { [weak self] in
                self?.onPermissionDenied?()
            }
        }
    }

    private func configureSession() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            return
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        output.metadataObjectTypes = [.qr]

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        previewLayer = layer

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.session.startRunning()
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didComplete,
              Date().timeIntervalSince(lastScanTime) > 1.5,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let value = obj.stringValue else {
            return
        }
        lastScanTime = Date()
        if onCodeDetected?(value) == true {
            didComplete = true
            setTorch(on: false)
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.session.stopRunning()
            }
        }
    }
}
