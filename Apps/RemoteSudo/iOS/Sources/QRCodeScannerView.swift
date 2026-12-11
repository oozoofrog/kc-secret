import AVFoundation
import KcSecretDesign
import SwiftUI
import UIKit

struct QRCodeScannerSheet: View {
    let onScanned: (String) -> Void
    let onPasteFromClipboard: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var authorizationStatus: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var cameraAvailable: Bool = AVCaptureDevice.default(for: .video) != nil
    @ScaledMetric(relativeTo: .largeTitle) private var viewfinderSize: CGFloat = 240

    var body: some View {
        NavigationStack {
            Group {
                if !cameraAvailable {
                    fallbackView(
                        icon: "camera.viewfinder",
                        title: "카메라를 사용할 수 없습니다",
                        message: "시뮬레이터이거나 카메라 장치가 감지되지 않았습니다. Mac에서 [초대 링크 복사]를 누른 뒤 아래 버튼으로 바로 붙여넣어 페어링하세요."
                    )
                } else {
                    switch authorizationStatus {
                    case .authorized:
                        ZStack {
                            CameraQRPreviewRepresentable { scanned in
                                onScanned(scanned)
                                dismiss()
                            }
                            .ignoresSafeArea(edges: .bottom)

                            VStack(spacing: 16) {
                                Spacer()
                                RoundedRectangle(cornerRadius: DesignTokens.Radius.sheet, style: .continuous)
                                    .strokeBorder(DesignTokens.Colors.accent, lineWidth: DesignTokens.Border.strongWidth)
                                    .aspectRatio(1, contentMode: .fit)
                                    .frame(maxWidth: viewfinderSize)
                                    .background(Color.clear)
                                    .shadow(color: .black.opacity(0.45), radius: 8)
                                Text("Mac 화면의 RemoteSudo QR 코드를 맞춰주세요")
                                    .font(DesignTokens.Typography.subheadline.weight(.medium))
                                    .foregroundStyle(DesignTokens.Colors.accentForeground)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 8)
                                    .background(.black.opacity(0.65), in: Capsule())
                                Spacer()
                                Button {
                                    dismiss()
                                    onPasteFromClipboard()
                                } label: {
                                    Label("대신 클립보드에서 초대 링크 붙여넣기", systemImage: "doc.on.clipboard")
                                        .font(DesignTokens.Typography.subheadline.weight(.semibold))
                                        .padding(.horizontal, 16)
                                        .padding(.vertical, 10)
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(DesignTokens.Colors.accent)
                                .padding(.bottom, 28)
                            }
                        }
                    case .notDetermined:
                        VStack(spacing: 16) {
                            ProgressView()
                            Text("카메라 권한을 확인하고 있습니다...")
                                .font(DesignTokens.Typography.subheadline)
                                .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        .task {
                            let granted = await AVCaptureDevice.requestAccess(for: .video)
                            authorizationStatus = granted ? .authorized : .denied
                        }
                    case .denied, .restricted:
                        fallbackView(
                            icon: "camera.fill",
                            title: "카메라 권한이 꺼져 있습니다",
                            message: "QR 코드를 스캔하려면 카메라 권한이 필요합니다. 설정에서 권한을 켜거나, 카메라 없이 초대 링크 붙여넣기로 바로 페어링할 수 있습니다.",
                            showSettingsButton: true
                        )
                    @unknown default:
                        fallbackView(
                            icon: "camera.metering.unknown",
                            title: "카메라를 열 수 없습니다",
                            message: "Mac에서 초대 링크를 복사한 뒤 아래 버튼으로 붙여넣어 페어링하세요."
                        )
                    }
                }
            }
            .navigationTitle("QR 코드 스캔")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") { dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private func fallbackView(
        icon: String,
        title: String,
        message: String,
        showSettingsButton: Bool = false
    ) -> some View {
        VStack(spacing: 18) {
            Spacer()
            Image(systemName: icon)
                .font(DesignTokens.Typography.display)
                .imageScale(.large)
                .foregroundStyle(DesignTokens.Colors.accent)
            Text(title)
                .font(DesignTokens.Typography.headline)
            Text(message)
                .font(DesignTokens.Typography.subheadline)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)

            VStack(spacing: 10) {
                Button {
                    dismiss()
                    onPasteFromClipboard()
                } label: {
                    Label("클립보드에서 초대 링크 붙여넣기", systemImage: "doc.on.clipboard")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                if showSettingsButton {
                    Button {
                        if let url = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(url)
                        }
                    } label: {
                        Label("iOS 설정에서 카메라 권한 열기", systemImage: "gear")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                }
            }
            .padding(.horizontal, 28)
            Spacer()
        }
    }
}

private struct CameraQRPreviewRepresentable: UIViewControllerRepresentable {
    let onDetected: @MainActor (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let controller = QRScannerViewController()
        controller.onDetected = onDetected
        return controller
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {}
}

@MainActor
private final class QRScannerViewController: UIViewController {
    var onDetected: (@MainActor (String) -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var didEmit = false
    private let metadataDelegateProxy = QRMetadataDelegateProxy()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        metadataDelegateProxy.onCode = { [weak self] code in
            Task { @MainActor [weak self] in
                guard let self, !self.didEmit else { return }
                self.didEmit = true
                self.stopSession()
                let generator = UINotificationFeedbackGenerator()
                generator.notificationOccurred(.success)
                self.onDetected?(code)
            }
        }

        configureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        didEmit = false
        startSession()
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        stopSession()
    }

    private func configureSession() {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else { return }

        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(metadataDelegateProxy, queue: DispatchQueue(label: "io.remotesudo.qr-scanner"))
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview
    }

    private func startSession() {
        let captureSession = session
        DispatchQueue.global(qos: .userInitiated).async {
            if !captureSession.isRunning {
                captureSession.startRunning()
            }
        }
    }

    private func stopSession() {
        let captureSession = session
        DispatchQueue.global(qos: .userInitiated).async {
            if captureSession.isRunning {
                captureSession.stopRunning()
            }
        }
    }
}

private final class QRMetadataDelegateProxy: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    var onCode: (@Sendable (String) -> Void)?

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        for obj in metadataObjects {
            if let readable = obj as? AVMetadataMachineReadableCodeObject,
               readable.type == .qr,
               let value = readable.stringValue,
               !value.isEmpty {
                onCode?(value)
                return
            }
        }
    }
}
