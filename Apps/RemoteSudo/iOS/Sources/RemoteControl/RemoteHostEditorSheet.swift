import KcSecretDesign
import KcSecretDomain
import RFBKit
import SwiftUI

/// Add / edit sheet for a saved Mac. Passwords are written only to the Keychain; a vault key
/// binding stores just the key name in the profile.
struct RemoteHostEditorSheet: View {
    private enum CredentialSource: String, CaseIterable, Identifiable {
        case keychain
        case vault

        var id: String { rawValue }

        var label: String {
            switch self {
            case .keychain: return "Keychain"
            case .vault: return "보관함 항목"
            }
        }
    }

    @Environment(\.dismiss) private var dismiss

    let model: RemoteHostListModel
    /// Saved profile being edited, or the draft seeded from a paired Mac.
    private let existingProfile: RemoteHostProfile?
    private let isNew: Bool
    private let notice: String?
    private let hasStoredPassword: Bool

    @State private var name: String
    @State private var host: String
    @State private var portText: String
    @State private var authKind: RemoteAuthKind
    @State private var username: String
    @State private var credentialSource: CredentialSource
    @State private var password = ""
    @State private var showPassword = false
    @State private var vaultKeyName: String
    @State private var trustRequirement: RemoteTrustRequirement
    @State private var requireTailscalePeer: Bool
    @State private var probeState: RemoteProbeState?
    @State private var probeTask: Task<Void, Never>?

    init(model: RemoteHostListModel, profile: RemoteHostProfile?, isNew: Bool? = nil, notice: String? = nil) {
        self.model = model
        self.existingProfile = profile
        self.isNew = isNew ?? (profile == nil)
        self.notice = notice
        self.hasStoredPassword = profile.map(model.hasStoredCredential) ?? false
        _name = State(initialValue: profile?.name ?? "")
        _host = State(initialValue: profile?.host ?? "")
        _portText = State(initialValue: String(profile?.port ?? RemoteHostProfile.defaultPort))
        _authKind = State(initialValue: profile?.authKind ?? .appleAccountARD)
        _username = State(initialValue: profile?.username ?? "")
        _credentialSource = State(initialValue: (profile?.vaultKeyName?.isEmpty == false) ? .vault : .keychain)
        _vaultKeyName = State(initialValue: profile?.vaultKeyName ?? "")
        _trustRequirement = State(initialValue: profile?.trustRequirement ?? .strictAppleARD)
        _requireTailscalePeer = State(initialValue: profile?.requireTailscalePeer ?? true)
    }

    // MARK: Validation

    private var trimmedHost: String { host.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var trimmedVaultKey: String { vaultKeyName.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var parsedPort: UInt16? {
        guard let port = UInt16(portText.trimmingCharacters(in: .whitespacesAndNewlines)), port > 0 else { return nil }
        return port
    }

    private var isTailscaleHost: Bool { RemoteHostAddressClassifier.isTailscaleHost(trimmedHost) }

    /// The auth method the client would request must be allowed by the selected trust policy,
    /// otherwise `RFBClient` fails closed on every connect.
    private var authConflictMessage: String? {
        let requested: RFBSecurityType
        switch authKind {
        case .appleAccountARD: requested = .appleDH
        case .vncPassword: requested = .vncAuthentication
        case .none: requested = .none
        }
        guard !trustRequirement.rfbTrustPolicy.permits(requested) else { return nil }
        return "‘\(trustRequirement.koreanTitle)’ 정책에서는 \(authKind.koreanTitle)을 사용할 수 없습니다. 맞는 보안 정책을 고르세요."
    }

    private var validationMessage: String? {
        if trimmedHost.isEmpty { return "주소를 입력하세요." }
        if parsedPort == nil { return "포트는 1에서 65535 사이여야 합니다." }
        if authKind.requiresUsername, username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "macOS 사용자 이름을 입력하세요."
        }
        if authKind.requiresPassword, credentialSource == .vault, trimmedVaultKey.isEmpty {
            return "보관함 항목 이름을 입력하세요."
        }
        return authConflictMessage
    }

    // MARK: Body

    var body: some View {
        NavigationStack {
            Form {
                if let notice {
                    Section {
                        Label(notice, systemImage: "info.circle.fill")
                            .font(DesignTokens.Typography.footnote)
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                    }
                }
                connectionSection
                securitySection
                authenticationSection
                probeSection
                if let message = validationMessage {
                    Section {
                        Label(message, systemImage: "exclamationmark.circle")
                            .foregroundStyle(DesignTokens.Colors.warning)
                    }
                }
            }
            .navigationTitle(isNew ? "Mac 추가" : "Mac 편집")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("저장", action: save)
                        .disabled(validationMessage != nil)
                }
            }
            .onDisappear { probeTask?.cancel() }
        }
    }

    private var connectionSection: some View {
        Section("연결") {
            TextField("이름 (예: Mac Studio)", text: $name)
            TextField("주소 (Tailscale IP 또는 MagicDNS)", text: $host)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .textContentType(.URL)
            LabeledContent("포트") {
                TextField("5900", text: $portText)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .monospacedDigit()
            }
        }
    }

    private var securitySection: some View {
        Section {
            Toggle("Tailscale 주소만 허용", isOn: $requireTailscalePeer)
            Picker("보안 정책", selection: $trustRequirement) {
                ForEach(RemoteTrustRequirement.allCases) { requirement in
                    Text(requirement.koreanTitle).tag(requirement)
                }
            }
        } header: {
            Text("보안")
        } footer: {
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                Text(trustRequirement.koreanHelper)
                if requireTailscalePeer && !trimmedHost.isEmpty && !isTailscaleHost {
                    Text("Tailscale 주소(100.64.0.0/10, fd7a:115c:a1e0::/48, *.ts.net)가 아니어서 연결이 차단됩니다.")
                        .foregroundStyle(DesignTokens.Colors.danger)
                } else if !requireTailscalePeer {
                    Text("Tailscale 밖으로 연결될 수 있습니다. 신뢰하는 네트워크에서만 사용하세요.")
                }
            }
        }
    }

    private var authenticationSection: some View {
        Section {
            Picker("인증 방식", selection: $authKind) {
                ForEach(RemoteAuthKind.allCases) { kind in
                    Text(kind.koreanTitle).tag(kind)
                }
            }

            if authKind.requiresUsername {
                TextField("macOS 사용자 이름", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(.username)
            }

            if authKind.requiresPassword {
                Picker("암호 출처", selection: $credentialSource) {
                    ForEach(CredentialSource.allCases) { source in
                        Text(source.label).tag(source)
                    }
                }
                .pickerStyle(.segmented)

                switch credentialSource {
                case .keychain:
                    passwordField
                case .vault:
                    vaultKeyField
                }
            }
        } header: {
            Text("인증")
        } footer: {
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                Text(authKind.koreanHelper)
                if authKind.requiresPassword {
                    switch credentialSource {
                    case .keychain:
                        Text("이 기기의 Keychain에만 저장합니다. 동기화하거나 평문으로 기록하지 않습니다.")
                    case .vault:
                        Text("연결할 때 열린 보관함에서 읽습니다. 엄격 항목은 매번 Face ID를 요청합니다.")
                    }
                }
            }
        }
    }

    private var passwordField: some View {
        HStack {
            Group {
                let prompt = hasStoredPassword ? "저장됨 · 비워 두면 유지" : "암호"
                if showPassword {
                    TextField(prompt, text: $password)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } else {
                    SecureField(prompt, text: $password)
                }
            }
            .textContentType(.password)
            Button {
                showPassword.toggle()
            } label: {
                Image(systemName: showPassword ? "eye.slash" : "eye")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(showPassword ? "암호 숨기기" : "암호 보기")
        }
    }

    @ViewBuilder
    private var vaultKeyField: some View {
        let candidates = model.vaultKeyCandidates
        HStack {
            TextField("보관함 항목 이름", text: $vaultKeyName)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            if !candidates.isEmpty {
                Menu {
                    ForEach(candidates, id: \.self) { candidate in
                        Button(candidate) { vaultKeyName = candidate }
                    }
                } label: {
                    Image(systemName: "list.bullet")
                }
                .accessibilityLabel("보관함 항목 선택")
            }
        }
        if !trimmedVaultKey.isEmpty, !candidates.isEmpty, !candidates.contains(trimmedVaultKey) {
            Label("이 이름의 보관함 항목이 아직 없습니다.", systemImage: "questionmark.circle")
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.warning)
        }
    }

    private var probeSection: some View {
        Section {
            Button {
                runProbe()
            } label: {
                HStack {
                    Label("연결 확인", systemImage: "antenna.radiowaves.left.and.right")
                    Spacer()
                    if probeState == .running {
                        ProgressView()
                    }
                }
            }
            .disabled(trimmedHost.isEmpty || parsedPort == nil || probeState == .running)

            switch probeState {
            case let .succeeded(result):
                RemoteProbeResultView(result: result)
            case let .failed(failure):
                Label(failure.message, systemImage: "xmark.octagon.fill")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.danger)
            case .running, nil:
                EmptyView()
            }
        } footer: {
            Text("RFB 배너와 제공 인증 방식만 읽습니다. 자격 증명은 보내지 않습니다.")
        }
    }

    // MARK: Actions

    private func runProbe() {
        guard let port = parsedPort else { return }
        let host = trimmedHost
        probeState = .running
        probeTask?.cancel()
        probeTask = Task {
            let state = await RemoteHostListModel.runProbe(host: host, port: port)
            guard !Task.isCancelled else { return }
            probeState = state
            if let existing = existingProfile, case let .succeeded(result) = state,
               existing.host == host, existing.port == port {
                try? model.registry.recordProbe(
                    id: existing.id,
                    banner: result.protocolBanner,
                    securityTypes: result.offeredSecurityTypes
                )
                model.reload()
            }
        }
    }

    private func save() {
        guard let port = parsedPort else { return }
        let usesVault = authKind.requiresPassword && credentialSource == .vault
        var probeBanner = existingProfile?.lastProbeBanner
        var probeTypes = existingProfile?.lastProbeSecurityTypes
        if case let .succeeded(result) = probeState {
            probeBanner = result.protocolBanner
            probeTypes = result.offeredSecurityTypes
        }

        let profile = RemoteHostProfile(
            id: existingProfile?.id ?? UUID(),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            host: trimmedHost,
            port: port,
            authKind: authKind,
            username: authKind.requiresUsername ? username.trimmingCharacters(in: .whitespacesAndNewlines) : "",
            trustRequirement: trustRequirement,
            requireTailscalePeer: requireTailscalePeer,
            vaultKeyName: usesVault ? trimmedVaultKey : nil,
            pairedDeviceID: existingProfile?.pairedDeviceID,
            screenSharingEnabled: existingProfile?.screenSharingEnabled,
            lastConnectedAt: existingProfile?.lastConnectedAt,
            lastProbeBanner: probeBanner,
            lastProbeSecurityTypes: probeTypes
        )

        let credential: RemoteCredentialChange
        if !authKind.requiresPassword || usesVault {
            credential = .clear
        } else if password.isEmpty {
            credential = .keep
        } else {
            credential = .set(password)
        }

        if model.save(profile: profile, credential: credential) {
            password = ""
            dismiss()
        }
    }
}
