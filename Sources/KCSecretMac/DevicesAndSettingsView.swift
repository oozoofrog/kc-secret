import KcSecretAppCore
import KcSecretCrypto
import KcSecretDesign
import KcSecretMacRuntime
import KcSecretDomain
import KcSecretProtocol
import SwiftUI

// MARK: - Tab 3: 기기 및 원격 제어 (원격 제어 준비 · CloudKit; Swiftail / QR / Passkey under Advanced)

struct DevicesAndSettingsTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var showingPairingHelp: Bool = false
    @State private var showBridgeAndLease: Bool = false
    @State private var showAdvanced: Bool = false
    @State private var pendingDeletePasskey: PasskeyCredentialDescriptor?
    @State private var pendingRemoveDevice: DeviceKeyDescriptor?

    @State private var bridgeKeyName = ""
    @State private var bridgeService = ""
    @State private var bridgeAccount = ""
    @State private var bridgeClass = "genp"
    @State private var peerDeviceName = "Owner iPhone"
    @State private var peerPublicKeyB64 = ""
    @ScaledMetric(relativeTo: .title2) private var heroBadgeSize: CGFloat = 48
    @ScaledMetric(relativeTo: .body) private var deviceIconWidth: CGFloat = 22
    @ScaledMetric(relativeTo: .body) private var pickerWidth: CGFloat = 100
    @ScaledMetric(relativeTo: .body) private var peerNameWidth: CGFloat = 220
    @ScaledMetric(relativeTo: .body) private var qrSize: CGFloat = 150

    private var status: MacCloudKitStatusSummary { model.cloudKitStatus }

    private var isSwiftailStopped: Bool {
        model.swiftailSnapshot.state == .stopped || model.swiftailSnapshot.state == .failed
    }

    private static var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    var body: some View {
        Form {
            remoteControlReadinessSection
            Section {
                Toggle("페어링한 기기에서 주 모니터 해상도 변경 허용", isOn: Binding(
                    get: { model.displayControlEnabled },
                    set: { enabled in Task { await model.setDisplayControl(enabled) } }
                ))
                .disabled(model.startingDisplayControl)
            } footer: {
                Text("앱을 종료할 때까지 TCP 포트 \(DisplayControl.port)에서 서명된 요청을 받습니다. 변경 후 30초 안에 확인하지 않으면 이전 해상도로 돌아갑니다.")
            }
            cloudKitStatusSection

            if !model.core.inbox.items.isEmpty {
                Section("도착한 교차 기기 승인 요청 (\(model.core.inbox.items.count))") {
                    ForEach(model.core.inbox.items) { item in
                        RemoteApprovalCardView(item: item, model: model)
                    }
                }
            }

            trustedDevicesSection
            policySection
            leasesSection
            bridgeSection
            advancedSection
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showingPairingHelp) {
            MacPairingHelpSheetView()
        }
        .alert(
            "'\(pendingRemoveDevice?.deviceName ?? "")' 기기 등록을 해제할까요?",
            isPresented: Binding(
                get: { pendingRemoveDevice != nil },
                set: { if !$0 { pendingRemoveDevice = nil } }
            )
        ) {
            Button("제거", role: .destructive) {
                if let dev = pendingRemoveDevice {
                    model.removePairedDevice(dev)
                }
                pendingRemoveDevice = nil
            }
            Button("취소", role: .cancel) { pendingRemoveDevice = nil }
        } message: {
            Text("이 Mac과 iCloud 신뢰 기기 목록에서 함께 삭제합니다. 그 기기에서 RemoteSudo를 다시 실행하면 다시 등록됩니다.")
        }
        .alert(
            "'\(pendingDeletePasskey?.label ?? "")' 패스키를 삭제할까요?",
            isPresented: Binding(
                get: { pendingDeletePasskey != nil },
                set: { if !$0 { pendingDeletePasskey = nil } }
            )
        ) {
            Button("삭제", role: .destructive) {
                if let pk = pendingDeletePasskey {
                    model.deletePasskey(pk)
                }
                pendingDeletePasskey = nil
            }
            Button("취소", role: .cancel) { pendingDeletePasskey = nil }
        } message: {
            Text("삭제한 패스키는 원격 웹 인증에 더 이상 사용할 수 없습니다.")
        }
    }

    // MARK: 0. 이 Mac 원격 제어 준비

    private var endpoint: RemoteEndpointMetadata? { model.localRemoteEndpoint }

    private var readiness: (title: String, icon: String, tone: RemoteSudoStatusTone) {
        guard let endpoint else { return ("확인 중", "hourglass", .neutral) }
        if endpoint.screenSharingEnabled == false { return ("화면 공유 꺼짐", "exclamationmark.triangle.fill", .warning) }
        if endpoint.tailscaleIPs.isEmpty && endpoint.magicDNSName == nil { return ("Tailscale 대기", "network.slash", .warning) }
        return ("화면 공유 활성", "checkmark.seal.fill", .success)
    }

    private var remoteControlReadinessSection: some View {
        Section {
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                HStack(alignment: .firstTextBaseline, spacing: DesignTokens.Spacing.sm) {
                    Label("이 Mac 원격 제어 준비", systemImage: "desktopcomputer")
                        .font(DesignTokens.Typography.headline)
                        .foregroundStyle(DesignTokens.Colors.textPrimary)
                    RemoteSudoStatusPill(readiness.title, systemImage: readiness.icon, tone: readiness.tone)
                        .designMotion(trigger: readiness.title)
                    Spacer(minLength: DesignTokens.Spacing.sm)
                    Button {
                        Task { await model.refreshLocalRemoteEndpoint() }
                    } label: {
                        if model.isRefreshingLocalRemoteEndpoint {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("다시 확인", systemImage: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.isRefreshingLocalRemoteEndpoint)
                    .accessibilityLabel("원격 제어 상태 다시 확인")
                }

                if let endpoint {
                    VStack(spacing: DesignTokens.Spacing.sm) {
                        if endpoint.tailscaleIPs.isEmpty {
                            endpointRow("Tailscale IP", value: "연결 대기 중", copyable: nil)
                        } else {
                            ForEach(endpoint.tailscaleIPs, id: \.self) { ip in
                                endpointRow("Tailscale IP", value: ip, copyable: ip)
                            }
                        }
                        endpointRow(
                            "호스트 이름",
                            value: endpoint.magicDNSName ?? endpoint.localHostName ?? "확인할 수 없음",
                            copyable: endpoint.magicDNSName ?? endpoint.localHostName
                        )
                        endpointRow("화면 공유 포트 (RFB)", value: String(endpoint.rfbPort), copyable: String(endpoint.rfbPort))
                        endpointRow("macOS 사용자", value: endpoint.macUsername ?? "확인할 수 없음", copyable: endpoint.macUsername)
                    }

                    if endpoint.screenSharingEnabled == false {
                        screenSharingRecovery
                    } else if endpoint.tailscaleIPs.isEmpty && endpoint.magicDNSName == nil {
                        Label("Tailscale에 로그인하면 iPhone에서 이 Mac으로 바로 화면 제어할 수 있습니다.", systemImage: "network")
                            .font(DesignTokens.Typography.caption)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }
                } else {
                    ProgressView("이 Mac의 연결 정보를 확인하는 중…")
                        .controlSize(.small)
                }
            }
            .padding(DesignTokens.Spacing.panelPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                DesignTokens.Colors.surfaceElevated,
                in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                    .strokeBorder(readiness.tone.borderColor, lineWidth: DesignTokens.Border.width)
            )
            .accessibilityElement(children: .contain)
        }
    }

    private var screenSharingRecovery: some View {
        HStack(alignment: .top, spacing: DesignTokens.Spacing.md) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(DesignTokens.Colors.warning)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                Text("화면 공유가 꺼져 있어 원격 제어를 받을 수 없습니다.")
                    .font(DesignTokens.Typography.callout.weight(.semibold))
                    .foregroundStyle(DesignTokens.Colors.textPrimary)
                Text("시스템 설정 › 일반 › 공유 › 화면 공유를 켠 뒤 '다시 확인'을 누르세요.")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: DesignTokens.Spacing.sm)
            Button {
                model.openScreenSharingSettings()
            } label: {
                Label("시스템 설정 열기", systemImage: "gearshape")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .tint(DesignTokens.Colors.accent)
        }
        .padding(DesignTokens.Spacing.md)
        .background(
            DesignTokens.Colors.surface,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.warning.opacity(0.7), lineWidth: DesignTokens.Border.width)
        )
    }

    private func endpointRow(_ label: String, value: String, copyable: String?) -> some View {
        HStack(spacing: DesignTokens.Spacing.sm) {
            Text(label)
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Spacer(minLength: DesignTokens.Spacing.sm)
            Text(value)
                .font(DesignTokens.Typography.captionMono)
                .monospacedDigit()
                .foregroundStyle(DesignTokens.Colors.textPrimary)
                .textSelection(.enabled)
                .lineLimit(1)
                .truncationMode(.middle)
            if let copyable {
                Button {
                    model.copyEndpointValue(copyable, label: label)
                } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                .help("\(label) 복사")
                .accessibilityLabel("\(label) 복사")
            }
        }
    }

    // MARK: 1. CloudKit status (three independent facts)

    private var heroTitle: String {
        if !status.autoSyncEnabled { return "CloudKit 자동 동기화가 꺼져 있습니다" }
        if case .failed = status.phase { return "최근 CloudKit 동기화에 실패했습니다" }
        if status.deviceCount == 0 { return "등록된 신뢰 기기가 없습니다" }
        if status.lastSuccessAt == nil { return "기기는 등록됐지만 CloudKit 연결은 미확인입니다" }
        return "iPhone · Apple 기기 원격 승인 준비 완료"
    }

    private var heroDetail: String {
        if !status.autoSyncEnabled {
            return "아래 '보안 및 동기화 정책'에서 켜기 전까지 이 Mac은 CloudKit으로 동기화하거나 원격 승인을 받지 않습니다."
        }
        if case .failed(let message) = status.phase {
            return "동기화 오류: \(message) — '지금 동기화'로 다시 시도하세요."
        }
        if status.deviceCount == 0 {
            return "같은 Apple 계정의 iPhone/Watch 앱에서 동기화를 1회 실행하면 자동으로 등록됩니다."
        }
        if status.lastSuccessAt == nil {
            return "'지금 동기화'로 CloudKit 연결을 확인하세요."
        }
        return "Mac 암호 없이 iPhone Face ID로 승인·잠금 해제할 수 있습니다."
    }

    private var cloudKitStatusSection: some View {
        Section {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                        .fill(status.tint.opacity(0.14))
                        .frame(minWidth: heroBadgeSize, maxWidth: heroBadgeSize, minHeight: heroBadgeSize, maxHeight: heroBadgeSize)
                    Image(systemName: status.systemImage)
                        .font(DesignTokens.Typography.title.weight(.semibold))
                        .foregroundStyle(status.tint)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(heroTitle)
                            .font(.headline)

                        Text("v\(Self.appVersionDisplay)")
                            .font(DesignTokens.Typography.caption2Mono)
                            .padding(.horizontal, DesignTokens.Spacing.sm)
                            .padding(.vertical, DesignTokens.Spacing.xs)
                            .background(DesignTokens.Colors.surface, in: Capsule())
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }
                    Text(heroDetail)
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 6) {
                    Button {
                        model.syncNow()
                    } label: {
                        if model.core.sync.phase == .syncing {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text("동기화 중…")
                            }
                        } else {
                            Label("지금 동기화", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.core.sync.phase == .syncing || !status.autoSyncEnabled)

                    HStack(spacing: 6) {
                        Button("대기 요청 확인") {
                            model.refreshRemoteRelayRequests()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!status.autoSyncEnabled)

                        Button {
                            showingPairingHelp = true
                        } label: {
                            Image(systemName: "questionmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .accessibilityLabel("연결 도움말")
                    }
                }
            }
            .padding(.vertical, 4)

            LabeledContent("자동 동기화") {
                Label(status.autoSyncEnabled ? "켜짐" : "꺼짐", systemImage: status.autoSyncEnabled ? "checkmark.circle.fill" : "minus.circle")
                    .foregroundStyle(status.autoSyncEnabled ? DesignTokens.Colors.success : DesignTokens.Colors.textSecondary)
            }
            LabeledContent("등록 기기", value: "\(status.deviceCount)대")
            LabeledContent("마지막 CloudKit 성공") {
                if let at = status.lastSuccessAt {
                    Text(at.formatted(date: .abbreviated, time: .shortened))
                } else {
                    Text("미확인").foregroundStyle(DesignTokens.Colors.textSecondary)
                }
            }
            if let failure = status.failureText {
                Label(failure, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(DesignTokens.Colors.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: 2. Trusted devices

    private var trustedDevicesSection: some View {
        Section("등록된 신뢰 기기 (\(model.pairedDevices.count))") {
            if model.pairedDevices.isEmpty {
                Text("등록된 신뢰 기기가 없습니다. iPhone 앱에서 동기화를 실행하세요. CloudKit을 쓸 수 없을 때만 '고급'의 수동 QR 페어링을 사용합니다.")
                    .font(.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            } else {
                ForEach(model.pairedDevices, id: \.deviceID) { dev in
                    HStack(spacing: 10) {
                        Image(systemName: PairedDeviceDisplay.systemImage(forDeviceName: dev.deviceName))
                            .font(.body)
                            .foregroundStyle(DesignTokens.Colors.accent)
                            .frame(minWidth: deviceIconWidth, maxWidth: deviceIconWidth)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(dev.deviceName)
                                .font(.callout.weight(.medium))
                            Text("\(PairedDeviceDisplay.classLabel(forDeviceName: dev.deviceName)) · P-256 신뢰 키 \(dev.deviceID.uuidString.prefix(8))…")
                                .font(.caption2.monospaced())
                                .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        Spacer()
                        Label("등록됨", systemImage: "checkmark.seal.fill")
                            .font(.caption)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                        Button("제거", role: .destructive) {
                            pendingRemoveDevice = dev
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    // MARK: 3. Policy

    private var policySection: some View {
        Section("보안 및 동기화 정책") {
            Toggle("CloudKit Private DB 자동 동기화 및 교차 승인", isOn: model.settingBinding(\.cloudKitSyncEnabled))

            Toggle("iPhone Face ID 원격 승인 및 잠금 해제 허용", isOn: model.settingBinding(\.allowRemoteIOSUnlock))

            Toggle("Apple Watch 고위험(.strict / 1회성 / 셸) 승인 허용", isOn: model.settingBinding(\.allowWatchHighRiskApprovals))

            Toggle("원격 Mac 시스템 암호 대체 입력 허용 (권장: 꺼짐)", isOn: model.settingBinding(\.allowRemoteSystemPasswordFallback))
        }
    }

    // MARK: 4. Capability Leases (Permanent & Active)

    private var leasesSection: some View {
        let permanentCount = model.activeLeases.filter(\.isPermanent).count
        return Section {
            HStack {
                LabeledContent("활성 에이전트 임대") {
                    Text(permanentCount > 0 ? "\(model.activeLeaseCount)건 (영구 \(permanentCount)건)" : "\(model.activeLeaseCount)건")
                        .foregroundStyle(permanentCount > 0 ? DesignTokens.Colors.danger : DesignTokens.Colors.textSecondary)
                }
                Spacer()
                Button("모든 임대 즉시 폐기", role: .destructive) {
                    model.revokeAllLeases()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.activeLeaseCount == 0)
            }

            if model.activeLeases.isEmpty {
                Text("활성화된 에이전트 리스가 없습니다.")
                    .font(.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            } else {
                ForEach(model.activeLeases) { lease in
                    HStack(alignment: .top, spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                if lease.isPermanent {
                                    Label("영구 리스 · 만료 없음 · 무제한", systemImage: "infinity.circle.fill")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(DesignTokens.Colors.danger)
                                } else {
                                    Label("임시 리스 (\(lease.remainingUses ?? 0)회 남음)", systemImage: "clock.badge.checkmark")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                                }
                                Text(lease.id.uuidString.prefix(8))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                            }
                            Text(lease.scopeSummary)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                            HStack(spacing: 8) {
                                if let proc = lease.callerProcess, !proc.isEmpty {
                                    Text("호출: \(proc)")
                                }
                                Text("사용: \(lease.usedCount)회")
                                if let exp = lease.expiresAt {
                                    Text("만료: \(exp.formatted(date: .omitted, time: .shortened))")
                                }
                                if let reason = lease.reason, !reason.isEmpty {
                                    Text("사유: \(reason)")
                                }
                            }
                            .font(.caption2)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        Spacer()
                        Button("폐기", role: .destructive) {
                            model.revokeLease(lease.id)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 2)
                }
            }
        } header: {
            Text("Capability Lease (에이전트 임대)")
        } footer: {
            Text("영구 리스는 RemoteSudo를 재시작해도 유지되며 평문 비밀 값은 저장되지 않습니다. 필요 없을 때 언제든 폐기할 수 있습니다.")
        }
    }

    // MARK: 5. Bridge

    private var bridgeSection: some View {
        Section {
            DisclosureGroup("macOS 키체인 브리지", isExpanded: $showBridgeAndLease) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("login.keychain-db 허용 목록 등록")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(DesignTokens.Colors.textSecondary)

                    HStack(spacing: 8) {
                        TextField("Vault 키 이름", text: $bridgeKeyName)
                            .textFieldStyle(.roundedBorder)
                        TextField("Service / Server", text: $bridgeService)
                            .textFieldStyle(.roundedBorder)
                    }
                    HStack(spacing: 8) {
                        TextField("Account", text: $bridgeAccount)
                            .textFieldStyle(.roundedBorder)
                        Picker("종류", selection: $bridgeClass) {
                            Text("Generic").tag("genp")
                            Text("Internet").tag("inet")
                        }
                        .labelsHidden()
                        .frame(minWidth: pickerWidth, maxWidth: pickerWidth)
                        Button("등록") {
                            model.enrollBridgeItem(
                                vaultKeyName: bridgeKeyName,
                                service: bridgeService,
                                account: bridgeAccount,
                                itemClass: bridgeClass
                            )
                            bridgeKeyName = ""; bridgeService = ""; bridgeAccount = ""
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(bridgeKeyName.isEmpty || bridgeService.isEmpty || bridgeAccount.isEmpty)
                    }

                    Button("키체인 변경 감지 및 E2EE 미러링") {
                        model.syncBridgeDrift()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    ForEach(model.bridgedItems, id: \.id) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.vaultKeyName).font(.callout.monospaced().bold())
                                Text("\(item.service) · \(item.account) (\(item.itemClass))")
                                    .font(.caption2)
                                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                            }
                            Spacer()
                            Button("해제", role: .destructive) {
                                model.removeBridgeItem(item)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    // MARK: 5. Advanced (collapsed): Swiftail, manual QR, Passkey

    private var advancedSection: some View {
        Section {
            DisclosureGroup("고급 · Swiftail P2P · 수동 QR 페어링 · Passkey", isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("같은 Apple 계정의 CloudKit 자동 동기화를 쓸 수 없을 때만 사용하세요.")
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)

                    swiftailRow

                    Divider()

                    manualPairingBlock

                    if !model.passkeys.isEmpty {
                        Divider()
                        Text("등록된 웹 패스키").font(.caption.weight(.semibold)).foregroundStyle(DesignTokens.Colors.textSecondary)
                        ForEach(model.passkeys, id: \.credentialID) { pk in
                            HStack {
                                Text(pk.label).font(.callout)
                                Spacer()
                                Text(pk.rpID).font(.caption2.monospaced()).foregroundStyle(DesignTokens.Colors.textSecondary)
                                Button(role: .destructive) {
                                    pendingDeletePasskey = pk
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel("\(pk.label) 패스키 삭제")
                            }
                        }
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    private var swiftailRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(
                    isSwiftailStopped ? "Swiftail P2P 대기 중" : "Swiftail P2P 실행 중",
                    systemImage: isSwiftailStopped ? "pause.circle" : "checkmark.circle.fill"
                )
                .font(.callout)
                .foregroundStyle(isSwiftailStopped ? DesignTokens.Colors.textSecondary : DesignTokens.Colors.success)
                Spacer()
                Button(isSwiftailStopped ? "Swiftail 시작" : "Swiftail 중지") {
                    model.toggleSwiftail()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let loginURL = model.swiftailSnapshot.loginURL {
                Link("원격 네트워크 로그인 열기", destination: loginURL)
                    .font(.caption)
            }
        }
    }

    private var manualPairingBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    model.generatePairingInvite()
                } label: {
                    Label(
                        model.activePairingInvite == nil ? "수동 QR · 초대 링크 생성" : "초대 다시 만들기",
                        systemImage: "qrcode"
                    )
                }
                .buttonStyle(.bordered)

                if model.pairingLinkPreview != nil {
                    Button {
                        model.copyPairingLink()
                    } label: {
                        Label(
                            model.didCopyPairingLink ? "복사됨" : "초대 링크 복사",
                            systemImage: model.didCopyPairingLink ? "checkmark" : "doc.on.doc"
                        )
                    }
                    .buttonStyle(.bordered)
                }
            }

            if let qr = model.pairingQRImage, let sas = model.pairingSASCode, let invite = model.activePairingInvite {
                HStack(alignment: .top, spacing: 16) {
                    Image(decorative: qr, scale: 1.0)
                        .interpolation(.none)
                        .resizable()
                        .aspectRatio(1, contentMode: .fit)
                        .frame(minWidth: qrSize, maxWidth: qrSize, minHeight: qrSize, maxHeight: qrSize)
                        .padding(DesignTokens.Spacing.rowGap)
                        // QR codes need a light quiet zone regardless of appearance.
                        .background(Color.white, in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card))
                    VStack(alignment: .leading, spacing: 8) {
                        Text("이 Mac의 초대 상태").font(.caption).foregroundStyle(DesignTokens.Colors.textSecondary)
                        Text(sas).font(.title3.monospaced().bold()).textSelection(.enabled)
                        Text("대상 Mac: \(invite.hostDisplayName)").font(.caption2).foregroundStyle(DesignTokens.Colors.textSecondary)

                        if let pending = model.pendingManualPeer {
                            manualPeerConfirmation(pending)
                        } else {
                            if model.isAwaitingPairingKey {
                                HStack(spacing: 6) {
                                    ProgressView().controlSize(.small)
                                    Text("iPhone에서 스캔하면 공개 키가 자동으로 전달되고 여기에 확인 코드가 나타납니다.")
                                        .font(.caption)
                                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            DisclosureGroup("자동 전달이 안 될 때 · 공개 키 직접 입력") {
                                manualPeerEntry
                            }
                            .font(.caption)
                        }
                    }
                }
            }
        }
    }

    private var manualPeerEntry: some View {
        VStack(alignment: .leading, spacing: 6) {
            // Inside a grouped `Form`, a titled TextField renders its title as a wrapping row label.
            TextField("기기 이름", text: $peerDeviceName, prompt: Text("기기 이름"))
                .labelsHidden()
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: peerNameWidth)
            HStack(spacing: 8) {
                TextField("상대 기기 공개키", text: $peerPublicKeyB64, prompt: Text("상대 기기 P-256 공개키 (Base64)"))
                    .labelsHidden()
                    .textFieldStyle(.roundedBorder)
                Button("코드 확인") {
                    model.stageManualPeer(deviceName: peerDeviceName, rawPublicKey: peerPublicKeyB64)
                }
                .disabled(peerPublicKeyB64.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            Text("iPhone 설정 › 기기 및 알림 정보 › 공개 키 복사로 얻은 값을 붙여넣으세요. 코드가 먼저 표시되고, 상대 기기 화면의 코드와 같을 때만 등록하세요.")
                .font(.caption2)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        }
    }

    /// The peer is *not* stored until the user confirms that both screens show the same code.
    private func manualPeerConfirmation(_ pending: PendingManualPeer) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("\(pending.deviceName) · \(pending.classLabel)", systemImage: PairedDeviceDisplay.systemImage(forDeviceName: pending.deviceName))
                .font(.callout.weight(.semibold))
            Text("상대 기기에 표시된 6자리 코드와 비교하세요")
                .font(.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Text(pending.formattedSASCode)
                .font(DesignTokens.Typography.title.monospaced().bold())
                .monospacedDigit()
                .textSelection(.enabled)
                .accessibilityLabel("확인 코드 \(pending.formattedSASCode.replacingOccurrences(of: " ", with: ", "))")
            HStack(spacing: 8) {
                Button {
                    model.confirmManualPeer()
                    peerPublicKeyB64 = ""
                } label: {
                    Label("코드 일치 · 기기 등록", systemImage: "checkmark.shield.fill")
                }
                .buttonStyle(.borderedProminent)

                Button("취소") {
                    model.cancelManualPeer()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
            }
            Text("코드가 다르면 취소하세요. 다른 기기가 가로채고 있을 수 있습니다.")
                .font(.caption2)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        }
        .padding(10)
        .background(DesignTokens.Colors.surfaceElevated, in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card))
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
    }
}
