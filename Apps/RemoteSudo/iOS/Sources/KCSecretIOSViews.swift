import KcSecretAppCore
import KcSecretCrypto
import KcSecretDesign
import KcSecretDomain
import KcSecretProtocol
import SwiftUI

private extension StatusKind {
    var systemImage: String {
        switch self {
        case .info: "info.circle.fill"
        case .success: "checkmark.circle.fill"
        case .error: "exclamationmark.triangle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .info: DesignTokens.Colors.accent
        case .success: DesignTokens.Colors.success
        case .error: DesignTokens.Colors.danger
        }
    }
}

struct StatusBannerView: View {
    let kind: StatusKind
    let text: String
    var onDismiss: (@MainActor () -> Void)?

    init(_ message: StatusMessage, onDismiss: (@MainActor () -> Void)? = nil) {
        self.init(kind: message.kind, text: message.text, onDismiss: onDismiss)
    }

    init(kind: StatusKind, text: String, onDismiss: (@MainActor () -> Void)? = nil) {
        self.kind = kind
        self.text = text
        self.onDismiss = onDismiss
    }

    var body: some View {
        // Centered so a one-line message lines up with the 44 pt close button instead of hugging the top.
        HStack(alignment: .center, spacing: DesignTokens.Spacing.rowGap) {
            Label {
                Text(text)
                    .foregroundStyle(DesignTokens.Colors.textPrimary)
            } icon: {
                Image(systemName: kind.systemImage)
                    .foregroundStyle(kind.tint)
            }
            .font(DesignTokens.Typography.footnote)
            .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: DesignTokens.Spacing.xs)

            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .accessibilityLabel("알림 닫기")
            }
        }
        .padding(.leading, DesignTokens.Spacing.md)
        .padding(.vertical, onDismiss == nil ? DesignTokens.Spacing.md : DesignTokens.Spacing.xs)
        .padding(.trailing, onDismiss == nil ? DesignTokens.Spacing.md : DesignTokens.Spacing.xs)
        .background(
            DesignTokens.Colors.surfaceElevated,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(kind.tint, lineWidth: IOSLayout.cardBorderWidth)
        )
        .designMotion(trigger: text)
    }
}

/// Locked state: biometric unlock gate in front of every tab.
struct LockScreenView: View {
    let model: KCSecretIOSAppModel
    @ScaledMetric(relativeTo: .largeTitle) private var brandIconSize: CGFloat = 96

    var body: some View {
        let unlocking = model.core.vault.lockState == .unlocking
        VStack(spacing: DesignTokens.Spacing.lg) {
            Spacer()

            Image("BrandIcon")
                .resizable()
                .aspectRatio(1, contentMode: .fit)
                .frame(width: brandIconSize)
                .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.sheet, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: DesignTokens.Radius.sheet, style: .continuous)
                        .strokeBorder(DesignTokens.Colors.border, lineWidth: IOSLayout.cardBorderWidth)
                )
                .accessibilityHidden(true)

            RemoteSudoStatusPill(
                model.pendingApprovalPromptFromPush ? "승인 요청 대기" : "잠김",
                systemImage: model.pendingApprovalPromptFromPush ? "bell.badge.fill" : "lock.fill",
                tone: model.pendingApprovalPromptFromPush ? .warning : .neutral
            )

            Text(model.pendingApprovalPromptFromPush ? "승인 요청 도착" : "RemoteSudo")
                .font(DesignTokens.Typography.display.bold())
                .foregroundStyle(DesignTokens.Colors.textPrimary)
            Text("Face ID 또는 기기 암호로 보관함 잠금을 해제하세요.")
                .font(DesignTokens.Typography.subheadline)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .multilineTextAlignment(.center)

            if let error = model.unlockError {
                StatusBannerView(kind: .error, text: error)
            }

            Button {
                Task { await model.unlock() }
            } label: {
                if unlocking {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("인증 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    RemoteSudoActionLabel(model.unlockError == nil ? "잠금 해제" : "다시 시도", systemImage: "faceid")
                }
            }
            .remoteSudoPrimaryAction()
            .controlSize(.large)
            .disabled(unlocking)
            .frame(maxWidth: IOSLayout.popoverWidth)

            Spacer()

            Text("v\(model.appVersionDisplay)")
                .font(DesignTokens.Typography.caption2Mono)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        }
        .padding(DesignTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .remoteSudoCanvas()
        .task { await model.unlock() }
    }
}

private extension VaultItemKind {
    var iosTitle: String { self == .personal ? "중요 정보" : title }
}

private extension SecretRecordMetadata {
    var deleteConfirmation: String {
        let identifiers = [envKey, domain].compactMap { $0 }.filter { !$0.isEmpty }
        return identifiers.isEmpty ? title : "\(title) (\(identifiers.joined(separator: " · ")))"
    }
}

private extension Binding where Value == String? {
    var text: Binding<String> {
        Binding<String>(get: { wrappedValue ?? "" }, set: { wrappedValue = $0.isEmpty ? nil : $0 })
    }
}

struct IOSVaultView: View {
    let model: KCSecretIOSAppModel
    @State private var sheet: VaultSheet?
    @State private var pendingDeleteRecord: SecretRecordMetadata?

    private enum VaultSheet: Identifiable {
        case create(VaultItemKind)
        case detail(SecretRecordMetadata)

        var id: String {
            switch self {
            case .create(let kind): kind.rawValue
            case .detail(let record): record.id.uuidString
            }
        }
    }

    private let creationKinds: [VaultItemKind] = [.apiKey, .webLogin, .personal]
    private var vault: VaultSession { model.core.vault }

    private var tags: [String] { Array(Set(vault.records.flatMap(\.tags))).sorted() }

    var body: some View {
        NavigationStack {
            Group {
                switch vault.loadState {
                case .idle:
                    ProgressView("보관함 불러오는 중")
                case .failed(let reason):
                    ContentUnavailableView {
                        Label("보관함을 읽지 못했습니다", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(reason)
                    } actions: {
                        Button("다시 시도") { vault.reload() }.buttonStyle(.borderedProminent)
                    }
                case .loaded where vault.records.isEmpty:
                    emptyVault
                case .loaded:
                    vaultList
                }
            }
            .safeAreaInset(edge: .top) {
                if let status = model.core.status.current {
                    StatusBannerView(status, onDismiss: model.core.status.dismiss)
                        .padding(.horizontal)
                }
            }
            .navigationTitle("보관함")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(action: model.lock) { Label("잠금", systemImage: "lock.fill") }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    if model.core.sync.phase == .syncing { ProgressView() }
                    Menu {
                        ForEach(creationKinds, id: \.rawValue) { kind in createButton(kind) }
                    } label: {
                        Label("새 항목", systemImage: "plus")
                    }
                }
            }
            .sheet(item: $sheet) { destination in
                switch destination {
                case .create(.webLogin): WebCredentialRegistrationSheet(model: model)
                case .create(let kind): NewSecretSheet(model: model, kind: kind)
                case .detail(let record): SecretDetailView(model: model, record: record)
                }
            }
            .alert(
                "항목을 삭제할까요?",
                isPresented: Binding(
                    get: { pendingDeleteRecord != nil },
                    set: { if !$0 { pendingDeleteRecord = nil } }
                ),
                presenting: pendingDeleteRecord
            ) { record in
                Button("영구 삭제", role: .destructive) { delete(record) }
                Button("취소", role: .cancel) {}
            } message: { record in
                Text("‘\(record.deleteConfirmation)’ 항목을 영구 삭제합니다.")
            }
        }
    }

    private var emptyVault: some View {
        ContentUnavailableView {
            Label("저장된 항목이 없습니다", systemImage: "key")
        } actions: {
            VStack {
                ForEach(creationKinds, id: \.rawValue) { kind in createButton(kind) }
            }
            .buttonStyle(.bordered)
        }
    }

    private func createButton(_ kind: VaultItemKind) -> some View {
        Button {
            sheet = .create(kind)
        } label: {
            Label("\(kind.iosTitle) 추가", systemImage: kind.systemImage)
        }
    }

    private var vaultList: some View {
        List {
            if !tags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack {
                        tagButton("전체", selected: vault.query.tag == nil) { vault.query.tag = nil }
                        ForEach(tags, id: \.self) { tag in
                            let selected = vault.query.tag == tag
                            tagButton(tag, selected: selected) { vault.query.tag = selected ? nil : tag }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
            if vault.visibleRecords.isEmpty {
                ContentUnavailableView {
                    Label("검색 결과가 없습니다", systemImage: "magnifyingglass")
                } actions: {
                    Button("필터 초기화") { vault.query = VaultRecordQuery() }
                }
            }
            ForEach(vault.visibleRecords, id: \.id) { record in
                HStack(spacing: 12) {
                    Button {
                        sheet = .detail(record)
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(record.title).font(DesignTokens.Typography.headline).foregroundStyle(DesignTokens.Colors.textPrimary)
                            if let key = record.envKey, !key.isEmpty, key != record.title {
                                Text(key).font(DesignTokens.Typography.captionMono).foregroundStyle(DesignTokens.Colors.textSecondary)
                            }
                            if let domain = record.domain, !domain.isEmpty {
                                Label(domain, systemImage: "globe").font(DesignTokens.Typography.caption).foregroundStyle(DesignTokens.Colors.textSecondary)
                            }
                            Text(record.maskedPreview).font(DesignTokens.Typography.captionMono).foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    Button {
                        Task { await copy(record) }
                    } label: {
                        Image(systemName: "doc.on.doc").frame(minWidth: 44, minHeight: 44)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("\(record.title) 값 복사")
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button(role: .destructive) { pendingDeleteRecord = record } label: {
                        Label("삭제", systemImage: "trash")
                    }
                }
            }
        }
        .searchable(
            text: Binding(get: { vault.query.text }, set: { vault.query.text = $0 }),
            prompt: "이름, 도메인, 키 또는 태그 검색"
        )
        .refreshable {
            vault.reload()
            await model.sync(.userInitiated)
        }
    }

    private func tagButton(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            if selected { Label(title, systemImage: "checkmark") } else { Text(title) }
        }
        .font(DesignTokens.Typography.caption)
        .buttonStyle(.bordered)
    }

    private func copy(_ record: SecretRecordMetadata) async {
        guard vault.isUnlocked else { return }
        do {
            try await vault.copy(id: record.id)
            model.core.status.post(.success, "값을 복사했습니다. 30초 후 자동 삭제됩니다.")
        } catch is CancellationError {
            return
        } catch {
            model.core.status.post(.error, "값을 복사하지 못했습니다. \(error.localizedDescription)")
        }
    }

    private func delete(_ record: SecretRecordMetadata) {
        do {
            guard try vault.delete(id: record.id) else { throw VaultSessionError.recordUnavailable }
            model.core.status.post(.info, "항목을 삭제했습니다.")
        } catch {
            model.core.status.post(.error, "항목을 삭제하지 못했습니다. \(error.localizedDescription)")
        }
    }
}

struct SecretDetailView: View {
    let model: KCSecretIOSAppModel
    let record: SecretRecordMetadata
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var draft: SecretDraft
    @State private var edit = false
    @State private var expiryChoice: ExpiryChoice = .keep
    @State private var ttlMinutes = ""
    @State private var revealedValue: String?
    @State private var valueTask: Task<Void, Never>?
    @State private var inlineError: String?
    @State private var copied = false
    @State private var confirmingDelete = false

    private enum ExpiryChoice: Hashable {
        case keep
        case ttl
        case clear
    }

    init(model: KCSecretIOSAppModel, record: SecretRecordMetadata) {
        self.model = model
        self.record = record
        _draft = State(initialValue: SecretDraft(record: record))
    }

    private var vault: VaultSession { model.core.vault }
    private var currentRecord: SecretRecordMetadata? { vault.records.first { $0.id == record.id } }
    private var displayedRecord: SecretRecordMetadata { currentRecord ?? record }

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError { StatusBannerView(kind: .error, text: inlineError) }
                if edit {
                    editSections
                } else {
                    detailSections
                }
            }
            .navigationTitle(edit ? "항목 편집" : displayedRecord.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(edit ? "취소" : "닫기") {
                        if edit {
                            draft = SecretDraft(record: displayedRecord)
                            inlineError = nil
                            edit = false
                        } else {
                            dismiss()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if edit {
                        Button("저장", action: save).disabled(currentRecord == nil)
                    } else if let currentRecord {
                        Button("편집") {
                            hideValue()
                            draft = SecretDraft(record: currentRecord)
                            expiryChoice = .keep
                            ttlMinutes = ""
                            edit = true
                        }
                        .disabled(valueTask != nil)
                    }
                }
            }
            .alert("항목을 삭제할까요?", isPresented: $confirmingDelete) {
                Button("영구 삭제", role: .destructive, action: delete)
                Button("취소", role: .cancel) {}
            } message: {
                Text("‘\(displayedRecord.deleteConfirmation)’ 항목을 영구 삭제합니다.")
            }
            .onDisappear { hideValue() }
            .onChange(of: scenePhase) { _, phase in
                if phase == .background { hideValue() }
            }
        }
    }

    @ViewBuilder
    private var detailSections: some View {
        Section("값") {
            if let revealedValue {
                Text(revealedValue)
                    .font(DesignTokens.Typography.metricMono)
                    .privacySensitive()
                Button { hideValue() } label: { Label("값 숨기기", systemImage: "eye.slash") }
            } else if currentRecord != nil {
                Button { accessValue(reveal: true) } label: { Label("값 보기", systemImage: "eye") }
                    .disabled(valueTask != nil)
            }
            if currentRecord != nil {
                Button {
                    accessValue(reveal: false)
                } label: {
                    Label("값 복사 (30초 자동 삭제)", systemImage: "doc.on.doc")
                }
                .disabled(valueTask != nil)
            } else if revealedValue == nil {
                Text("이 항목의 값을 더 이상 사용할 수 없습니다.")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
            if valueTask != nil { ProgressView("값 확인 중") }
            if copied { Label("값을 복사했습니다.", systemImage: "checkmark.circle") }
        }

        Section("기본 정보") {
            LabeledContent("종류", value: VaultItemKind.infer(from: displayedRecord).iosTitle)
            if let key = displayedRecord.envKey { LabeledContent("키 이름", value: key) }
            if let domain = displayedRecord.domain { LabeledContent("웹사이트", value: domain) }
            if let username = displayedRecord.username { LabeledContent("아이디 / 이메일", value: username) }
            if !displayedRecord.tags.isEmpty {
                LabeledContent("태그", value: displayedRecord.tags.joined(separator: ", "))
            }
            if let notes = displayedRecord.notes { LabeledContent("메모", value: notes) }
        }

        Section("보안 정책") {
            LabeledContent(
                "승인 정책",
                value: displayedRecord.policy.effectiveAuthLevel == .strict ? "엄격 · 매번 본인 인증" : "기본"
            )
            if displayedRecord.policy.oneTime { LabeledContent("일회용", value: "첫 사용 후 삭제") }
            LabeledContent("만료 시각", value: expirationDescription)
        }

        if currentRecord != nil {
            Section("1회 공유 봉투") {
                Label("암호화된 값을 보낼 공유 호스트 또는 릴레이 연결이 필요합니다.", systemImage: "envelope")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }

            Section {
                Button("이 항목 삭제", role: .destructive) { confirmingDelete = true }
                    .disabled(valueTask != nil)
            }
        }
    }

    @ViewBuilder
    private var editSections: some View {
        Section("기본 정보") {
            TextField("표시 이름", text: $draft.title)
            TextField("환경 변수 키", text: $draft.envKey.text)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
            SecureField("새 값 (변경 시에만 입력)", text: $draft.secret.text)
                .textContentType(.password)
        }

        Section("웹사이트 연결") {
            TextField("웹사이트 주소", text: $draft.domain.text)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            TextField("아이디 / 이메일", text: $draft.username.text).textContentType(.username)
        }

        Section("만료") {
            LabeledContent("현재 만료 시각", value: expirationDescription)
            Picker("변경", selection: $expiryChoice) {
                Text("기존 값 유지").tag(ExpiryChoice.keep)
                Text("유효 시간 설정").tag(ExpiryChoice.ttl)
                Text("만료 제거").tag(ExpiryChoice.clear)
            }
            if expiryChoice == .ttl {
                TextField("저장 후 유효 시간 (분)", text: $ttlMinutes).keyboardType(.numberPad)
            }
        }

        Section("정책 및 메모") {
            Picker("승인 정책", selection: Binding(
                get: { draft.authLevel ?? displayedRecord.policy.authLevel },
                set: { draft.authLevel = $0 }
            )) {
                Text("기본").tag(SecretAuthLevel.standard)
                Text("엄격 · 매번 본인 인증").tag(SecretAuthLevel.strict)
            }
            Toggle("일회용 (첫 사용 후 삭제)", isOn: Binding(
                get: { draft.oneTime ?? displayedRecord.policy.oneTime },
                set: { draft.oneTime = $0 }
            ))
            TextField("태그 (쉼표로 구분)", text: $draft.tags)
            TextField("메모", text: $draft.notes.text)
        }
    }

    private var expirationDescription: String {
        displayedRecord.policy.expiresAt?.formatted(date: .abbreviated, time: .standard) ?? "만료 없음"
    }

    private func save() {
        draft.expiryMode = switch expiryChoice {
        case .keep: .keepExisting
        case .ttl: .setTTLMinutes(Int(ttlMinutes) ?? 0)
        case .clear: .clear
        }
        do {
            try vault.save(draft, preservingID: record.id)
            dismiss()
        } catch {
            inlineError = "저장하지 못했습니다. \(error.localizedDescription)"
        }
    }

    private func accessValue(reveal: Bool) {
        guard vault.isUnlocked, valueTask == nil else { return }
        inlineError = nil
        copied = false
        valueTask = Task {
            defer { valueTask = nil }
            do {
                if reveal {
                    let value = try await vault.reveal(id: record.id)
                    try Task.checkCancellation()
                    revealedValue = value
                } else {
                    try await vault.copy(id: record.id)
                    copied = true
                }
            } catch is CancellationError {
                return
            } catch {
                let action = reveal ? "값을 표시하지" : "값을 복사하지"
                inlineError = "\(action) 못했습니다. \(error.localizedDescription)"
            }
        }
    }

    private func hideValue() {
        valueTask?.cancel()
        revealedValue = nil
    }

    private func delete() {
        do {
            guard try vault.delete(id: record.id) else { throw VaultSessionError.recordUnavailable }
            model.core.status.post(.info, "항목을 삭제했습니다.")
            dismiss()
        } catch {
            inlineError = "항목을 삭제하지 못했습니다. \(error.localizedDescription)"
        }
    }
}

private struct NewSecretSheet: View {
    let model: KCSecretIOSAppModel
    let kind: VaultItemKind
    @Environment(\.dismiss) private var dismiss
    @State private var draft = SecretDraft()
    @State private var inlineError: String?

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError { StatusBannerView(kind: .error, text: inlineError) }
                Section(kind.iosTitle) {
                    TextField("표시 이름", text: $draft.title)
                    if kind == .apiKey {
                        TextField("환경 변수 키 (예: OPENAI_API_KEY)", text: $draft.envKey.text)
                            .textInputAutocapitalization(.characters)
                            .autocorrectionDisabled()
                    }
                    SecureField("값", text: $draft.secret.text).textContentType(.password)
                }
                Section {
                    DisclosureGroup("고급 설정") {
                        TextField("웹사이트 주소", text: $draft.domain.text)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("아이디 / 이메일", text: $draft.username.text).textContentType(.username)
                        TextField("태그 (쉼표로 구분)", text: $draft.tags)
                        TextField("메모", text: $draft.notes.text)
                        Picker("승인 정책", selection: Binding(
                            get: { draft.authLevel ?? .standard },
                            set: { draft.authLevel = $0 }
                        )) {
                            Text("기본").tag(SecretAuthLevel.standard)
                            Text("엄격 · 매번 본인 인증").tag(SecretAuthLevel.strict)
                        }
                        Toggle("일회용 (첫 사용 후 삭제)", isOn: Binding(
                            get: { draft.oneTime ?? false },
                            set: { draft.oneTime = $0 }
                        ))
                    }
                }
            }
            .navigationTitle("\(kind.iosTitle) 추가")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("취소") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("저장", action: save).disabled(draft.secret == nil)
                }
            }
        }
    }

    private func save() {
        draft.kind = kind
        do {
            try model.core.vault.save(draft)
            model.core.status.post(.success, "항목을 저장했습니다.")
            dismiss()
        } catch {
            inlineError = "저장하지 못했습니다. \(error.localizedDescription)"
        }
    }
}

struct WebCredentialRegistrationSheet: View {
    let model: KCSecretIOSAppModel
    @Environment(\.dismiss) private var dismiss

    private enum Field: Hashable {
        case domain
        case username
        case password
    }

    @FocusState private var focusedField: Field?
    @State private var domainInput: String = ""
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var keyName: String = ""
    @State private var didManuallyEditKeyName: Bool = false
    @State private var title: String = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var showAdvanced: Bool = false
    @State private var inlineError: String?

    private var normalizedDomainPreview: String? {
        let trimmed = domainInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return WebDomainPolicy.normalizeDomain(trimmed, extractFromURL: true)
    }

    var body: some View {
        NavigationStack {
            Form {
                if let inlineError {
                    Section {
                        StatusBannerView(kind: .error, text: inlineError) {
                            self.inlineError = nil
                        }
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("웹사이트 주소 (예: news.hada.io)", text: $domainInput)
                            .textContentType(.URL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.next)
                            .focused($focusedField, equals: .domain)
                            .onSubmit { focusedField = .username }
                            .onChange(of: domainInput) { _, newValue in
                                inlineError = nil
                                if !didManuallyEditKeyName {
                                    keyName = WebDomainPolicy.suggestedPasswordKeyName(for: newValue)
                                }
                            }

                        if let normalized = normalizedDomainPreview {
                            Label(normalized, systemImage: "checkmark.circle.fill")
                                .font(DesignTokens.Typography.caption)
                                .foregroundStyle(DesignTokens.Colors.success)
                        }
                    }

                    TextField("아이디 / 이메일", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .username)
                        .onSubmit { focusedField = .password }

                    SecureField("비밀번호", text: $password)
                        .textContentType(.password)
                        .submitLabel(.done)
                        .focused($focusedField, equals: .password)
                        .onSubmit { submit() }
                } header: {
                    Text("웹 로그인 정보")
                } footer: {
                    Text("키보드 위 🔑 '암호'를 눌러 iCloud 암호에서 불러오세요.")
                }

                Section {
                    DisclosureGroup("고급 설정 (자동 입력됨)", isExpanded: $showAdvanced) {
                        TextField("Vault 키 이름 (예: GEEKNEWS_PASSWORD)", text: Binding(
                            get: { keyName },
                            set: { newValue in
                                keyName = newValue
                                didManuallyEditKeyName = !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            }
                        ))
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()

                        TextField("표시 이름 (선택)", text: $title)

                        Picker("승인 정책", selection: $authLevel) {
                            Text("기본").tag(SecretAuthLevel.standard)
                            Text("엄격 · 매번 본인 인증").tag(SecretAuthLevel.strict)
                        }
                    }
                }
            }
            .navigationTitle("웹 로그인 추가")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                focusedField = .domain
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("취소") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("저장") {
                        submit()
                    }
                    .disabled(domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty)
                }
            }
        }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        guard let domain = normalizedDomainPreview else {
            inlineError = "올바른 웹사이트 주소를 입력하세요."
            return
        }
        let key = keyName.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedKey = key.isEmpty ? WebDomainPolicy.suggestedPasswordKeyName(for: domain) : key
        guard KeyNameValidator.isValid(resolvedKey) else {
            inlineError = "키 이름에는 영문, 숫자, 밑줄만 사용할 수 있습니다."
            return
        }
        let name = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let draft = SecretDraft(
            title: name.isEmpty ? "\(domain) 로그인" : name,
            envKey: resolvedKey,
            secret: password,
            domain: domain,
            username: username,
            tags: "web, \(domain)",
            kind: .webLogin,
            authLevel: authLevel
        )
        do {
            try model.core.vault.save(draft)
            model.core.status.post(.success, "웹 로그인을 저장했습니다.")
            dismiss()
        } catch {
            inlineError = "저장하지 못했습니다. \(error.localizedDescription)"
        }
    }
}

struct ApprovalInboxView: View {
    let model: KCSecretIOSAppModel
    @State private var proxyAuthReason = ""

    var body: some View {
        NavigationStack {
            List {
                if let status = model.core.status.current {
                    StatusBannerView(status, onDismiss: model.core.status.dismiss)
                }

                if !model.cloudKitSyncEnabled {
                    Section {
                        Label("iCloud 자동 동기화 꺼짐", systemImage: "icloud.slash")
                        Button("내 Mac에서 동기화 켜기") { model.selectedTab = .macs }
                    }
                }

                proxyAuthSection

                Section {
                    if model.core.inbox.items.isEmpty {
                        if let error = model.core.inbox.lastRefreshError {
                            ContentUnavailableView {
                                Label("승인 요청을 불러오지 못했습니다", systemImage: "exclamationmark.icloud")
                            } description: {
                                Text(error)
                            } actions: {
                                Button("다시 시도") {
                                    Task { _ = await model.refreshApprovals(manual: true) }
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.core.inbox.isRefreshing)
                            }
                        } else if model.core.inbox.lastRefreshedAt == nil && model.core.inbox.isRefreshing {
                            ProgressView("승인 요청을 불러오는 중")
                        } else if model.cloudKitSyncEnabled {
                            ContentUnavailableView {
                                Label("대기 중인 승인 요청이 없습니다", systemImage: "checkmark.shield")
                            } description: {
                                if let checkedAt = model.core.inbox.lastRefreshedAt {
                                    Text("이미 처리되었거나 만료된 요청은 자동으로 정리됩니다.\n마지막 확인: \(checkedAt.formatted(date: .omitted, time: .standard))")
                                } else {
                                    Text("Mac이나 다른 기기에서 승인을 요청하면 여기에 표시됩니다.")
                                }
                            } actions: {
                                Button("지금 다시 확인") {
                                    Task { _ = await model.refreshApprovals(manual: true) }
                                }
                                .buttonStyle(.bordered)
                                .disabled(model.core.inbox.isRefreshing)
                            }
                        }
                    } else {
                        ForEach(model.core.inbox.items) { item in
                            IncomingApprovalCard(
                                item: item,
                                blockReason: item.presentation.blockReason(
                                    deviceClass: model.approvalDeviceClass, settings: model.core.settings
                                )
                            ) { action, value in
                                await model.respond(to: item, action: action, secret: value)
                            }
                        }
                    }
                } header: {
                    HStack(spacing: 6) {
                        Text("대기 요청")
                        if model.core.inbox.isRefreshing, model.core.inbox.lastRefreshedAt != nil {
                            ProgressView().controlSize(.mini)
                        }
                    }
                }
            }
            .navigationTitle("승인")
            .task {
                while !Task.isCancelled {
                    await model.refreshApprovals()
                    do { try await Task.sleep(for: .seconds(5)) } catch { return }
                }
            }
            .refreshable { _ = await model.refreshApprovals(manual: true) }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        Task { await model.refreshApprovals(manual: true) }
                    } label: {
                        Label("대기 요청 확인", systemImage: "arrow.clockwise")
                    }
                    .disabled(!model.cloudKitSyncEnabled || model.core.inbox.isRefreshing)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: model.lock) { Label("잠금", systemImage: "lock.fill") }
                }
            }
        }
    }

    private var proxyAuthSection: some View {
        Section("다른 기기에 대리 인증 요청") {
            switch model.core.proxyAuth.state {
            case .waiting:
                ProgressView("다른 기기의 응답을 기다리는 중")
                Button("요청 취소", role: .cancel, action: model.core.proxyAuth.cancel)
            default:
                TextField("사유 (선택)", text: $proxyAuthReason)
                    .disabled(!model.cloudKitSyncEnabled)
                Button {
                    Task { await model.requestProxyAuthFromOtherDevice(reason: proxyAuthReason) }
                } label: {
                    Label("대리 인증 요청", systemImage: "person.badge.key")
                }
                .disabled(!model.cloudKitSyncEnabled)
                proxyAuthResult
            }
        }
    }

    @ViewBuilder
    private var proxyAuthResult: some View {
        switch model.core.proxyAuth.state {
        case .approved(let name): Label("\(name)에서 승인했습니다.", systemImage: "checkmark.shield")
        case .denied(let reason): Label(reason, systemImage: "hand.raised")
        case .timedOut: Label("대리 인증 요청 시간이 지났습니다.", systemImage: "clock")
        case .failed(let reason): Label(reason, systemImage: "exclamationmark.circle")
        case .idle, .waiting: EmptyView()
        }
    }
}

private struct IncomingApprovalCard: View {
    let item: InboxItem
    let blockReason: String?
    let onRespond: @MainActor (RemoteApprovalAction, String?) async -> Bool
    @State private var secretInput = ""
    @State private var expired = false

    private var presentation: ApprovalPresentation { item.presentation }
    private var request: ApprovalRequest { item.envelope.request }
    private var isBusy: Bool { item.submissionState == .submitting || item.submissionState == .waitingRelay }

    var body: some View {
        Group {
            if !expired {
                VStack(alignment: .leading, spacing: 8) {
                    Label(presentation.actionTitle, systemImage: presentation.systemImage)
                        .font(DesignTokens.Typography.headline)
                        .foregroundStyle(request.isPermanentLease ? .red : .primary)
                    if !presentation.targetSummary.isEmpty {
                        Text(presentation.targetSummary).font(DesignTokens.Typography.subheadline)
                    }
                    if let reason = request.reason, !reason.isEmpty, reason != request.commandSummary {
                        Text(reason)
                            .font(DesignTokens.Typography.caption)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }
                    LabeledContent("요청 기기", value: presentation.requesterLabel)
                        .font(DesignTokens.Typography.caption)
                    if let caller = request.callerProcess {
                        LabeledContent("요청 앱", value: caller).font(DesignTokens.Typography.caption)
                    }
                    if let directory = request.workingDirectory {
                        LabeledContent("작업 경로", value: directory).font(DesignTokens.Typography.caption)
                    }
                    if let blockReason {
                        Label(blockReason, systemImage: "lock").font(DesignTokens.Typography.footnote)
                    }
                    switch item.submissionState {
                    case .idle: EmptyView()
                    case .submitting: ProgressView("응답 처리 중")
                    case .waitingRelay: Label("릴레이 응답 대기 중", systemImage: "clock")
                    case .failed(let reason): StatusBannerView(kind: .error, text: reason)
                    }
                    actions.disabled(isBusy)
                }
                .padding(.vertical, 4)
            }
        }
        .onChange(of: item.envelope) { _, _ in
            secretInput = ""
            expired = false
        }
        .onDisappear {
            secretInput = ""
        }
        .task(id: item.envelope) {
            do {
                while request.expiresAt > Date() {
                    try await Task.sleep(for: .seconds(max(0, request.expiresAt.timeIntervalSinceNow)))
                }
                try Task.checkCancellation()
                secretInput = ""
                expired = true
            } catch {}
        }
    }

    @ViewBuilder
    private var actions: some View {
        if request.requiresEphemeralSecretInput {
            SecureField(
                request.actionKind == .hostGate
                    ? "Mac 관리자 암호 (E2EE 1회 전달 · 저장 안 됨)"
                    : "암호화해 전달할 값",
                text: $secretInput
            )
                .textContentType(.password)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textFieldStyle(.roundedBorder)
                .disabled(blockReason != nil)
            Button {
                submit(.submitSecret, value: secretInput)
            } label: {
                Label(
                    request.actionKind == .hostGate ? "인증 후 관리자 암호 1회 전달" : "인증 후 암호화 전송",
                    systemImage: "lock.shield"
                )
            }
            .buttonStyle(.borderedProminent)
            .disabled(secretInput.isEmpty || blockReason != nil)
            if !secretInput.isEmpty {
                Button("입력 취소", role: .cancel) { secretInput = "" }.buttonStyle(.bordered)
            }
        } else {
            Button {
                submit(.approve)
            } label: {
                Label(request.actionKind == .unlockMacVault ? "인증 후 잠금 해제" : "인증 후 승인", systemImage: "faceid")
            }
            .buttonStyle(.borderedProminent)
            .disabled(blockReason != nil)

            if presentation.allowsSessionApproval {
                Button("5분간 허용") { submit(.approveForSession) }
                    .buttonStyle(.bordered)
                    .disabled(blockReason != nil)
            }
        }
        Button("거절", role: .destructive) { submit(.deny) }.buttonStyle(.bordered)
    }

    private func submit(_ action: RemoteApprovalAction, value: String? = nil) {
        Task {
            if await onRespond(action, value) { secretInput = "" }
        }
    }
}

/// Device, iCloud, Apple Watch, and notification settings (opened from `내 Mac` › 설정).
struct IOSDeviceSettingsView: View {
    @Bindable var model: KCSecretIOSAppModel
    @Environment(\.dismiss) private var dismiss
    @State private var showingHelp = false
    @State private var confirmingDisconnect = false
    @State private var pendingDeviceRemoval: DeviceKeyDescriptor?

    var body: some View {
        NavigationStack {
            Form {
                cloudKitSection

                if let status = model.core.status.current {
                    StatusBannerView(status, onDismiss: model.core.status.dismiss)
                }

                registeredDevicesSection

                if let name = model.pairedMacName {
                    Section("수동 QR 연결") {
                        LabeledContent("Mac", value: name)
                        if let host = model.pairedHostDNS, !host.isEmpty {
                            LabeledContent("주소") {
                                Text(host).font(DesignTokens.Typography.captionMono)
                            }
                        }
                        if let date = model.pairedAt {
                            LabeledContent("연결 시각") {
                                Text(date.formatted(date: .abbreviated, time: .shortened)).monospacedDigit()
                            }
                        }
                        Button("수동 연결 삭제", role: .destructive) { confirmingDisconnect = true }
                    }
                }

                if model.watchSupported {
                    Section("Apple Watch") {
                        LabeledContent("페어링 상태", value: model.watchPaired ? "연결됨" : "미연결")
                        LabeledContent("Watch 앱", value: model.watchAppInstalled ? "설치됨" : "미설치")
                        LabeledContent("실시간 통신", value: model.watchReachable ? "연결됨" : "대기 중")
                        Button("Watch에 대기 요청 보내기") {
                            let accepted = model.sendWatchSnapshot()
                            model.core.status.post(
                                accepted ? .info : .error,
                                accepted ? "Watch로 보낼 대기 요청을 등록했습니다." : "Watch로 보낼 대기 요청을 등록하지 못했습니다."
                            )
                        }
                        .disabled(!model.watchPaired || !model.watchAppInstalled)
                    }
                }

                Section {
                    DisclosureGroup("기기 및 알림 정보") {
                        LabeledContent("기기 이름", value: model.deviceName)
                        LabeledContent("기기 ID") {
                            Text(String(model.deviceID.uuidString.prefix(8))).font(DesignTokens.Typography.captionMono)
                        }
                        LabeledContent("공개 키 지문") {
                            Text(model.publicKeyFingerprint).font(DesignTokens.Typography.captionMono)
                        }
                        Button("공개 키 복사", action: model.copyPublicKey)
                        LabeledContent("푸시 알림 권한", value: model.pushAuthorizationStatus)
                        LabeledContent("APNs 상태", value: model.apnsRegistrationStatus)
                        Button("푸시 알림 다시 등록") {
                            model.configurePushNotifications(promptUser: true)
                        }
                        LabeledContent("앱 버전") {
                            Text("v\(model.appVersionDisplay)").font(DesignTokens.Typography.captionMono)
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .remoteSudoCanvas()
            .navigationTitle("설정")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { showingHelp = true } label: {
                        Label("연결 도움말", systemImage: "questionmark.circle")
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("닫기") { dismiss() }
                }
            }
            .sheet(isPresented: $showingHelp) { IOSPairingHelpSheetView() }
            .alert("수동 연결을 삭제할까요?", isPresented: $confirmingDisconnect) {
                Button("삭제", role: .destructive, action: model.disconnectPairedMac)
                Button("취소", role: .cancel) {}
            } message: {
                Text("이 기기에 저장된 ‘\(model.pairedMacName ?? "Mac")’의 수동 연결 기록을 삭제합니다. 내 Mac 카드는 그대로 남습니다.")
            }
        }
    }

    private var cloudKitSection: some View {
        Section {
            Toggle(
                model.cloudKitSyncEnabled ? "자동 동기화 켜짐" : "자동 동기화 꺼짐",
                isOn: $model.cloudKitSyncEnabled
            )
            LabeledContent("등록 기기", value: registeredDevices)
            LabeledContent("최근 동기화") {
                Text(lastSyncTime).monospacedDigit()
            }
            if case .failed(let reason) = model.core.sync.phase, model.cloudKitSyncEnabled {
                StatusBannerView(kind: .error, text: reason)
            }

            Button {
                Task { await model.sync(.userInitiated) }
            } label: {
                if model.core.sync.phase == .syncing {
                    ProgressView("동기화 중…")
                } else {
                    Label("지금 동기화", systemImage: "arrow.clockwise")
                }
            }
            .disabled(!model.cloudKitSyncEnabled || model.core.sync.phase == .syncing)

            Button {
                Task {
                    let result = await model.refreshApprovals(manual: true)
                    if result != .failed, model.cloudKitSyncEnabled {
                        model.selectedTab = .approvals
                        dismiss()
                    }
                }
            } label: {
                if model.core.inbox.isRefreshing {
                    ProgressView("대기 요청 확인 중…")
                } else {
                    Label("대기 요청 확인", systemImage: "checkmark.shield")
                }
            }
            .disabled(!model.cloudKitSyncEnabled || model.core.inbox.isRefreshing)
        } header: {
            Text("Apple 계정 · iCloud")
        } footer: {
            Text("Mac과 이 기기에서 같은 Apple 계정으로 iCloud에 로그인하세요.")
        }
    }

    @ViewBuilder
    private var registeredDevicesSection: some View {
        let devices = model.registeredRemoteDevices
        if model.cloudKitSyncEnabled, !devices.isEmpty {
            Section {
                ForEach(devices, id: \.deviceID) { device in
                    let shortID = String(device.deviceID.uuidString.prefix(8))
                    HStack(spacing: DesignTokens.Spacing.md) {
                        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                            Text(device.deviceName)
                                .foregroundStyle(DesignTokens.Colors.textPrimary)
                            Text("ID \(shortID) · 등록 \(device.pairedAt.formatted(date: .abbreviated, time: .shortened))")
                                .font(DesignTokens.Typography.captionMono)
                                .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        .accessibilityElement(children: .combine)
                        Spacer(minLength: DesignTokens.Spacing.sm)
                        Button(role: .destructive) {
                            pendingDeviceRemoval = device
                        } label: {
                            Image(systemName: "trash")
                                .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("\(device.deviceName) (\(shortID)) 삭제")
                        .accessibilityIdentifier("registered-device-delete-\(device.deviceID.uuidString)")
                    }
                    .swipeActions {
                        Button("삭제", role: .destructive) { pendingDeviceRemoval = device }
                    }
                    .contextMenu {
                        Button("삭제", systemImage: "trash", role: .destructive) { pendingDeviceRemoval = device }
                    }
                }
            } header: {
                Text("등록된 다른 기기 · \(devices.count)")
            } footer: {
                Text("더 이상 쓰지 않는 기기는 휴지통 버튼으로 삭제하세요. 그 기기에서 RemoteSudo를 다시 실행하면 다시 등록됩니다.")
            }
            .confirmationDialog(
                pendingDeviceRemoval.map { "\($0.deviceName) (\(String($0.deviceID.uuidString.prefix(8)))) 삭제" } ?? "기기 삭제",
                isPresented: Binding(
                    get: { pendingDeviceRemoval != nil },
                    set: { if !$0 { pendingDeviceRemoval = nil } }
                ),
                titleVisibility: .visible,
                presenting: pendingDeviceRemoval
            ) { device in
                Button("삭제", role: .destructive) {
                    Task { await model.removeTrustedDevice(device.deviceID, name: device.deviceName) }
                }
                Button("취소", role: .cancel) {}
            } message: { device in
                Text("‘\(device.deviceName)’을(를) iCloud 신뢰 기기 목록에서 삭제합니다. 그 기기는 더 이상 승인 요청을 받지 않으며, Mac이면 내 Mac 카드도 함께 지웁니다.")
            }
        }
    }

    private var registeredDevices: String {
        guard let outcome = model.core.sync.lastOutcome, !outcome.skippedBecauseDisabled else { return "확인 전" }
        return (["이 기기"] + model.registeredRemoteDevices.map(\.deviceName)).joined(separator: ", ")
    }

    private var lastSyncTime: String {
        model.core.sync.lastCompletedAt?.formatted(date: .abbreviated, time: .shortened) ?? "기록 없음"
    }
}
