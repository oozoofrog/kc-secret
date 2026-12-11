import KcSecretProtocol
import KcSecretDesign
import SwiftUI

/// Mac help content. Apple Account CloudKit auto-sync is the primary path; Swiftail, manual QR and Passkey are
/// advanced options and reuse the shared guide from `KcSecretProtocol`.
enum MacConnectionGuide {
    static let title = "Mac ↔ iPhone 연결 가이드"
    static let subtitle = "같은 Apple 계정의 CloudKit 자동 동기화가 기본 연결 방법입니다."

    static let steps: [PairingHelpStep] = [
        PairingHelpStep(
            number: 1,
            title: "같은 Apple 계정으로 자동 동기화 켜기",
            detail: "Mac과 iPhone(또는 Apple Watch)이 같은 Apple 계정의 iCloud에 로그인되어 있는지 확인하세요. 기기 및 원격 제어 > 보안 및 동기화 정책에서 'CloudKit 자동 동기화'를 켭니다.",
            tip: "자동 동기화가 꺼져 있으면 Mac은 CloudKit으로 아무것도 보내거나 받지 않습니다.",
            systemImage: "icloud"
        ),
        PairingHelpStep(
            number: 2,
            title: "iPhone 앱에서 동기화 1회 실행",
            detail: "iPhone의 RemoteSudo 앱을 열고 동기화를 한 번 실행하세요. 각 기기는 자신의 기기 키를 CloudKit에 한 번 게시하고, 다른 기기의 키를 자동으로 발견합니다.",
            tip: "Mac에서는 '지금 동기화'를 눌러 바로 확인할 수 있습니다.",
            systemImage: "iphone.and.arrow.forward"
        ),
        PairingHelpStep(
            number: 3,
            title: "등록 기기 수와 마지막 성공 시각 확인",
            detail: "기기 및 원격 제어 상단에서 '자동 동기화 켜짐 · 등록 기기 N대 · 마지막 CloudKit 성공 시각'을 확인하세요. 시각이 '미확인'이면 아직 CloudKit 응답을 받은 적이 없다는 뜻입니다.",
            tip: "등록 기기가 0대이면 iPhone 앱에서 동기화를 다시 실행해 주세요.",
            systemImage: "checkmark.icloud"
        ),
        PairingHelpStep(
            number: 4,
            title: "iPhone Face ID로 잠금 해제·승인",
            detail: "등록 기기가 보이면 잠금 화면의 'iPhone Face ID로 잠금 해제'와 대기 중인 승인 요청을 iPhone에서 처리할 수 있습니다.",
            tip: "Mac 화면이 잠겨 있을 때는 Mac 인증이 필요한 작업이 거절됩니다.",
            systemImage: "faceid"
        ),
    ]

    static let faqs: [PairingFAQItem] = [
        PairingFAQItem(
            id: "no-device",
            question: "등록 기기가 0대로 보여요.",
            answer: "두 기기가 같은 Apple 계정인지, Mac의 자동 동기화가 켜져 있는지 확인한 뒤 iPhone 앱에서 동기화를 실행하세요. Mac에서 '지금 동기화'를 눌러도 됩니다.",
            systemImage: "iphone.slash"
        ),
        PairingFAQItem(
            id: "unconfirmed",
            question: "마지막 CloudKit 성공이 '미확인'이에요.",
            answer: "이 Mac에서 CloudKit 동기화가 한 번도 성공하지 않았다는 뜻입니다. iCloud 로그인 상태와 네트워크를 확인하고, 오류 메시지가 보이면 그대로 확인해 주세요.",
            systemImage: "questionmark.icloud"
        ),
    ]
}

struct MacPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                if let icon = KCSecretMacBrandIcon.nsImage {
                    Image(nsImage: icon)
                        .resizable()
                        .scaledToFit()
                        .scaledSquare(40, relativeTo: .title3)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(MacConnectionGuide.title)
                        .font(.title3.bold())
                    Text(MacConnectionGuide.subtitle)
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                }
                Spacer()
                Button("닫기") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)

            Divider()

            ScrollView {
                MacPairingHelpBody()
                    .padding(16)
            }
        }
        .frame(minWidth: 540, idealWidth: 540, maxWidth: 540, minHeight: 480, idealHeight: 600, maxHeight: 600)
    }
}

struct MacPairingHelpDisclosureView: View {
    @State private var isExpanded: Bool = false

    var body: some View {
        DisclosureGroup("연결 가이드 및 문제 해결", isExpanded: $isExpanded) {
            MacPairingHelpBody()
                .padding(.top, 8)
        }
        .font(.callout.weight(.medium))
    }
}

/// CloudKit steps and FAQ first; the Swiftail/QR/Passkey material stays inside a collapsed Advanced disclosure.
private struct MacPairingHelpBody: View {
    @State private var showsAdvanced = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HelpStepList(title: "CloudKit 자동 연결 4단계", steps: MacConnectionGuide.steps)
            Divider()
            HelpFAQList(title: "자주 묻는 문제 해결 (FAQ)", faqs: MacConnectionGuide.faqs)
            Divider()
            DisclosureGroup("고급: Swiftail P2P · 수동 QR · Passkey", isExpanded: $showsAdvanced) {
                VStack(alignment: .leading, spacing: 18) {
                    Text("CloudKit을 쓸 수 없거나 같은 Apple 계정이 아닌 기기를 연결해야 할 때만 사용하세요.")
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    HelpStepList(title: "Swiftail · 수동 QR 페어링 단계", steps: PairingHelpGuide.steps)
                    HelpFAQList(title: "Swiftail · QR 문제 해결", faqs: PairingHelpGuide.faqs)
                }
                .padding(.top, 8)
            }
            .font(.callout.weight(.medium))
        }
    }
}

private struct HelpStepList: View {
    let title: String
    let steps: [PairingHelpStep]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)

            ForEach(steps) { step in
                HStack(alignment: .top, spacing: 10) {
                    ZStack {
                        Circle()
                            .fill(DesignTokens.Colors.accent.opacity(0.16))
                            .scaledSquare(26, relativeTo: .caption)
                        Text("\(step.number)")
                            .font(.caption.bold())
                            .foregroundStyle(DesignTokens.Colors.accent)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Label(step.title, systemImage: step.systemImage)
                            .font(.subheadline.bold())
                        Text(step.detail)
                            .font(.caption)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let tip = step.tip {
                            Text("팁: \(tip)")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }
}

private struct HelpFAQList: View {
    let title: String
    let faqs: [PairingFAQItem]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)

            ForEach(faqs) { item in
                VStack(alignment: .leading, spacing: 4) {
                    Label(item.question, systemImage: item.systemImage)
                        .font(.subheadline.weight(.semibold))
                    Text(item.answer)
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }
}
