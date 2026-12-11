import KcSecretDesign
import SwiftUI

struct IOSPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Apple 계정으로 연결") {
                    step(
                        "1. CloudKit 자동 동기화 켜기",
                        detail: "Mac과 iPhone에서 같은 Apple 계정으로 iCloud에 로그인하고, 양쪽 RemoteSudo에서 자동 동기화를 켜세요.",
                        icon: "icloud"
                    )
                    step(
                        "2. 지금 동기화",
                        detail: "내 Mac에서 지금 동기화를 누르세요. 연결된 Mac이 카드로 나타나고 바로 화면 제어를 시작할 수 있습니다.",
                        icon: "arrow.clockwise"
                    )
                    step(
                        "3. 대기 요청 확인",
                        detail: "대기 요청 확인을 누른 뒤 승인 화면에서 요청 기기와 요청 내용을 확인하세요.",
                        icon: "checkmark.shield"
                    )
                }

                Section {
                    DisclosureGroup("수동 연결 · QR 페어링 (선택)") {
                        step(
                            "Mac에서 초대 생성",
                            detail: "Mac의 RemoteSudo에서 기기 및 원격 제어 › 수동 QR을 열어 QR 또는 초대 링크를 만드세요.",
                            icon: "laptopcomputer"
                        )
                        step(
                            "QR 스캔 또는 초대 링크 붙여넣기",
                            detail: "내 Mac › Mac 연결에서 QR을 스캔하거나 초대 링크를 붙여넣으세요. 만료된 초대는 Mac에서 다시 만드세요.",
                            icon: "qrcode"
                        )
                        step(
                            "기기 이름과 6자리 코드 확인",
                            detail: "이 iPhone의 기기 ID와 공개 키를 Mac에 등록하세요. 양쪽 화면에 표시된 코드가 같으면 iPhone에서 ‘코드 일치 · 확인’을 누르세요.",
                            icon: "checkmark.shield"
                        )
                    }
                }
            }
            .navigationTitle("연결 도움말")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("완료") { dismiss() } }
            }
        }
    }

    private func step(_ title: String, detail: String, icon: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
            Label(title, systemImage: icon).font(DesignTokens.Typography.subheadline.bold())
            Text(detail).font(DesignTokens.Typography.footnote).foregroundStyle(DesignTokens.Colors.textSecondary)
        }
        .padding(.vertical, DesignTokens.Spacing.xs)
    }
}
