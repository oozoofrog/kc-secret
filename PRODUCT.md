# RemoteSudo — Product Specification

> Updated for RemoteSudo brand unification.

## 30-Second Value Proposition
하드웨어 보안 키·Zero-Plaintext 권한 승격·Mac 원격 화면 제어를 통합한 RemoteSudo Apple 네이티브 브랜드 및 앱 아이콘 체계

## Target Audience & Platforms
- **Audience**: 에이전트 CLI·MCP와 Mac 원격 화면 제어를 함께 쓰는 시니어 엔지니어 (macOS · iOS/iPadOS · watchOS)
- **Platforms**: apple
- **Slug**: `remote-sudo`

## Everyday Feel References
- 아노다이즈드 티타늄-슬레이트 하드웨어 보안 키와 물리 금고 방패 계측기

## Non-Negotiable Product Constraints
- 흔한 보라·인디고 SaaS 그라데이션(#6366F1/#8B5CF6) 및 과한 네온 발광 절대 배제
- 아이콘 내부에 작은 텍스트(REMOTESUDO, SUDO, FROLOTH, REMOTE 등 글자) 넣지 않기
- 팀 아바타 없이 RemoteSudo 고유 정체성이 60pt 홈 화면에서도 즉시 식별되게 유지
- Dynamic Type, Dark/Tinted 홈 화면 모드, Reduce Motion을 100% 존중

## Real Domain Copy & Stress Cases
- **Primary Action**: 연결 테스트 (Probe)
- **Secondary Action**: 실시간 원격 제어
- **Navigation**: 내 Mac · 승인 · 보관함
- **Long String Stress Test**: `oozoofrog-macmini.taild65e84.ts.net:5900 · dev.oozoofrog.RemoteSudoIOS · io.remotesudo.vnc-credentials`
- **Empty State**: 저장된 Mac 호스트가 없습니다 — Mac의 Tailscale IP(100.64.0.0/10) 또는 MagicDNS(.ts.net) 주소를 추가해 Apple ARD 원격 제어를 시작하세요.
- **Error State**: Tailscale 피어 정책에 의해 연결이 차단되었습니다 — 호스트가 Tailscale 대역(100.64.0.0/10 · fd7a:115c:a1e0::/48 · *.ts.net)에 속하지 않습니다. 비-Tailscale 연결을 허용하려면 호스트 설정을 확인하세요.
