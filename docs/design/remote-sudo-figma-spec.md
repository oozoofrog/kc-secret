# RemoteSudo v2 통합 UI 디자인 명세

이 문서는 RemoteSudo의 디자인 방향(`hardware-vault-shield`)과 `interface-first-design` · `unslop` 원칙을 결합해 Figma 시안과 후속 SwiftUI 구현의 단일 기준으로 삼기 위해 작성되었습니다.

## 1. 디자인 토큰 (`.design-env/tokens.json` 기준)

모든 화면은 [tokens.json](../../.design-env/tokens.json)의 `hardware-vault-shield` 토큰을 사용합니다. 기존 코드에 남아 있던 `.indigo` 및 보라색 계열 강조 색상은 전면 제거합니다.

### 색상 토큰

| 토큰 이름 | Light | Dark | High-Contrast Light | High-Contrast Dark | 용도 |
| --- | --- | --- | --- | --- | --- |
| `color.canvas` | `#EEF2F0` | `#0E1419` | `#FFFFFF` | `#050608` | 기본 화면 배경 |
| `color.surface` | `#F8FAF9` | `#162027` | `#F5F6F8` | `#0E1014` | 카드 · 패널 표면 |
| `color.surfaceElevated` | `#FFFFFF` | `#1F2C35` | `#FFFFFF` | `#181C22` | 팝오버 · 활성 시트 |
| `color.textPrimary` | `#141D21` | `#EAF2EE` | `#0A0A0B` | `#FFFFFF` | 본문 · 제목 텍스트 |
| `color.textSecondary` | `#4A5A60` | `#95ABA5` | `#272A30` | `#E2E6EC` | 보조 메타데이터 · 경로 |
| `color.border` | `#A6BDB3` | `#309C6C` | `#4A4F59` | `#8E96A4` | 구분선 · 기본 테두리 (`1.5px`) |
| `color.borderStrong` | `#69857B` | `#60DCA0` | `#0A0A0B` | `#FFFFFF` | 활성 카드 테두리 (`2px`) |
| `color.accent` | `#1C9262` | `#3DD68C` | `#156F4A` | `#6CE0A8` | 주요 실행 버튼 · 선택 강조 |
| `color.accentForeground` | `#FFFFFF` | `#0A1410` | `#FFFFFF` | `#050608` | 강조 배경 위 텍스트 · 아이콘 |
| `color.danger` | `#C93B32` | `#F06A61` | `#991B1B` | `#FF6B6B` | 영구 삭제 · 임대 폐기 · 오류 |
| `color.success` | `#1C9262` | `#3DD68C` | `#14532D` | `#4ADE80` | 연결됨 · Strict ARD 충족 |
| `color.warning` | `#B57114` | `#E8A643` | `#854D0E` | `#FACC15` | 화면 공유 꺼짐 · Legacy 경고 |

### 간격 · 곡률 · 타이포그래피

| 분류 | 토큰 | 값 | 비고 |
| --- | --- | --- | --- |
| `spacing` | `xs / sm / md / lg / xl / xxl` | `4 / 8 / 14 / 20 / 28 / 40` | `panelPadding = 18`, `rowGap = 10` |
| `radius` | `sm / md / lg / card / sheet / pill` | `2 / 4 / 6 / 12 / 16 / 999` | 카드·시트 iOS/macOS 기본 곡률 적용 |
| `border` | `width / strongWidth / focusRingWidth` | `1.5 / 2 / 2` | 비색상 구분과 병행 |
| `typography` | `display / headline / title / callout / body / caption` | `26 / 18 / 22 / 16 / 15 / 14` | Apple Dynamic Type, Figma는 `Noto Sans KR` 사용 |
| `motion` | `durationFast / Base / Slow` | `92ms / 158ms / 258ms` | `Reduce Motion` 시 `instant-fade` 대체 |

## 2. 통합 정보 구조 (IA): `Mac 연결`과 `원격 제어` 통합

기존 iOS 4탭(`보관함`, `승인`, `Mac 연결`, `원격 제어`)에서는 `DeviceKeyDescriptor`와 `RemoteHostProfile`이 분리되어 있어 Mac을 연결한 뒤에도 원격 제어를 위해 호스트를 수동으로 다시 추가해야 했습니다. 새 구조에서는 iOS를 **3탭(`내 Mac`, `승인`, `보관함`)**으로 통합하고 Mac 대상 객체 옆에 실행 버튼을 직접 배치합니다.

### iOS 3탭 구조 (`393×852`)

| 탭 | 아이콘 | 역할 | 핵심 화면 요소 |
| --- | --- | --- | --- |
| `내 Mac` | `desktopcomputer` | Mac 연결 · 신뢰 상태 · 원격 화면 제어 통합 허브 | 연결된 Mac 카드(`oozoofrog의 Mac mini`, `100.112.88.120:5900`, Tailscale + Apple ARD + 화면 공유 상태 배지) 및 카드 내 3개 버튼(`화면 제어`, `잠금 해제`, `연결 확인`), 상단 `+ Mac 연결` |
| `승인` | `checkmark.shield.fill` | 에이전트 승인 요청 · Host Gate · 대리 인증 | 고위험(`permanent` / `hostGate`) 요청 카드, E2EE 1회 관리자 암호 입력란, `인증 후 승인` / `5분간 허용` / `거절`, 배지 카운트 |
| `보관함` | `key.fill` | 암호화 시크릿 관리 및 호스트 자격 연결 | 검색·유형 칩(`API 키`, `웹 로그인`, `중요 정보`), 1-탭 `복사 (30초)`, Mac 원격 제어와 바인딩된 항목의 `원격 제어 연결됨` 배지 |

### iPadOS 적응형 구조 (`1194×834` 가로 2열 + Compact 자동 수렴)

iPadOS Regular 폭(`1194×834` 11인치 가로)에서는 2열 `NavigationSplitView`(`280pt` 사이드바 + 상세 패널)를 사용하고, QR·SAS 확인은 전체 화면 모달 대신 앵커 Popover로 띄워 작업 맥락을 유지합니다. Slide Over 또는 1/3 Split View 같은 Compact 폭(`393×852`)에서는 iPhone 3탭(`내 Mac`, `승인`, `보관함`) 구조로 자동 수렴합니다.

| 시안 번호 | 화면 이름 (`1194×834`) | 핵심 구성 및 상호작용 |
| --- | --- | --- |
| `1` | `내 Mac · 2열 통합 허브 (Light)` | `280pt` 사이드바(`RemoteSudo` 헤더, `내 Mac` 선택, `승인 (2)`, `보관함 (3)`, 연결된 Mac 목록 `oozoofrog의 Mac mini` / `Studio MacBook Pro`, CloudKit 바닥글)과 우측 상세 패널(`화면 제어` / `잠금 해제` / `연결 확인` 히어로 카드, `RFB 003.889 · 26ms · Apple ARD` 라이브 프로브 카드, `보관함: Mac 로그인 암호` 자격 연결 카드, 최근 활동) 배치 |
| `2` | `내 Mac · 2열 통합 허브 (Dark)` | 화면 `1`에 `Dark` 모드 토큰(`#0E1419` canvas, `#162027` surface, `#3DD68C` accent) 적용 |
| `3` | `원격 제어 세션 · Metal 전체 화면 HUD` | 전체 화면 다크 Mac 데스크톱 캔버스, 상단 상태 캡슐(`oozoofrog의 Mac mini · 연결됨 · 1440×900 · 26ms · Apple ARD`), 우측 상단 토글(`트랙패드`, `키보드`, `HUD 숨기기`), 하단 전체 폭 `VNCModifierBar`(`⌘`, `⌥`, `⌃`, `⇧`, `Esc`, `Tab`, `⌫`, `←`, `↑`, `↓`, `→`, `트랙패드`, `키보드`, `화면 맞춤`, `클립보드`, `연결 종료`) 배치 |
| `4` | `승인함 · 2열 심사 화면` | 좌측 사이드바 대기 큐(`xcode-mcp-allow-folder · Host Gate` 선택, `GEMINI_API_KEY · 5분 임대`)와 우측 상세 고위험 승인 카드(E2EE 1회 관리자 암호 입력란 + `저장되지 않음` 고지, `인증 후 관리자 암호 1회 전달`, `거절`) 및 접이식 `다른 기기에 대리 인증 요청` 배치 |
| `5` | `보관함 · 2열 마스터-디테일` | `280pt` 사이드바(검색, 유형 칩, `Mac 로그인 암호` `원격 제어 연결됨` 배지, `GEMINI_API_KEY`, `통관부호`)와 우측 상세 패널(마스크된 값, `복사 (30초)`, `값 보기 (Face ID)`, `원격 호스트 바인딩`, `편집` / `영구 삭제`) 배치 |
| `6` | `내 Mac · 복구 및 QR·SAS 팝오버` | 화면 공유 꺼짐 및 CloudKit `Invalid bundle ID` 복구 배너 인라인 버튼(`지금 동기화`, `수동 QR로 연결`, `Mac 설정 안내`)과 우측 상단 `+ Mac 연결`에 고정된 QR · 6자리 SAS(`482 917`) Popover 표시 |

### macOS 구조 (`940×640` 창 + `380×480` 메뉴바 팝오버)

| 화면 | 헤더·탭 구성 | 핵심 제어 경로 |
| --- | --- | --- |
| 메인 창 (`940×640`) | `RemoteSudo` 브랜드 아이콘 + 타이틀, 3탭(`보관함 (3)`, `활동 기록`, `기기 및 원격 제어`) | `기기 및 원격 제어` 최상단에 **"이 Mac 원격 제어 준비"** 카드 배치(Tailscale IP, 화면 공유 포트 `5900` 상태 및 `시스템 설정 열기` 버튼), CloudKit 동기화 상태 및 `지금 동기화`, 신뢰 기기(`iPhone`, `iPad`, `Apple Watch`), Capability Leases, 접이식 `수동 QR · Swiftail` |
| 메뉴바 팝오버 (`380×480`) | `RemoteSudo` 아이콘 + `RemoteSudo` + 잠금 상태 배지 | 대기 중 승인 카드 즉시 처리, `Mac 잠금 해제` / `iPhone Face ID`, 빠른 복사(30초 자동 삭제), `RemoteSudo 열기` / `기기 및 원격 제어` / `종료` |

## 3. Interface-First 과업 · 상태 · 접근성 커버리지 행렬

모든 핵심 조작은 설명 문단 대신 **대상 객체 + 현재 상태 + 가시적 제어 + 복구 경로**로 완결합니다. 상태 구분은 색상에만 의존하지 않고 SF Symbol 아이콘과 텍스트 레이블, 테두리 두께를 함께 제공합니다.

| 과업 (목표 → 대상) | 초기 · 빈 상태 | 진행 · 대기 상태 | 성공 · 변경 상태 | 오류 · 중단 복구 | 파괴적 조작 · 동의 | 키보드 · 터치 · 비색상 신호 |
| --- | --- | --- | --- | --- | --- | --- |
| Mac 원격 화면 제어 (`내 Mac` → Mac 카드) | 연결된 Mac이 없으면 `iCloud 자동 연결`, `QR 코드 스캔`, `수동 주소 추가` 3버튼 직접 노출 | `연결 확인 중…` 또는 `RFB 핸드셰이크 진행 중…` + `취소` 버튼 | `화면 제어` 실행 시 전체 화면 Metal HUD 진입, 상단 상태 캡슐(`연결됨 · RFB 003.889`) | Mac 화면 공유 꺼짐 시 `Mac 설정 안내` + `연결 확인` 재시도, VNC 끊김 시 `호스트 목록` / `재연결` | 저장된 Mac 삭제 시 확인 시트(`기기명`과 Keychain 암호 삭제 명시, `삭제` / `취소`) | 버튼 최소 `44×44pt`, Tab 순서 `카드 → 화면 제어 → 잠금 해제 → 연결 확인`, 아이콘+텍스트+테두리 병행 |
| Mac 연결 · 동기화 (`내 Mac` / macOS `기기 및 원격 제어`) | `저장된 Mac이 없습니다` 아래 3가지 연결 경로 바로 제시 | `동기화 중…` 진행 표시줄 및 기존 기기 목록 유지 | `등록됨` + `최근 동기화 방금 전` 타임스탬프 표시 | `Invalid bundle ID for container` 등 동기화 오류 시 원인 1줄과 `지금 동기화` / `수동 QR로 연결` 대안 노출 | 신뢰 기기 제거 시 `기기명 · P-256 키 ID` 명시 후 확인 | 모든 제어기 VoiceOver 레이블 부여, 상태 배지는 `checkmark.seal` / `exclamationmark.triangle` 병기 |
| 수동 QR · 6자리 SAS 확인 (`+ Mac 연결`) | QR 스캐너, `클립보드 붙여넣기`, `공개키 복사` 노출 | `본인 인증 중…` 표시, 중복 제출 비활성 | `oozoofrog의 Mac mini 연결됨` 배너 + `내 Mac` 카드 즉시 생성 | 링크 만료 시 `만료됨 · Mac에서 초대 재생성` 안내 + 입력창 유지 | `수동 연결 삭제` 시 확인 얼럿 제공 | 6자리 숫자 모노스페이스 `tabular-nums`, 만료 카운트다운 표시 |
| 에이전트 고위험 승인 (`승인` 탭 / Host Gate) | `대기 중인 승인 요청이 없습니다` + `대기 요청 확인` 버튼 | `응답 처리 중…` (버튼 잠금) | `승인됨 · Mac 전달 완료` 결과 표시 | 네트워크·릴레이 실패 시 입력한 사유 보존 + `다시 전송` 제공 | `영구 리스` 및 `Host Gate 관리자 암호`는 `danger` 강조와 `저장되지 않음` 고지 명시 | 암호 필드 focus 자동 이동, `인증 후 승인` / `거절` 분리 배치 |
| 보관함 키 사용 (`보관함` 탭) | `저장된 항목이 없습니다` 아래 `API 키 추가`, `웹 로그인 추가`, `중요 정보 추가` 제공 | `보관함 불러오는 중…` | `복사됨 · 30초 후 클립보드 삭제` 배너 표시 | 복호화·로드 실패 시 `보관함을 읽지 못했습니다` + `다시 시도` | 항목 영구 삭제 시 제목과 환경변수 키를 확인 창에 명시 | macOS `⌘F` 검색 · `Return` 선택 · `Delete` 확인 대화상자 |
| iPadOS 2열 · 포인터/키보드 (`NavigationSplitView`) | Compact(`393×852`)에서 3탭 자동 수렴, Regular(`1194×834`)에서 첫 번째 Mac 자동 선택 | 사이드바 선택 유지 상태에서 우측 상세만 갱신 | 포인터 호버 강조 + Popover 외부 탭/Esc로 안전 닫힘 | Popover 열림 상태에서 오류 시 Popover 내부 배너 유지 및 입력 보존 | QR·SAS Popover에서 Face ID 후 신뢰 등록, Host Gate 암호 미저장 고지 | Magic Keyboard 단축키(`⌘1` 내 Mac, `⌘2` 승인, `⌘3` 보관함, `⌘F` 검색, `⌘R` 연결 확인, `Esc` Popover/HUD 닫기), `>= 44pt` 터치 영역 |

## 4. Unslop 및 용어 통일 감사표 (`Before -> After`)

기존 UI 전반에 혼재된 영문 VNC 문구, 과거 `kc-secret` 잔존 표기, 보라색 `.indigo` 색상, 설명 위주 문장을 아래와 같이 정리합니다.

| 위치 | 기존 (`Before`) | 개선 (`After`) | 개선 기준 |
| --- | --- | --- | --- |
| iOS 잠금·배너 (`KCSecretIOSViews.swift`) | `.tint(.indigo)` / `.shadow(color: .indigo)` | `DesignTokens.Colors.accent` (`#1C9262` / `#3DD68C`) | `hardware-vault-shield` 토큰 일치 및 `.indigo` 금지 준수 |
| iOS 원격 제어 (`RemoteHostListView.swift`) | `No Saved Macs`, `Add Mac`, `Connect`, `Probe`, `Edit`, `Delete`, `Connection Failed` | `연결된 Mac이 없습니다`, `Mac 추가`, `화면 제어`, `연결 확인`, `편집`, `삭제`, `연결하지 못했습니다` | 한국어 UI 문구 일관성 및 `내 Mac` 통합 UX 반영 |
| macOS 헤더·메뉴바 (`KCSecretMacApp.swift`, `MenuBarPopoverView.swift`) | `kc-secret`, `Mac KCSecret 열기`, `kc-secret 보관함 및 설정`, `KCSecretMac을 재시작해도` | `FrolothRemote`, `FrolothRemote 열기`, `FrolothRemote 보관함 및 설정`, `FrolothRemote를 재시작해도` | 브랜드 리네이밍 잔존 문자열 제거 |
| iOS Mac 연결 (`KCSecretIOSViews.swift`) | `등록된 신뢰 기기가 없습니다. iPhone 앱에서 동기화를 실행하세요.` 등 안내 문구 위주 | `지금 동기화`, `수동 QR로 연결`, `이 Mac 원격 제어 준비` 등 상태 옆 실행 버튼 직접 배치 | `interface-first-design` 가시 경로 우선 원칙 |
| 원격 제어 연동 모델 (`RemoteAuthPrimitives.swift` + `RemoteHostProfile.swift`) | 신뢰 기기와 VNC 호스트 목록 완전 분리 (`paired-devices` vs `hosts.json`) | 페어링 메타데이터(`tailscaleIPs`, `magicDNSName`, `rfbPort`, `screenSharingEnabled`, `vaultKeyName`) 연결로 `내 Mac` 카드 자동 구성 | `Mac 연결` 완료 즉시 원탭 `화면 제어` 제공 |
