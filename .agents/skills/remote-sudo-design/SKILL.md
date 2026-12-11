---
name: remote-sudo-design
description: Apply the locked RemoteSudo (하드웨어 금고 · 보안 실드) design environment tokens, anti-slop guardrails, and platform contracts when building or modifying UI and 3D scenes in this repository.
---

# RemoteSudo Design Environment Skill

Use this project-specific design environment for every UI or 3D change in **RemoteSudo**.

## Locked Identity
- **Direction**: 하드웨어 금고 · 보안 실드 (`hardware-vault-shield`)
- **Metaphor**: 아노다이즈드 티타늄 하드웨어 보안 키 + 물리 금고 방패 계측기
- **Key Accent**: `#1C9262` (Light) / `#3DD68C` (Dark)
- **Source of Truth**: `.design-env/tokens.json` + `DESIGN.md`

## Platform Consumption Rules
- **Apple Native**: Use `DesignTokens.Colors`, `DesignTokens.Typography` (Dynamic Type), `DesignTokens.Spacing`, and `DesignTokens.Motion.standard(reduceMotion:)`. Load colors from `.design-env/generated/apple/Assets.xcassets`. Never hardcode `Color(hex:)`, `.font(.system(size:))`, or magic fixed `.frame(width:height:)`.

## Explicitly Rejected Patterns
- Do NOT introduce `흔한 보라·인디고 SaaS 그라데이션(#6366F1/#8B5CF6) 및 과한 네온 발광`.
- Do NOT introduce `앱 아이콘 내부의 작은 텍스트(REMOTESUDO, SUDO, FROLOTH, REMOTE 등 글자)`.
- Do NOT introduce `팀 아바타(마스코트) 기반 앱 아이콘 — RemoteSudo 정체성에 집중`.

## Mandatory Verification Before Finishing UI/3D Changes
1. Run `design-workbench sync-check --project .` to verify `DESIGN.md` matches `.design-env/tokens.json`.
2. Run `design-workbench lint --project .` and resolve all hard-blocking errors.
3. If a legitimate exception is required, record `{ "ruleId", "path", "reason" }` in `.design-env/allowlist.json` and prune unused entries.
