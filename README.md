# 자산관리 (Money Dashboard)

개인 자산 기록을 아이폰 홈 화면에서 보는 PWA입니다.

- 모든 자산 데이터는 **AES-256-GCM**으로 암호화되어 `data.enc.json` 한 파일에만 존재합니다.
- 키는 **PBKDF2-HMAC-SHA256 (200,000회, 랜덤 16바이트 salt)** 으로 비밀번호에서 유도합니다.
- 복호화는 브라우저의 Web Crypto API로 **기기 안에서만** 수행되며, 비밀번호는 어디로도 전송되지 않습니다.
- 저장소에는 평문 데이터도, 비밀번호도 들어 있지 않습니다.

## 구성

| 파일 | 역할 |
| --- | --- |
| `index.html` | 잠금 화면 + 대시보드 셸 |
| `styles.css` | 모바일(375–430px) 우선 스타일 |
| `app.js` | Web Crypto 복호화, 차트/표 렌더링 |
| `data.enc.json` | 암호화된 자산 데이터 (salt·iv·ciphertext) |
| `manifest.json` | PWA 매니페스트 |
| `sw.js` | 오프라인 셸 캐시 |
| `icon-*.png`, `apple-touch-icon.png` | 아이콘 |

## 아이폰에 설치

Safari로 열고 **공유 → 홈 화면에 추가**. 이후에는 독립 앱 창으로 열립니다.
