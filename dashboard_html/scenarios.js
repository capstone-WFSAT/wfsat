(function () {
  "use strict";

  const link = (from, to, type, label) => ({ from, to, type, label });
  const packet = (from, to, label, tone) => ({ from, to, label, tone });
  const event = (type, tone, source, detail, status) => ({ type, tone, source, detail, status });

  const beaconLearning = {
    bins: [
      { count: 38, bssids: 4, newBssids: 0, matchingBssids: 1 },
      { count: 36, bssids: 4, newBssids: 0, matchingBssids: 1 },
      { count: 39, bssids: 4, newBssids: 0, matchingBssids: 1 },
      { count: 184, bssids: 37, newBssids: 33, matchingBssids: 33 },
      { count: 742, bssids: 42, newBssids: 5, matchingBssids: 38 },
      { count: 681, bssids: 42, newBssids: 0, matchingBssids: 38 },
      { count: 151, bssids: 35, newBssids: 0, matchingBssids: 31 },
      { count: 37, bssids: 4, newBssids: 0, matchingBssids: 1 }
    ],
    denseNormal: { count: 702, bssids: 73, newBssids: 0, matchingBssids: 20 }
  };

  const commonGlossary = [
    { term: "SSID", description: "사람에게 보이는 와이파이 이름입니다." },
    { term: "BSSID", description: "각 AP 무선 인터페이스를 식별하는 MAC 주소입니다." },
    { term: "관리 프레임", description: "연결·인증·탐색처럼 와이파이 연결 자체를 관리하는 프레임입니다." },
    { term: "기준선", description: "공격이 없을 때의 정상 패킷 속도와 연결 상태입니다." }
  ];

  const scenarios = [
    {
      id: "evil-twin",
      icon: "👥",
      shortName: "이블 트윈",
      title: "이블 트윈 공격",
      english: "Evil Twin",
      layer: "Rogue AP · 인증",
      summary: "정상 AP와 같은 이름을 사용하는 가짜 AP가 더 강한 신호와 개방형(OPEN) 설정으로 사용자의 연결을 가로채는 과정을 확인합니다.",
      learning: {
        estimatedMinutes: 4,
        objectives: ["SSID와 BSSID의 차이 이해하기", "보안 하향(WPA2 → OPEN)과 비보호 Deauth가 위험 신호인 이유 찾기", "PMF(802.11w)·WPA3·Open 로밍 차단으로 방어하는 원리 익히기"],
        checkpoint: {
          prompt: "이블 트윈을 찾을 때 가장 강한 근거는 무엇인가요?",
          options: [
            { id: "a", label: "같은 SSID의 신호가 더 강해졌습니다." },
            { id: "b", label: "같은 SSID가 미등록 BSSID와 OPEN 보안 방식으로 나타났습니다." },
            { id: "c", label: "정상 AP가 주기적으로 Beacon을 전송합니다." }
          ],
          correctOptionId: "b",
          explanation: "와이파이 이름만 같다고 같은 AP는 아닙니다. 등록되지 않은 BSSID와 WPA2에서 OPEN으로 바뀐 보안 설정이 함께 보이면 이블 트윈의 강한 근거입니다.",
          reviewPhaseIndex: 1
        }
      },
      technical: "동일하거나 정규화 후 동일한 SSID(Zero-Width 문자 S1 포함)가 서로 다른 BSSID(쌍둥이 MAC S2), 보안 하향(WPA2→OPEN, S3), 제조사 OUI 차이로 관측되면 Rogue AP 후보가 됩니다. 비보호 Deauth 이후 해당 AP로 재연결하는 시퀀스는 위험도를 높입니다.",
      baseAps: 4,
      nodes: [
        { id: "client", role: "client", icon: "📱", label: "사용자 기기", detail: "8C:F5:A3:11:02:44" },
        { id: "real-ap", role: "real-ap", icon: "📡", label: "정상 AP", detail: "Campus_WiFi · WPA2" },
        { id: "attacker", role: "attacker", icon: "📶", label: "가짜 AP", detail: "Campus_WiFi · OPEN" },
        { id: "sensor", role: "sensor", icon: "🔎", label: "WFSAT 센서", detail: "SSID/BSSID · S1~S3 감시" }
      ],
      defense: { name: "PMF(802.11w) + WPA3/802.1X · Open 로밍 차단", description: "관리 프레임 보호(PMF 필수, MFPR=1)와 WPA3-SAE/802.1X 검증, 개방형(OPEN) 자동 연결 차단을 함께 적용하면 강제 연결 해제와 사칭 AP 접속을 막을 수 있습니다.", before: "가짜 AP로 이동", after: "신뢰 AP만 연결 유지" },
      glossary: [
        { term: "Rogue AP", description: "관리자의 허가 없이 설치되거나 공격자가 정상 네트워크를 사칭해 만든 무선 AP입니다." },
        { term: "PMF (802.11w)", description: "Deauth·Disassoc 등 관리 프레임에 암호화·무결성 보호를 적용해 위조 연결 해제를 차단하는 표준입니다." },
        { term: "보안 하향 (S3)", description: "정상 AP는 WPA2/WPA3인데 같은 이름의 다른 AP가 암호화 없는 OPEN으로 유도하는 위험 신호입니다." },
        { term: "RSSI", description: "수신 신호 세기를 나타내며 0에 가까울수록 강합니다(예: -32 dBm이 -58 dBm보다 강함)." }
      ],
      signature: {
        type: "ap-compare",
        title: "정상 AP vs 가짜 AP",
        caption: "정상 AP 여러 대도 같은 SSID를 사용할 수 있습니다. 사칭이 의심되면 등록된 BSSID, 보안 설정, 기기의 실제 연결 기록을 함께 확인하세요.",
        fields: [
          { key: "ssid", label: "SSID", real: "Campus_WiFi", fake: "Campus_WiFi", verdict: "same" },
          { key: "bssid", label: "BSSID", real: "AA:11:22:33:44:01", fake: "AA:11:22:33:44:99", verdict: "differ" },
          { key: "security", label: "보안", real: "WPA2", fake: "OPEN", verdict: "downgrade" },
          { key: "rssi", label: "신호(RSSI)", real: "-58 dBm", fake: "-32 dBm", verdict: "fake-stronger" }
        ],
        phases: [
          { fakePresent: false, connectedTo: "real", fakeStatus: "idle", note: "같은 이름을 쓰는 신뢰 AP 하나만 존재합니다." },
          { fakePresent: true, connectedTo: "real", fakeStatus: "rogue", note: "같은 SSID·다른 BSSID의 Open AP가 더 강한 신호로 등장합니다." },
          { fakePresent: true, connectedTo: null, fakeStatus: "attacking", note: "가짜 AP가 Deauth로 정상 연결을 끊어 재검색을 유도합니다." },
          { fakePresent: true, connectedTo: "fake", fakeStatus: "rogue", note: "이 예시에서는 사용자가 같은 이름의 개방형 네트워크를 선택해 가짜 AP에 연결됩니다." },
          { fakePresent: true, connectedTo: "real", fakeStatus: "blocked", note: "SSID·BSSID·보안 불일치로 가짜 AP를 차단하고 신뢰 AP로 복원합니다." }
        ]
      },
      associationExample: [
        { phase: 0, ap: "real", frame: "연결 요청", response: false },
        { phase: 0, ap: "real", frame: "연결 응답", response: true },
        { phase: 3, ap: "fake", frame: "연결 요청", response: false },
        { phase: 3, ap: "fake", frame: "연결 응답", response: true },
        { phase: 4, ap: "real", frame: "연결 요청", response: false },
        { phase: 4, ap: "real", frame: "연결 응답", response: true }
      ],
      phases: [
        { label: "정상 상태", kicker: "TRUSTED NETWORK", title: "사용자는 암호화된 정상 AP에 연결되어 있습니다", description: "등록된 BSSID와 WPA2 보안 설정이 기준 정보와 일치합니다.", plain: "한 개의 신뢰할 수 있는 AP만 같은 이름을 사용하고 있습니다.", focus: "공격 전 정상 AP의 등록 BSSID(AA:11:22:33:44:01)와 WPA2 보안 설정을 먼저 기억하세요.", severity: "neutral", rate: 46, alerts: 0, evidence: ["등록 BSSID와 일치", "WPA2 암호화 사용", "동일 SSID 중복 없음"], states: { client: "normal", "real-ap": "normal", attacker: "idle", sensor: "normal" }, links: [link("real-ap", "client", "normal", "WPA2 연결"), link("real-ap", "sensor", "normal", "기준 정보")], packet: packet("real-ap", "client", "DATA", "normal"), event: event("Association", "normal", "AA:11:22:33:44:01", "등록 AP 연결 유지", "정상"), packetFields: { "SSID": "Campus_WiFi", "BSSID": "AA:11:22:33:44:01", "Security": "WPA2-PSK" } },
        { label: "공격 준비", kicker: "ROGUE AP ONLINE", title: "같은 이름의 가짜 AP가 등장합니다", description: "공격자는 정상 AP의 SSID를 복제하고 더 강한 신호로 개방형(OPEN) AP를 송출합니다.", plain: "겉으로는 이름이 같지만 주소(BSSID)와 잠금 방식이 다른 가짜 와이파이가 생겼습니다.", focus: "SSID는 같지만 BSSID가 다르고 보안이 WPA2에서 OPEN으로 낮아진 점(S2·S3)을 확인하세요.", severity: "medium", rate: 78, alerts: 3, aps: 5, evidence: ["동일 SSID의 새 BSSID 관측 (S2)", "WPA2와 OPEN 보안 방식 불일치 (S3)", "미등록 OUI와 비정상적으로 강한 RSSI"], states: { client: "normal", "real-ap": "normal", attacker: "danger", sensor: "warning" }, links: [link("real-ap", "client", "normal", "기존 연결"), link("attacker", "client", "warning", "동일 SSID Beacon"), link("attacker", "sensor", "warning", "중복 식별")], packet: packet("attacker", "client", "BEACON", "warning"), event: event("Rogue Beacon", "warning", "AA:11:22:33:44:99", "Campus_WiFi · OPEN · -32 dBm", "의심"), packetFields: { "SSID": "Campus_WiFi", "BSSID": "AA:11:22:33:44:99", "Security": "OPEN" } },
        { label: "공격 진행", kicker: "FORCED ROAMING", title: "비보호 Deauth로 정상 AP 연결이 끊깁니다", description: "공격자가 정상 AP BSSID를 사칭한 비보호 Deauthentication 프레임을 보내 재검색을 유도합니다.", plain: "사용자의 기존 연결을 끊어서 더 강해 보이는 가짜 와이파이로 옮겨 가게 만듭니다.", focus: "정상 AP 주소를 도용한 비보호 Deauth 프레임이 클라이언트 연결을 끊는 흐름을 확인하세요.", severity: "high", rate: 392, alerts: 27, aps: 5, evidence: ["가짜 AP 등장 직후 비보호 Deauth 급증", "정상 AP BSSID를 도용한 발신 주소", "클라이언트 재검색 Probe 반복"], states: { client: "warning", "real-ap": "warning", attacker: "danger", sensor: "warning" }, links: [link("attacker", "client", "attack", "위조 Deauth"), link("real-ap", "client", "inactive", "연결 해제"), link("client", "sensor", "warning", "재검색")], packet: packet("attacker", "client", "DEAUTH", "attack"), event: event("Deauth", "attack", "AA:11:22:33:44:01 (위조)", "정상 AP 연결 해제 유도", "위험"), packetFields: { "Subtype": "Deauthentication", "Protected": "False (비보호)", "Reason": "7", "Target": "8C:F5:A3:11:02:44" } },
        { label: "영향 발생", kicker: "ROGUE ASSOCIATION", title: "사용자 기기가 가짜 OPEN AP로 연결됩니다", description: "기기가 같은 SSID의 개방형 네트워크에 접속하자 가짜 AP가 연결 요청을 수락하고 자체 IP를 할당합니다.", plain: "연결된 와이파이는 이름이 같지만 공격자가 운영하는 다른 장비입니다.", focus: "연결된 BSSID가 가짜 AP(:44:99)로 바뀌고 암호화가 사라진 상태(OPEN)를 확인하세요.", severity: "critical", rate: 218, alerts: 41, aps: 5, evidence: ["클라이언트가 미등록 BSSID에 Association", "암호화가 WPA2에서 OPEN으로 변경", "DHCP 응답 출처가 가짜 AP로 이동"], states: { client: "danger", "real-ap": "offline", attacker: "danger", sensor: "danger" }, links: [link("attacker", "client", "attack", "가짜 AP 연결"), link("real-ap", "client", "inactive", "정상 경로 단절"), link("sensor", "attacker", "warning", "Rogue 확인")], packet: packet("client", "attacker", "ASSOC", "attack"), event: event("Rogue Association", "attack", "8C:F5:A3:11:02:44", "OPEN 가짜 AP로 연결 변경", "심각"), packetFields: { "Association": "AA:11:22:33:44:99", "Encryption": "OPEN", "Gateway": "192.168.60.1" } },
        { label: "탐지·대응", kicker: "TRUST RESTORED", title: "PMF·WPA3와 Open 로밍 차단으로 정상 연결을 지킵니다", description: "센서는 SSID·BSSID·보안 하향을 탐지하고, PMF(802.11w) 필수 설정과 Open 자동 로밍 차단으로 강제 해제와 가짜 AP 접속을 막습니다.", plain: "관리 프레임을 보호해 위조 연결 해제를 무시하고, 잠금 없는 같은 이름 와이파이로는 자동 이동하지 않게 막습니다.", focus: "탐지 단서(BSSID 불일치·보안 하향)가 PMF(802.11w)·WPA3·Open 로밍 차단 방어로 어떻게 이어지는지 확인하세요.", severity: "resolved", rate: 74, alerts: 1, aps: 5, evidence: ["SSID 동일·BSSID 불일치 및 보안 하향(S2·S3) 탐지", "PMF(802.11w) MFPR=1 적용으로 비보호 Deauth 무시", "Open 로밍 차단 후 정상 AP 연결 유지"], states: { client: "defense", "real-ap": "defense", attacker: "danger", sensor: "defense" }, links: [link("real-ap", "client", "defense", "PMF 보호 연결"), link("sensor", "attacker", "defense", "Rogue 격리")], packet: packet("real-ap", "client", "PMF/WPA3", "defense"), event: event("Defense Active", "defense", "WFSAT", "PMF(MFPR=1) · Open 로밍 차단", "대응 완료"), packetFields: { "Detection": "Evil Twin (S2/S3)", "PMF (802.11w)": "Required (MFPR=1)", "Action": "Open 로밍 차단 · 정상 AP 유지" } }
      ]
    },
    {
      id: "beacon-flood",
      icon: "📣",
      shortName: "비콘 플러드",
      title: "비콘 플러드 공격",
      english: "Beacon Flood",
      layer: "802.11 관리 프레임 · DoS",
      summary: "브로드캐스트 Beacon이 급증하면 주변 기기의 Wi‑Fi 목록과 무선 채널이 혼잡해질 수 있습니다. 정상 기준선, 신규 BSSID 출현, Beacon 설정의 유사도를 함께 비교합니다.",
      beaconLearning,
      learning: {
        estimatedMinutes: 4,
        objectives: ["초당 Beacon 수와 신규 BSSID 수 비교하기", "서로 다른 BSSID의 Beacon 설정 비교하기", "밀집 환경에서 정상과 의심 구간 구분하기"],
        checkpoint: {
          prompt: "Beacon 수가 높은 정상 밀집 환경과 비교할 때, 어느 관측이 Beacon Flood 의심을 더 뒷받침하나요?",
          options: [
            { id: "a", label: "기준선보다 Beacon이 늘고, 새 BSSID가 몰려 나타나며, 여러 BSSID의 Beacon 설정이 비슷합니다." },
            { id: "b", label: "Beacon 수가 높지만 평소 관측한 BSSID가 주로 반복됩니다." },
            { id: "c", label: "새 Wi‑Fi 이름 한 개가 목록에 나타납니다." }
          ],
          correctOptionId: "a",
          explanation: "같은 채널의 평소 관측과 비교해 Beacon 수, 신규 BSSID 출현률, 여러 BSSID의 Beacon 설정 유사도를 함께 봅니다. 정상 밀집 환경에서도 Beacon 수가 높을 수 있고 같은 장비 설정이 반복될 수 있습니다.",
          reviewPhaseIndex: 2
        }
      },
      technical: "Beacon은 대상 AP와의 연결·인증 없이 주변 기기에 도달하는 브로드캐스트 관리 프레임입니다. 프레임의 Beacon Interval을 센서가 기록한 같은 BSSID의 수신 간격과 비교할 수 있습니다. 수신 간격은 캡처 누락의 영향도 받으므로 PPS와 신규 BSSID 등 다른 근거를 함께 확인합니다.",
      baseAps: 4,
      nodes: [
        { id: "client", role: "client", icon: "📱", label: "주변 사용자 기기", detail: "Wi‑Fi 목록 표시" },
        { id: "real-ap", role: "real-ap", icon: "📡", label: "정상 AP", detail: "4개 · 안정 상태" },
        { id: "attacker", role: "attacker", icon: "📣", label: "의심 Beacon 송신원", detail: "여러 SSID·BSSID" },
        { id: "sensor", role: "sensor", icon: "🔎", label: "관측 센서", detail: "고정 채널 · 학습 예시" }
      ],
      defense: {
        heading: "탐지 및 방어 대책",
        name: "WIDS/WIPS · 허용 목록/OUI · RRM 채널 전환",
        description: "실시간 WIDS 스트리밍 탐지(S4·S4-burst·비인가 OUI/LAA)를 기반으로 인가 BSSID/OUI 허용 목록 및 단말 BSSID 고정, Beacon Rate-Limit WIPS 자동 억제, RRM 회피 채널 전환(CH 6 → CH 11)으로 채널 혼잡과 단말 영향을 차단합니다.",
        beforeLabel: "적용 전",
        before: "가짜 SSID 폭증 · 스캔 목록 혼잡",
        afterLabel: "적용 후",
        after: "비인가 격리 · WIPS 억제 · 깨끗한 채널 대피"
      },
      glossary: [
        { term: "Beacon", description: "AP가 자신의 이름과 기능을 주변에 주기적으로 알리는 관리 프레임입니다." },
        { term: "Beacon Interval", description: "Beacon 프레임이 광고하는 전송 주기입니다. 센서에서 관측한 수신 간격은 별도로 계산합니다." },
        { term: "채널 점유율", description: "관측 시간 중 채널이 사용된 시간의 비율입니다." },
        { term: "정보 요소(IE)", description: "SSID, 지원 전송률, 보안 설정 등을 담는 관리 프레임의 구성 요소입니다." }
      ],
      phases: [
        {
          label: "정상 상태", kicker: "정상 기준선", title: "기존 BSSID의 Beacon이 반복해서 보입니다",
          description: "센서는 채널 하나에서 기존 BSSID 네 개의 Beacon을 관측합니다.",
          plain: "평소에는 같은 네트워크가 일정한 간격으로 이름을 알립니다.",
          focus: "정상 구간과 밀집 환경의 Beacon 수를 비교하세요.", beaconBin: 0, severity: "neutral", alerts: 0,
          evidence: ["센서 · 기존 BSSID 4개", "센서 · 신규 BSSID 0개", "센서 · 같은 BSSID의 수신 간격 약 102ms"],
          states: { client: "normal", "real-ap": "normal", attacker: "idle", sensor: "normal" },
          links: [link("real-ap", "client", "normal", "Beacon"), link("real-ap", "sensor", "normal", "기준선 관측")],
          packet: packet("real-ap", "client", "BEACON", "normal"),
          event: event("Beacon 관측", "normal", "관측 센서", "기존 BSSID 반복", "정상 예시"),
          packetFields: { "SSID": "Campus_WiFi", "Beacon Interval": "100 TU (102.4ms)" }
        },
        {
          label: "초기 관측", kicker: "신규 BSSID 증가", title: "처음 보는 BSSID가 한 구간에 몰려 나타납니다",
          description: "3–4초 구간에서 기존 BSSID 4개와 처음 관측한 BSSID 33개가 함께 보입니다.",
          plain: "평소 보던 네트워크 사이에 새로 보이는 이름이 빠르게 늘어납니다.",
          focus: "관측된 BSSID 전체와 이 구간에서 처음 본 BSSID를 구분하세요.", beaconBin: 3, severity: "medium", alerts: 0,
          evidence: ["센서 · 초당 Beacon 184개", "센서 · 신규 BSSID 33개", "센서 · 여러 BSSID에서 같은 Beacon 설정 반복"],
          states: { client: "normal", "real-ap": "normal", attacker: "warning", sensor: "warning" },
          links: [link("real-ap", "client", "normal", "정상 Beacon"), link("attacker", "sensor", "warning", "새 BSSID 관측")],
          packet: packet("attacker", "sensor", "BEACON", "warning"),
          event: event("신규 BSSID 관측", "warning", "관측 센서", "1초 동안 33개 첫 관측", "관찰 중"),
          packetFields: { "예시 SSID": "Guest_Demo_01", "Beacon Interval": "100 TU (102.4ms)" }
        },
        {
          label: "Beacon 급증", kicker: "복합 지표 비교", title: "Beacon 수가 늘고 여러 BSSID의 설정이 반복됩니다",
          description: "4–5초 구간에서 Beacon 742개를 관측합니다. BSSID 42개 중 38개에서 지원 전송률과 보안 정보가 일치합니다.",
          plain: "새 이름이 몰려 나온 직후 Beacon이 급증하고, 주소가 다른데도 세부 설정이 반복됩니다.",
          focus: "PPS가 비슷한 정상 밀집 예시와 신규 BSSID, 설정 일치 비율을 비교하세요.", beaconBin: 4, severity: "high", alerts: 1,
          evidence: ["센서 · 초당 Beacon 742개", "센서 · 3–5초 동안 신규 BSSID 누적 38개", "센서 · 42개 BSSID 중 38개에서 선택한 IE 설정 일치", "센서 · Guest_Demo_01의 한 BSSID에서 수신 간격 중앙값 약 54ms"],
          states: { client: "warning", "real-ap": "normal", attacker: "danger", sensor: "warning" },
          links: [link("attacker", "client", "attack", "브로드캐스트 Beacon"), link("attacker", "sensor", "attack", "Beacon 급증"), link("real-ap", "client", "normal", "정상 Beacon")],
          packet: packet("attacker", "client", "BEACON", "attack"),
          event: event("Beacon 급증", "warning", "관측 센서", "초당 742개 · 신규 BSSID 5개 추가", "의심"),
          packetFields: { "예시 SSID": "Guest_Demo_01", "Beacon Interval": "100 TU (102.4ms)", "비교한 IE": "지원 전송률 · 보안 정보(RSN)" }
        },
        {
          label: "기기 영향", kicker: "센서와 기기 관찰", title: "Wi‑Fi 목록에 낯선 이름이 늘어날 수 있습니다",
          description: "주변 기기는 Beacon을 받아 이름을 목록에 표시할 수 있습니다. 실제 접속과 통신 여부는 기기에서 따로 확인합니다.",
          plain: "검색 목록이 복잡해지면 평소 쓰던 네트워크를 찾기 어려울 수 있습니다.",
          focus: "센서의 프레임 관측과 사용자 기기에서 확인한 현상을 구분하세요.", beaconBin: 5, severity: "high", alerts: 1,
          evidence: ["센서 · 5–6초 구간에서 Beacon 681개, 신규 BSSID 0개", "기기에서 확인할 항목 · 낯선 이름 증가와 정상 네트워크 검색 지연", "별도 계측 항목 · 채널 점유율과 기기 처리 부담"],
          states: { client: "warning", "real-ap": "normal", attacker: "danger", sensor: "warning" },
          links: [link("attacker", "client", "attack", "브로드캐스트 Beacon"), link("attacker", "sensor", "attack", "반복 관측"), link("real-ap", "client", "normal", "정상 Beacon")],
          packet: packet("attacker", "client", "BEACON", "attack"),
          event: event("Beacon 반복 관측", "warning", "관측 센서", "기존에 관측한 BSSID에서 급증이 이어짐", "의심"),
          packetFields: { "프레임 종류": "Beacon", "수신 주소": "브로드캐스트" }
        },
        {
          label: "탐지·방어", kicker: "WIDS/WIPS & RRM 대응", title: "복합 지표(S4)로 탐지하고 허용 목록·Rate-Limit·채널 전환으로 대응합니다",
          description: "기준선 대비 Beacon 급증, 단시간 신규 BSSID 집중, 동일 IE 지문 반복으로 S4를 판정하고 인가 BSSID 허용 목록·WIPS 억제·깨끗한 채널(CH 11) 대피를 적용합니다.",
          plain: "가짜 와이파이 신호를 탐지해 목록에서 걸러내고, 정상 네트워크는 혼잡 없는 채널로 옮겨 통신을 유지합니다.",
          focus: "세 탐지 지표(PPS·신규 BSSID·IE 일치율)가 허용 목록·WIPS Rate-Limit·RRM 채널 전환 방어로 어떻게 이어지는지 확인하세요.", beaconBin: 7, severity: "resolved", alerts: 0,
          evidence: ["WIDS S4 판정 · PPS 급증 + 3–5초 신규 BSSID 38개 + IE 설정 일치", "인가 BSSID/OUI 허용 목록 적용 및 비인가 BSSID 격리", "WIPS Rate-Limit 억제 및 RRM 회피 채널 전환으로 정상 통신 복구"],
          states: { client: "defense", "real-ap": "defense", attacker: "danger", sensor: "defense" },
          links: [link("real-ap", "client", "defense", "깨끗한 채널 유지"), link("sensor", "attacker", "defense", "비인가 격리·억제")],
          packet: packet("real-ap", "client", "CH 11", "defense"),
          event: event("S4 탐지 · 방어 적용", "defense", "WIDS/WIPS", "허용 목록 · Rate-Limit · RRM 대피", "대응 완료"),
          packetFields: { "Detection": "S4 / S4-burst", "Allowlist": "인가 BSSID 고정", "RRM Channel": "CH 6 → CH 11" }
        }
      ]
    },
    {
      id: "karma",
      icon: "🎭",
      shortName: "KARMA",
      title: "KARMA 공격",
      english: "KARMA Attack",
      layer: "802.11 관리 프레임 · Probe 위장",
      summary: "클라이언트가 예전에 사용한 와이파이를 찾는 Directed Probe Request에 공격자의 AP가 모두 응답해 자동 연결을 유도하는 과정을 확인합니다.",
      learning: {
        estimatedMinutes: 4,
        objectives: ["Directed Probe Request가 노출하는 저장 네트워크(PNL) 이해하기", "사전 Beacon 없이 여러 SSID에 응답하는 KARMA AP(S5) 찾기", "Open 자동 연결 해제와 MAC 랜덤화로 방어하기"],
        checkpoint: {
          prompt: "KARMA AP를 의심할 수 있는 행동은 무엇인가요?",
          options: [
            { id: "a", label: "하나의 등록된 SSID에만 정상적으로 응답합니다." },
            { id: "b", label: "클라이언트가 묻는 여러 저장 SSID에 같은 AP가 모두 응답합니다." },
            { id: "c", label: "암호화된 데이터 프레임을 전달합니다." }
          ],
          correctOptionId: "b",
          explanation: "서로 다른 저장 네트워크 이름에 같은 AP가 연속으로 응답하면 클라이언트가 찾는 모든 네트워크인 척하는 KARMA 동작일 가능성이 큽니다.",
          reviewPhaseIndex: 2
        }
      },
      technical: "통제된 여러 SSID로 Probe를 보냈을 때 하나의 BSSID가 서로 무관한 이름에 반복 응답하는지 확인합니다. 광고하지 않던 SSID에 즉시 Probe Response를 보내는 패턴이 핵심입니다.",
      baseAps: 4,
      nodes: [
        { id: "client", role: "client", icon: "📱", label: "사용자 기기", detail: "저장 네트워크 탐색" },
        { id: "real-ap", role: "real-ap", icon: "☁️", label: "저장된 네트워크", detail: "Cafe_Free_WiFi" },
        { id: "attacker", role: "attacker", icon: "🎭", label: "KARMA AP", detail: "모든 SSID에 응답" },
        { id: "sensor", role: "sensor", icon: "🔎", label: "WFSAT 센서", detail: "Probe 상관분석" }
      ],
      defense: { name: "자동 연결 해제·MAC 랜덤화", description: "저장된 Open 네트워크의 자동 연결을 끄고 Probe에 기기 고유 정보가 노출되지 않도록 MAC 랜덤화를 사용합니다.", before: "Rogue AP 자동 연결", after: "사용자 확인 후 연결" },
      glossary: [
        { term: "Probe Request", description: "클라이언트가 주변에 특정 와이파이가 있는지 묻는 관리 프레임입니다." },
        { term: "PNL", description: "기기에 저장된 선호 네트워크 목록입니다." },
        { term: "MAC 랜덤화", description: "탐색 과정에서 실제 MAC 대신 임시 주소를 사용하는 기능입니다." }
      ],
      signature: {
        type: "karma-probe",
        kicker: "02.5 · PROBE RESPONSE PATTERN",
        heading: "단말 PNL 탐색과 단일 BSSID 다중 응답 비교",
        title: "하나의 BSSID가 서로 다른 Wi-Fi 이름에 모두 응답할까요?",
        caption: "단계가 진행되면서 기기의 Directed Probe(PNL)가 노출되고, KARMA AP가 사전 광고(Beacon) 없이 모든 SSID에 응답한 뒤 통제 Probe로 정체가 드러나는 흐름을 확인하세요.",
        phases: [
          {
            status: "normal",
            badge: "수동 탐색 (안전)",
            headline: "기기가 주변 AP의 Beacon을 수동으로 대기합니다",
            meta: ["Directed Probe 0건", "MAC 랜덤화 활성"],
            probes: [
              { ssid: "(Wildcard Probe)", status: "normal", responder: "주변 정상 AP만 응답" }
            ],
            responderBssid: "—",
            respondedCount: 0,
            note: "저장된 Wi-Fi 이름을 먼저 말하지 않고 실제 존재하는 AP의 Beacon만 확인하므로 PNL이 노출되지 않습니다."
          },
          {
            status: "warning",
            badge: "PNL 노출 시작",
            headline: "기기가 과거 접속한 Open Wi-Fi 이름을 Directed Probe로 질문합니다",
            meta: ["Directed Probe 3건", "응답 AP 0개 (정상)"],
            probes: [
              { ssid: "Cafe_Free_WiFi", status: "warning", responder: "응답 없음" },
              { ssid: "Library_Guest", status: "warning", responder: "응답 없음" },
              { ssid: "Station_Guest", status: "warning", responder: "응답 없음" }
            ],
            responderBssid: "응답 AP 없음",
            respondedCount: 0,
            note: "자동 연결 설정 때문에 주변에 없는 와이파이 이름을 소리 내어 찾고 있지만, 아직 위장 응답 AP는 없습니다."
          },
          {
            status: "attack",
            badge: "S5 다중 SSID 응답",
            headline: "단일 BSSID(DE:AD:BE:EF:00:01)가 3개 SSID 모두에 4ms 내 응답합니다",
            meta: ["사전 Beacon 없음", "단일 BSSID 3개 SSID 응답"],
            probes: [
              { ssid: "Cafe_Free_WiFi", status: "attack", responder: "DE:AD:BE:EF:00:01 (4ms)" },
              { ssid: "Library_Guest", status: "attack", responder: "DE:AD:BE:EF:00:01 (4ms)" },
              { ssid: "Station_Guest", status: "attack", responder: "DE:AD:BE:EF:00:01 (3ms)" }
            ],
            responderBssid: "DE:AD:BE:EF:00:01",
            respondedCount: 3,
            note: "서로 다른 장소의 Wi-Fi 이름인데도 같은 BSSID가 사전 Beacon 광고 없이 즉시 Probe Response를 보내는 것이 KARMA(S5) 핵심 징후입니다."
          },
          {
            status: "attack",
            badge: "자동 연결 · DHCP 유인",
            headline: "기기가 저장된 Open 네트워크로 착각해 공격자 AP(at0)에 자동 접속합니다",
            meta: ["OPEN 인증 수락", "DHCP 10.0.0.52 / GW 10.0.0.1"],
            probes: [
              { ssid: "Cafe_Free_WiFi", status: "attack", responder: "DE:AD:BE:EF:00:01 · Assoc 수락" },
              { ssid: "Library_Guest", status: "attack", responder: "DE:AD:BE:EF:00:01" },
              { ssid: "Station_Guest", status: "attack", responder: "DE:AD:BE:EF:00:01" }
            ],
            responderBssid: "DE:AD:BE:EF:00:01 (at0)",
            respondedCount: 3,
            note: "사용자 확인 없이 자동 연결된 뒤 공격자의 dnsmasq(at0)에서 IP와 게이트웨이를 받아 트래픽이 공격자를 거치게 됩니다."
          },
          {
            status: "defense",
            badge: "통제 Probe 검증 완료",
            headline: "존재하지 않는 무작위 테스트 SSID 3건에도 거짓 응답해 정체가 확인됩니다",
            meta: ["통제 Probe 3/3 응답", "자동 연결 해제 적용"],
            probes: [
              { ssid: "WFSAT_ProbeTest_A1B2", status: "defense", responder: "DE:AD:BE:EF:00:01 (거짓 응답)" },
              { ssid: "WFSAT_ProbeTest_C3D4", status: "defense", responder: "DE:AD:BE:EF:00:01 (거짓 응답)" },
              { ssid: "WFSAT_ProbeTest_E5F6", status: "defense", responder: "DE:AD:BE:EF:00:01 (거짓 응답)" }
            ],
            responderBssid: "DE:AD:BE:EF:00:01 (탐지됨)",
            respondedCount: 3,
            note: "실제로 없는 이름을 물었는데도 응답하는 통제 Probe 검증으로 KARMA AP를 확정하고, Open Wi-Fi 자동 연결을 해제해 차단합니다."
          }
        ]
      },
      phases: [
        { label: "정상 상태", kicker: "PASSIVE DISCOVERY", title: "기기는 주변 AP의 Beacon을 기다립니다", description: "저장된 네트워크 이름을 먼저 방송하지 않고 실제 존재하는 AP만 확인합니다.", plain: "기기가 먼저 와이파이 이름을 공개하지 않고 주변의 안내 신호를 기다리는 안전한 상태입니다.", focus: "기기가 저장된 SSID를 소리 내어 묻지 않는 수동/Wildcard 탐색 기준 상태를 기억하세요.", severity: "neutral", rate: 22, alerts: 0, evidence: ["Directed Probe 없음 (Wildcard 탐색)", "등록 AP에만 연결", "MAC 랜덤화 활성"], states: { client: "normal", "real-ap": "normal", attacker: "idle", sensor: "normal" }, links: [link("real-ap", "client", "normal", "Beacon"), link("client", "sensor", "normal", "수동 탐색")], packet: packet("real-ap", "client", "BEACON", "normal"), event: event("Passive Scan", "normal", "사용자 기기", "Beacon 기반 네트워크 탐색", "정상"), packetFields: { "Probe": "Wildcard only", "MAC": "Randomized", "Auto Join": "Disabled" } },
        { label: "공격 준비", kicker: "PNL DISCLOSURE", title: "기기가 저장된 네트워크 이름을 질문합니다", description: "자동 연결 설정 때문에 주변에 Cafe_Free_WiFi·Library_Guest 등이 있는지 Directed Probe Request로 묻습니다.", plain: "기기가 예전에 연결했던 와이파이 이름을 주변에 소리 내어 물어봅니다.", focus: "클라이언트의 Directed Probe Request로 과거 접속한 Wi-Fi 목록(PNL)이 주변에 노출되는 점을 보세요.", severity: "medium", rate: 47, alerts: 2, evidence: ["특정 SSID가 포함된 Directed Probe 3건", "동일 기기에서 여러 저장 SSID(PNL) 노출", "Open 네트워크 자동 연결 설정 활성"], states: { client: "warning", "real-ap": "idle", attacker: "warning", sensor: "warning" }, links: [link("client", "attacker", "warning", "Cafe_Free_WiFi?"), link("client", "sensor", "warning", "PNL 노출")], packet: packet("client", "attacker", "PROBE?", "warning"), event: event("Directed Probe", "warning", "DA:7A:xx:xx:12:34", "Cafe_Free_WiFi 외 2개 탐색", "의심"), packetFields: { "SSID": "Cafe_Free_WiFi 외 2개", "Probe Type": "Directed", "Privacy": "PNL exposed" } },
        { label: "공격 진행", kicker: "ANY SSID RESPONSE · S5", title: "KARMA AP가 모든 질문에 ‘여기 있다’고 답합니다", description: "사전 Beacon 광고도 없던 서로 다른 3개 이상의 SSID 요청에 단일 BSSID가 즉시 Probe Response를 전송합니다.", plain: "공격자의 AP가 어떤 와이파이 이름을 물어봐도 자기 자신이 그 와이파이라고 거짓말합니다.", focus: "서로 무관한 3개 SSID 요청에 같은 BSSID(DE:AD:BE:EF:00:01)가 모두 응답하는 S5 패턴을 주목하세요.", severity: "high", rate: 188, alerts: 18, aps: 5, evidence: ["단일 BSSID가 서로 다른 3개 이상 SSID에 응답 (S5)", "Probe 후 평균 4ms 안에 즉시 응답", "응답 SSID가 사전 Beacon 목록에 없음"], states: { client: "warning", "real-ap": "idle", attacker: "danger", sensor: "warning" }, links: [link("client", "attacker", "warning", "여러 Probe"), link("attacker", "client", "attack", "모든 SSID 응답"), link("attacker", "sensor", "attack", "S5 다중 응답")], packet: packet("attacker", "client", "YES!", "attack"), event: event("KARMA Response (S5)", "attack", "DE:AD:BE:EF:00:01", "3개 이상 저장 SSID에 동일 BSSID 응답", "위험"), packetFields: { "Responded SSID": "3+ (Cafe / Library / Station)", "BSSID": "DE:AD:BE:EF:00:01", "Latency": "4ms" } },
        { label: "영향 발생", kicker: "AUTO ASSOCIATION", title: "기기가 공격자의 AP에 자동 연결됩니다", description: "저장된 Open 네트워크와 이름이 같다고 판단한 기기가 인증 없이 접속해 공격자 DHCP(at0)에서 IP를 받습니다.", plain: "기기는 익숙한 와이파이라고 착각해 사용자의 확인 없이 공격자에게 연결됩니다.", focus: "사용자 개입 없이 Association과 DHCP 할당(10.0.0.x)까지 자동으로 이어지는 위험을 확인하세요.", severity: "critical", rate: 126, alerts: 29, aps: 5, evidence: ["미등록 BSSID에 자동 Association", "Open 네트워크 인증 없이 연결 수락", "Gateway와 DNS가 공격자(10.0.0.1)로 변경"], states: { client: "danger", "real-ap": "idle", attacker: "danger", sensor: "danger" }, links: [link("client", "attacker", "attack", "자동 연결"), link("attacker", "sensor", "warning", "Rogue Gateway")], packet: packet("client", "attacker", "ASSOC", "attack"), event: event("Auto Association", "attack", "사용자 기기", "KARMA AP(at0) 연결 및 DHCP 할당", "심각"), packetFields: { "Association": "DE:AD:BE:EF:00:01", "Security": "OPEN", "Gateway": "10.0.0.1 (at0)" } },
        { label: "탐지·대응", kicker: "ACTIVE PROBE & DEFENSE", title: "통제 Probe로 정체를 확정하고 자동 연결 해제·MAC 랜덤화로 차단합니다", description: "센서는 존재하지 않는 테스트 SSID(WFSAT_ProbeTest_*)로 거짓 응답을 검증하고, 단말은 Open 자동 연결 해제와 MAC 랜덤화를 적용합니다.", plain: "없는 와이파이 이름을 물어봐서 거짓말쟁이 AP를 잡아내고, 기기가 더 이상 이름을 먼저 부르거나 자동 연결하지 않게 막습니다.", focus: "통제 Probe 능동 검증과 단말 방어(Open 자동 연결 해제 · MAC 랜덤화)의 효과를 연결해 보세요.", severity: "resolved", rate: 35, alerts: 1, aps: 4, evidence: ["무작위 통제 Probe SSID 3개 모두 거짓 응답 확인", "Open 자동 연결 해제로 Wildcard 탐색 전환 (PNL 미노출)", "MAC 랜덤화(임시 LAA)로 고유 기기 식별 차단"], states: { client: "defense", "real-ap": "normal", attacker: "danger", sensor: "defense" }, links: [link("sensor", "attacker", "defense", "통제 Probe 검증"), link("client", "sensor", "defense", "자동연결 해제·LAA")], packet: packet("sensor", "attacker", "TEST", "defense"), event: event("KARMA Blocked", "defense", "WFSAT", "통제 Probe 확정 · 자동연결 해제", "대응 완료"), packetFields: { "Detection": "S5 + Controlled Probe (3/3)", "Auto Join": "Disabled (Wildcard)", "MAC": "Randomized (LAA)" } }
      ]
    },
    {
      id: "arp-spoofing",
      icon: "🔀",
      shortName: "ARP 스푸핑",
      title: "ARP 스푸핑 공격",
      english: "ARP Spoofing",
      layer: "LAN · ARP (L2/L3)",
      summary: "ARP에 인증이 없다는 점을 악용해 피해자·게이트웨이 양쪽의 ARP 테이블을 공격자 MAC으로 덮어쓰고, 통신을 끊지 않은 채 중간에서 트래픽을 가로채는(MITM) 과정을 확인합니다.",
      arpLearning: {
        hosts: 3,
        frames: [
          { phase: 0, time: "0.318초", frameNo: 21, kind: "정상 ARP Reply", target: "피해 단말 ← 192.168.10.1", mac: "AA:BB:CC:00:00:01", verdict: "정상 기준 (게이트웨이)", tone: "normal" },
          { phase: 0, time: "0.342초", frameNo: 24, kind: "정상 ARP Reply", target: "게이트웨이 ← 192.168.10.24", mac: "11:22:33:00:00:24", verdict: "정상 기준 (단말)", tone: "normal" },
          { phase: 1, time: "3.904초", frameNo: 49, kind: "ARP Request (스캔)", target: "공격자 → 192.168.10.1 / .24", mac: "DE:AD:BE:EF:77:01", verdict: "LAN IP·MAC 수집", tone: "warning" },
          { phase: 2, time: "8.621초", frameNo: 103, kind: "위조 ARP Reply", target: "피해 단말 ← \"192.168.10.1은 나\"", mac: "DE:AD:BE:EF:77:01", verdict: "게이트웨이 MAC 충돌", tone: "attack" },
          { phase: 2, time: "8.639초", frameNo: 105, kind: "위조 ARP Reply", target: "게이트웨이 ← \"192.168.10.24는 나\"", mac: "DE:AD:BE:EF:77:01", verdict: "단말 MAC 충돌", tone: "attack" },
          { phase: 3, time: "10.640초", frameNo: 131, kind: "위조 ARP 재주입", target: "단말·게이트웨이 ← 2초 주기 갱신", mac: "DE:AD:BE:EF:77:01", verdict: "양방향 MITM 유지 (TTL -1)", tone: "attack" },
          { phase: 4, time: "14.210초", frameNo: 168, kind: "정상 ARP 복구", target: "피해 단말 ← 192.168.10.1 복원", mac: "AA:BB:CC:00:00:01", verdict: "게이트웨이 MAC 복원", tone: "normal" },
          { phase: 4, time: "14.235초", frameNo: 170, kind: "정상 ARP 복구", target: "게이트웨이 ← 192.168.10.24 복원", mac: "11:22:33:00:00:24", verdict: "정적 ARP · DAI 보호", tone: "normal" }
        ]
      },
      learning: {
        estimatedMinutes: 4,
        objectives: [
          "ARP에 인증이 없어 양쪽 ARP 테이블이 덮어씌워지는 원리 이해하기",
          "인터넷이 끊기지 않는데도 중간자(MITM)가 성립하는 이유(ip_forward·TTL) 파악하기",
          "동일 IP–다중 MAC 충돌 탐지와 정적 ARP·DAI 방어 연결하기"
        ],
        checkpoint: {
          prompt: "ARP 스푸핑을 가장 직접적으로 보여 주는 네트워크 변화는 무엇인가요?",
          options: [
            { id: "a", label: "게이트웨이 IP는 그대로인데 대응하는 MAC 주소가 공격자 장치의 MAC으로 바뀝니다." },
            { id: "b", label: "단말이 처음 통신할 때 브로드캐스트로 ARP Request를 한 번 전송합니다." },
            { id: "c", label: "단말의 IP 주소와 서브넷 마스크가 기존과 동일하게 유지됩니다." }
          ],
          correctOptionId: "a",
          explanation: "ARP는 요청 여부를 확인하지 않기 때문에 위조 ARP Reply만으로도 게이트웨이 IP에 연결된 MAC 주소가 공격자 MAC으로 바뀝니다. 이 매핑 변경이 양방향 트래픽을 공격자로 우회시키는 핵심 징후입니다.",
          reviewPhaseIndex: 2
        }
      },
      technical: "ARP(RFC 826)는 요청(Request)을 보낸 적이 없어도 응답(Reply)을 수락하는 무상태·비인증 프로토콜입니다. 공격자가 단말과 게이트웨이 양쪽에 위조 ARP Reply를 반복 주입하고 ip_forward=1을 켜두면, 양방향 트래픽이 공격자를 경유하면서도 통신이 유지됩니다(패킷 TTL 1 감소). 센서는 동일 IP의 MAC 변경, Unsolicited ARP 급증, OUI 불일치를 탐지합니다.",
      baseAps: 3,
      nodes: [
        { id: "client", role: "client", icon: "💻", label: "피해 클라이언트", detail: "192.168.10.24" },
        { id: "real-ap", role: "real-ap", icon: "🌐", label: "공유기(게이트웨이)", detail: "192.168.10.1" },
        { id: "attacker", role: "attacker", icon: "🔀", label: "중간자 공격자", detail: "192.168.10.77" },
        { id: "sensor", role: "sensor", icon: "🔎", label: "LAN ARP 감시", detail: "IP–MAC 매핑 감시" }
      ],
      defense: {
        name: "정적 ARP · DAI · HTTPS",
        description: "단말은 중요 게이트웨이 매핑을 정적 ARP로 고정하고, 스위치는 Dynamic ARP Inspection(DAI)으로 위조 ARP Reply를 차단합니다. 종단간 HTTPS/TLS는 중계되더라도 내용 노출을 막습니다.",
        before: "양쪽 ARP 오염 · 공격자 경유",
        after: "위조 ARP 차단 · 직접 통신"
      },
      glossary: [
        { term: "ARP", description: "같은 LAN에서 IP 주소에 해당하는 물리 주소(MAC)를 물어보고 응답받는 프로토콜입니다. 별도의 인증 절차가 없습니다." },
        { term: "ARP 캐시(테이블)", description: "각 기기가 최근 확인한 IP–MAC 대응표를 임시 저장해 두는 표입니다. 새 ARP Reply가 오면 기존 값을 덮어씁니다." },
        { term: "Unsolicited / Gratuitous ARP", description: "누구도 묻지 않았는데 일방적으로 ‘이 IP는 내 MAC’이라고 알리는 ARP 응답입니다. 스푸핑에 자주 악용됩니다." },
        { term: "IP 포워딩 (ip_forward)", description: "자신에게 온 패킷을 버리지 않고 원래 목적지로 전달(중계)하는 기능입니다. 공격자가 MITM 중 인터넷 끊김을 숨기려고 켭니다." },
        { term: "중간자 공격 (MITM)", description: "통신하는 두 장치 사이에 몰래 끼어들어 오가는 패킷을 엿보거나 변조하는 공격입니다." },
        { term: "정적 ARP · DAI", description: "단말에 게이트웨이 MAC을 수동 고정(정적 ARP)하거나, 스위치가 DHCP 기록과 다른 ARP Reply를 차단(DAI)하는 방어입니다." }
      ],
      signature: {
        type: "arp-cache",
        kicker: "02.5 · ARP CACHE & ROUTE",
        heading: "단말·게이트웨이 ARP 테이블과 패킷 경로 비교",
        title: "양쪽 ARP 캐시가 어떻게 덮어씌워질까요?",
        caption: "같은 공유기(LAN)에 연결된 단말과 게이트웨이는 서로의 MAC 주소를 ARP 테이블에 저장합니다. 단계를 넘기며 양쪽 테이블과 실제 패킷 경로(TTL)가 어떻게 바뀌는지 확인하세요.",
        devices: {
          client: { label: "피해 클라이언트", ip: "192.168.10.24", mac: "11:22:33:00:00:24" },
          gateway: { label: "공유기(게이트웨이)", ip: "192.168.10.1", mac: "AA:BB:CC:00:00:01" },
          attacker: { label: "중간자 공격자", ip: "192.168.10.77", mac: "DE:AD:BE:EF:77:01" }
        },
        phases: [
          {
            routeLabel: "피해 단말 ──▶ 공유기(게이트웨이) ──▶ 외부 서버",
            routeStatus: "normal",
            routeBadge: "직접 통신",
            ttl: "TTL 63 (정상 1홉)",
            forwardState: "공격자 비활성",
            clientEntry: { ip: "192.168.10.1", targetLabel: "게이트웨이", mac: "AA:BB:CC:00:00:01", expectedMac: "AA:BB:CC:00:00:01", state: "normal", badge: "정상" },
            gatewayEntry: { ip: "192.168.10.24", targetLabel: "피해 단말", mac: "11:22:33:00:00:24", expectedMac: "11:22:33:00:00:24", state: "normal", badge: "정상" },
            relationSymbol: "⇄",
            note: "단말은 공유기의 진짜 MAC(:00:01)을, 공유기는 단말의 진짜 MAC(:00:24)을 기억하고 있어 서로 직접 통신합니다."
          },
          {
            routeLabel: "피해 단말 ──▶ 공유기(게이트웨이) ──▶ 외부 서버",
            routeStatus: "warning",
            routeBadge: "공격자 LAN 스캔",
            ttl: "TTL 63 (직접 통신 유지)",
            forwardState: "ARP Who-has 수집 중",
            clientEntry: { ip: "192.168.10.1", targetLabel: "게이트웨이", mac: "AA:BB:CC:00:00:01", expectedMac: "AA:BB:CC:00:00:01", state: "normal", badge: "정상 유지" },
            gatewayEntry: { ip: "192.168.10.24", targetLabel: "피해 단말", mac: "11:22:33:00:00:24", expectedMac: "11:22:33:00:00:24", state: "normal", badge: "정상 유지" },
            relationSymbol: "?",
            note: "공격자가 같은 LAN에서 ARP Request를 보내 피해 단말(.24)과 게이트웨이(.1)의 실제 IP–MAC 쌍을 먼저 파악합니다."
          },
          {
            routeLabel: "공격자 ──▶ 단말 & 공유기 (양방향 위조 ARP Reply 주입)",
            routeStatus: "attack",
            routeBadge: "양쪽 ARP 오염",
            ttl: "매핑 덮어쓰기 진행",
            forwardState: "Unsolicited Reply 주입",
            clientEntry: { ip: "192.168.10.1", targetLabel: "게이트웨이", mac: "DE:AD:BE:EF:77:01", expectedMac: "AA:BB:CC:00:00:01", state: "poisoned", badge: "공격자 MAC으로 변조" },
            gatewayEntry: { ip: "192.168.10.24", targetLabel: "피해 단말", mac: "DE:AD:BE:EF:77:01", expectedMac: "11:22:33:00:00:24", state: "poisoned", badge: "공격자 MAC으로 변조" },
            relationSymbol: "⚠",
            note: "요청 없이 보낸 위조 ARP Reply를 양쪽이 그대로 믿어, 단말은 게이트웨이를, 공유기는 단말을 모두 공격자 MAC(DE:AD:BE:EF:77:01)으로 덮어씁니다."
          },
          {
            routeLabel: "피해 단말 ──▶ 공격자(엿보기·중계) ──▶ 공유기 ──▶ 외부 서버",
            routeStatus: "attack",
            routeBadge: "MITM 중계 중",
            ttl: "TTL 62 (-1 홉 증가)",
            forwardState: "ip_forward=1 활성",
            clientEntry: { ip: "192.168.10.1", targetLabel: "게이트웨이", mac: "DE:AD:BE:EF:77:01", expectedMac: "AA:BB:CC:00:00:01", state: "poisoned", badge: "오염 유지 (2초 재주입)" },
            gatewayEntry: { ip: "192.168.10.24", targetLabel: "피해 단말", mac: "DE:AD:BE:EF:77:01", expectedMac: "11:22:33:00:00:24", state: "poisoned", badge: "오염 유지 (2초 재주입)" },
            relationSymbol: "🔀",
            note: "공격자가 ip_forward를 켜 양방향 패킷을 대신 전달하므로 피해자는 인터넷 끊김을 느끼지 못하지만, 모든 왕복 트래픽이 공격자를 거칩니다(TTL 63 → 62)."
          },
          {
            routeLabel: "피해 단말 ──▶ 공유기(게이트웨이) ──▶ 외부 서버",
            routeStatus: "defense",
            routeBadge: "직접 경로 복구",
            ttl: "TTL 63 (정상 복원)",
            forwardState: "위조 ARP 차단",
            clientEntry: { ip: "192.168.10.1", targetLabel: "게이트웨이", mac: "AA:BB:CC:00:00:01", expectedMac: "AA:BB:CC:00:00:01", state: "protected", badge: "정적 ARP 고정" },
            gatewayEntry: { ip: "192.168.10.24", targetLabel: "피해 단말", mac: "11:22:33:00:00:24", expectedMac: "11:22:33:00:00:24", state: "protected", badge: "DAI 검증 보호" },
            relationSymbol: "✓",
            note: "정상 ARP 재전송으로 원래 MAC 매핑을 복원하고, 정적 ARP와 스위치 DAI를 적용해 허가되지 않은 ARP Reply를 차단합니다."
          }
        ]
      },
      phases: [
        {
          label: "정상 상태", kicker: "DIRECT ROUTE",
          title: "단말이 공유기(게이트웨이)와 직접 통신합니다",
          description: "단말과 공유기의 ARP 테이블에 서로의 실제 MAC 주소가 정확히 기록되어 있습니다.",
          plain: "내 노트북의 인터넷 데이터가 공격자를 거치지 않고 공유기로 바로 전달되는 정상 상태입니다.",
          focus: "공격 전 단말과 공유기가 기억하는 원래 MAC 주소와 TTL(63)을 먼저 확인하세요.",
          severity: "neutral", rate: 4, alerts: 0,
          evidence: ["단말 ARP 테이블: 192.168.10.1 → AA:BB:CC:00:00:01 (정상)", "공유기 ARP 테이블: 192.168.10.24 → 11:22:33:00:00:24 (정상)", "요청 없는 ARP Reply 없음 · 직접 통신(TTL 63)"],
          states: { client: "normal", "real-ap": "normal", attacker: "idle", sensor: "normal" },
          links: [link("client", "real-ap", "normal", "직접 통신"), link("client", "sensor", "normal", "ARP 기준선")],
          packet: packet("client", "real-ap", "DATA", "normal"),
          event: event("ARP Baseline", "normal", "192.168.10.1", "Gateway ↔ AA:BB:CC:00:00:01 일치", "정상"),
          packetFields: { "Gateway IP": "192.168.10.1", "Gateway MAC": "AA:BB:CC:00:00:01", "Client MAC": "11:22:33:00:00:24", "Route": "Direct (TTL 63)" }
        },
        {
          label: "공격 준비", kicker: "ARP DISCOVERY",
          title: "공격자가 같은 LAN의 피해자와 공유기를 찾습니다",
          description: "공격자는 같은 공유기 네트워크 안에서 ARP Request를 보내 피해 단말과 게이트웨이의 IP·MAC을 수집합니다.",
          plain: "같은 와이파이/LAN에 들어온 공격자가 누구의 주소록을 속일지 주변 기기 목록을 살피는 단계입니다.",
          focus: "공격자가 ARP Request(Who has?)로 대상 IP와 MAC을 파악하는 움직임을 확인하세요.",
          severity: "low", rate: 18, alerts: 0,
          evidence: ["새 호스트(192.168.10.77)가 LAN 대역 ARP Request 연속 전송", "피해 단말(.24)과 공유기(.1)의 실제 MAC 주소 확보", "아직 양쪽 ARP 테이블은 정상 유지"],
          states: { client: "normal", "real-ap": "normal", attacker: "warning", sensor: "normal" },
          links: [link("client", "real-ap", "normal", "직접 통신"), link("attacker", "real-ap", "warning", "Who has .1?"), link("attacker", "client", "warning", "Who has .24?")],
          packet: packet("attacker", "real-ap", "ARP REQ", "warning"),
          event: event("ARP Scan", "warning", "192.168.10.77", "LAN 호스트 IP–MAC 연속 질의", "관찰"),
          packetFields: { "Operation": "ARP Request (1)", "Sender": "192.168.10.77 (DE:AD:BE:EF:77:01)", "Targets": "192.168.10.1, 192.168.10.24" }
        },
        {
          label: "양방향 위조", kicker: "POISONED REPLY",
          title: "위조 ARP Reply가 단말과 공유기 양쪽을 덮어씁니다",
          description: "ARP에 인증이 없다는 점을 이용해 단말에게는 ‘공유기=나’, 공유기에게는 ‘단말=나’라는 위조 ARP Reply를 보냅니다.",
          plain: "공격자가 단말과 공유기 양쪽의 주소록을 모두 자기 주소로 몰래 고쳐 적어 놓습니다.",
          focus: "단말뿐 아니라 공유기 ARP 테이블까지 동시에 공격자 MAC으로 바뀌는 양방향 오염을 보세요.",
          severity: "high", rate: 42, alerts: 2,
          evidence: ["단말 ARP 오염: 192.168.10.1 → DE:AD:BE:EF:77:01", "공유기 ARP 오염: 192.168.10.24 → DE:AD:BE:EF:77:01", "요청(Request) 없는 Unsolicited ARP Reply 반복 주입"],
          states: { client: "warning", "real-ap": "warning", attacker: "danger", sensor: "warning" },
          links: [link("attacker", "client", "attack", "공유기=내 MAC"), link("attacker", "real-ap", "attack", "단말=내 MAC"), link("attacker", "sensor", "attack", "MAC 충돌 감지")],
          packet: packet("attacker", "client", "ARP REPLY", "attack"),
          event: event("ARP Poisoning", "attack", "192.168.10.77", "단말·공유기 매핑 → DE:AD:BE:EF:77:01", "위험"),
          packetFields: { "Operation": "ARP Reply (2)", "To Victim": "192.168.10.1 is at DE:AD:BE:EF:77:01", "To Gateway": "192.168.10.24 is at DE:AD:BE:EF:77:01", "Unsolicited": "Yes" }
        },
        {
          label: "중간자 가로채기", kicker: "MAN-IN-THE-MIDDLE",
          title: "양방향 트래픽이 공격자를 거쳐 중계됩니다",
          description: "공격자는 ip_forward를 켜 패킷을 원래 목적지로 넘겨 주므로 인터넷이 끊기지 않지만, 왕복 패킷을 모두 엿볼 수 있습니다.",
          plain: "사용자는 인터넷이 평소처럼 잘 된다고 느끼지만, 주고받는 모든 데이터가 공격자 컴퓨터를 먼저 지나갑니다.",
          focus: "통신이 유지된 채 경로만 공격자로 꺾이고, 홉이 1개 늘어 TTL이 63에서 62로 줄어드는 점을 보세요.",
          severity: "critical", rate: 28, alerts: 2,
          evidence: ["단말 ↔ 공격자 ↔ 공유기 양방향 중계(ip_forward=1)", "중간 홉 추가로 패킷 TTL 감소 (63 → 62)", "캐시 만료를 막기 위해 2초마다 위조 ARP Reply 재주입"],
          states: { client: "danger", "real-ap": "warning", attacker: "danger", sensor: "danger" },
          links: [link("client", "attacker", "attack", "요청 가로채기"), link("attacker", "real-ap", "attack", "중계(ip_forward)"), link("sensor", "attacker", "warning", "MITM 경유 추적")],
          packet: packet("client", "attacker", "DATA", "attack"),
          event: event("MITM Active", "attack", "피해 클라이언트", "모든 왕복 트래픽 → 공격자 경유 (TTL 62)", "심각"),
          packetFields: { "Next Hop": "DE:AD:BE:EF:77:01", "ip_forward": "1 (Enabled)", "Observed TTL": "62 (Baseline 63)", "Re-poison": "Every 2s" }
        },
        {
          label: "탐지·대응", kicker: "MAPPING RESTORED",
          title: "MAC 충돌을 탐지하고 정상 경로와 방어를 적용합니다",
          description: "동일 IP에 두 MAC이 번갈아 보고되는 패턴을 감지해 정상 ARP로 복원하고, 정적 ARP·DAI로 위조 응답을 차단합니다.",
          plain: "주소록을 원래 공유기 주소로 되돌리고, 앞으로 거짓 주소 안내는 아예 받지 않도록 잠급니다.",
          focus: "탐지 단서(IP–MAC 변경)가 어떤 방어(정적 ARP·DAI·HTTPS)로 이어지는지 연결해 보세요.",
          severity: "resolved", rate: 5, alerts: 0,
          evidence: ["동일 IP의 MAC 변경 및 OUI 불일치로 공격 판정", "정상 ARP 재전송으로 양쪽 캐시 원복 (TTL 63 복귀)", "정적 ARP(단말) · DAI(스위치) 적용으로 위조 Reply 차단"],
          states: { client: "defense", "real-ap": "defense", attacker: "danger", sensor: "defense" },
          links: [link("client", "real-ap", "defense", "직접 경로 복구"), link("sensor", "attacker", "defense", "위조 ARP 차단")],
          packet: packet("client", "real-ap", "STATIC ARP", "defense"),
          event: event("ARP Restored", "defense", "LAN 감시", "신뢰 MAC 복원 · 정적 ARP/DAI 적용", "대응 완료"),
          packetFields: { "Detection": "IP–MAC Conflict", "Gateway MAC": "AA:BB:CC:00:00:01 (Restored)", "Defense": "Static ARP + DAI + TLS" }
        }
      ]
    },
    {
      id: "wps",
      icon: "🔐",
      shortName: "WPS 공격",
      title: "WPS PIN 공격",
      english: "WPS Attack",
      layer: "AP 설정 · WPS",
      summary: "공유기의 WPS(Wi-Fi Protected Setup) 8자리 PIN이 앞 4자리·뒤 3자리로 나뉘어 검증되는 설계 약점과 EAP-WSC(M1~M8) 반복 실패(WSC_NACK)를 통한 탐지·잠금 방어를 단계별로 확인합니다.",
      wpsLearning: {
        aps: 2,
        frames: [
          { phase: 0, time: "0.100초", msg: "Beacon (WPS IE)", direction: "WPS 공유기 → Broadcast", detail: "WPS State=Configured · AP Setup Locked=No", verdict: "WPS 활성 (정상)", tone: "normal" },
          { phase: 0, time: "0.450초", msg: "WSC_Start → M1~M8 → WSC_Done", direction: "정상 기기 ↔ WPS 공유기", detail: "정상 1회 등록 완료 (실패 반복 없음)", verdict: "정상 등록 예시", tone: "normal" },
          { phase: 1, time: "2.120초", msg: "Probe Req / Resp (wash)", direction: "WPS 스캐너 ↔ WPS 공유기", detail: "Home_WiFi (CH 6) · WPS v2.0 · Locked=No 식별", verdict: "대상 탐색", tone: "warning" },
          { phase: 2, time: "4.205초", msg: "EAP-WSC M1~M4 → WSC_NACK", direction: "공격자 ↔ WPS 공유기", detail: "PIN 시도 #1 · 앞 4자리 불일치 (Config Error 18)", verdict: "인증 거절", tone: "warning" },
          { phase: 2, time: "4.680초", msg: "EAP-WSC M1~M4 → WSC_NACK", direction: "공격자 ↔ WPS 공유기", detail: "PIN 시도 #2 · 동일 송신원 연속 실패", verdict: "반복 시도 의심", tone: "warning" },
          { phase: 2, time: "8.910초", msg: "WSC_NACK 폭증 (S6)", direction: "DE:AD:BE:EF:11:07 → AP", detail: "짧은 시간 내 M1~M4 / WSC_NACK 반복 + E-S1/E-S2 수집", verdict: "S6 PIN 대입 탐지", tone: "attack" },
          { phase: 3, time: "11.340초", msg: "EAP-WSC M5 → M6", direction: "공격자 ↔ WPS 공유기", detail: "앞 4자리(1234) 검증 통과 · 뒤 3자리(567) 확정", verdict: "PIN 절반 돌파", tone: "attack" },
          { phase: 3, time: "11.420초", msg: "EAP-WSC M7 → M8 → WSC_Done", direction: "WPS 공유기 → 공격자", detail: "유효 PIN 12345670 확인 → WPA2 PSK 평문 전달", verdict: "WPA PSK 노출", tone: "attack" },
          { phase: 4, time: "14.000초", msg: "Beacon (AP Setup Locked=1)", direction: "WPS 공유기 → Broadcast", detail: "WPS 잠금(Lockout) · 비활성화 적용으로 신규 M1 차단", verdict: "방어 적용 완료", tone: "normal" }
        ]
      },
      learning: {
        estimatedMinutes: 4,
        objectives: [
          "WPS 8자리 PIN이 앞 4자리 + 뒤 3자리(11,000가지)로 나뉘어 검증되는 약점 이해하기",
          "동일 송신원의 EAP-WSC(M1~M4) · WSC_NACK 반복 폭증을 S6 탐지 근거로 파악하기",
          "WPS 비활성화와 AP Setup Lockout 방어가 PIN 대입과 Pixie Dust를 막는 원리 연결하기"
        ],
        checkpoint: {
          prompt: "WPS 공격을 가장 직접적으로 보여 주는 무선 프레임 징후는 무엇인가요?",
          options: [
            { id: "a", label: "정상 클라이언트가 주기적으로 Probe Request를 보냅니다." },
            { id: "b", label: "같은 송신원이 짧은 시간에 EAP-WSC(M1~M4) 인증과 WSC_NACK 거절을 반복 발생시킵니다." },
            { id: "c", label: "AP가 100ms 간격으로 정상 Beacon 프레임을 전송합니다." }
          ],
          correctOptionId: "b",
          explanation: "WPS PIN은 앞 4자리(10,000)와 뒤 3자리(1,000)가 M4·M6 단계에서 따로 검증되어 최대 11,000번 만에 뚫립니다. 한 장치가 짧은 시간에 EAP-WSC M1~M4 교환과 WSC_NACK를 대량 반복하면 PIN 무차별 대입 또는 Pixie Dust 시도의 강한 근거(S6)입니다.",
          reviewPhaseIndex: 2
        }
      },
      technical: "WPS 8자리 PIN은 마지막 1자리가 체크섬이고 앞 4자리(10^4)와 뒤 3자리(10^3)를 EAP-WSC M4·M6에서 분리 검증하므로 전체 경우의 수가 1억이 아닌 11,000으로 줄어듭니다. wash로 WPS 활성·미잠금 AP를 식별한 뒤 reaver가 M1~M4/WSC_NACK를 반복하거나, 취약 난수(E-S1/E-S2)를 수집해 pixiewps로 오프라인 계산합니다. 유효 PIN이 확정되면 M7/M8에서 WPA PSK가 그대로 전달됩니다.",
      baseAps: 2,
      nodes: [
        { id: "client", role: "client", icon: "📱", label: "정상 사용자", detail: "WPA2 정상 연결" },
        { id: "real-ap", role: "real-ap", icon: "📶", label: "WPS 공유기", detail: "Home_WiFi · WPS ON" },
        { id: "attacker", role: "attacker", icon: "🔓", label: "WPS 분석/시도", detail: "wash / reaver / pixiewps" },
        { id: "sensor", role: "sensor", icon: "🔎", label: "WFSAT 센서", detail: "EAP-WSC · S6 감시" }
      ],
      defense: {
        name: "WPS 비활성화 · AP Setup Lockout",
        description: "공유기 관리 페이지에서 WPS 기능을 끄는 것이 가장 확실합니다. 불가피할 경우 연속 실패 시 AP Setup Locked=1 잠금을 활성화하고 펌웨어를 최신으로 유지해 Pixie Dust 난수 취약점을 차단합니다.",
        before: "WPS 미잠금 · PIN 무제한 시도 허용",
        after: "WPS 잠금(Locked=1) · 비활성화 차단"
      },
      glossary: [
        { term: "WPS (Wi-Fi Protected Setup)", description: "버튼(PBC)이나 8자리 PIN으로 와이파이 비밀번호 없이 간편하게 연결하게 해 주는 공유기 기능입니다." },
        { term: "PIN 분할 검증 (11,000)", description: "8자리 중 마지막 1자리는 체크섬이며 앞 4자리(10,000)와 뒤 3자리(1,000)를 따로 검증해 경우의 수가 1억 → 11,000으로 급감하는 설계 약점입니다." },
        { term: "EAP-WSC (M1~M8)", description: "WPS 등록 시 단말과 AP가 주고받는 8단계 메시지입니다. M4에서 앞 4자리, M6에서 뒤 3자리를 검증하고 M7/M8에서 WPA PSK를 전달합니다." },
        { term: "WSC_NACK", description: "PIN이 틀렸을 때 AP가 보내는 거절 메시지입니다. 짧은 시간에 WSC_NACK가 반복되면 PIN 무차별 대입(S6)의 핵심 탐지 근거가 됩니다." },
        { term: "Pixie Dust", description: "일부 공유기 칩셋의 예측 가능한 난수(E-S1/E-S2)를 이용해 M1~M3 교환만으로 오프라인에서 PIN을 수 초 만에 계산하는 공격입니다." },
        { term: "WPS 잠금 (AP Setup Locked)", description: "연속 실패 임계값을 넘으면 공유기가 Beacon의 WPS IE를 Locked=1로 바꾸고 추가 PIN 시도를 거절하는 방어 기능입니다." }
      ],
      signature: {
        type: "wps-pin",
        kicker: "02.5 · WPS PIN & EAP-WSC",
        heading: "8자리 PIN 분할 검증과 EAP-WSC(M1~M8) 단계 비교",
        title: "왜 8자리 PIN(1억 가지)이 최대 11,000번 만에 뚫릴까요?",
        caption: "WPS는 앞 4자리(10,000)와 뒤 3자리(1,000)를 M4·M6 단계에서 따로 검증하고 마지막 1자리는 체크섬입니다. 단계를 넘기며 PIN 탐색 상태, M1~M8 진행, AP 잠금 변화를 확인하세요.",
        phases: [
          {
            status: "normal",
            badge: "WPS 대기 (정상)",
            headline: "WPS 활성 · AP Setup Locked = No · 인증 시도 0회",
            meta: ["WPS v2.0 Configured", "WSC_NACK 0회", "WPA2-PSK 보호됨"],
            pinHalves: { first: "????", second: "???", checksum: "?", firstState: "idle", secondState: "idle" },
            activeStage: 0,
            nackAt: null,
            locked: false,
            pskStatus: "보호됨 (정상 WPA2 연결만 유지)",
            note: "공유기 Beacon에 WPS 정보 요소(State=Configured, Locked=No)가 광고되고 있지만 아직 PIN 시도는 없는 정상 기준 상태입니다."
          },
          {
            status: "warning",
            badge: "WPS AP 식별",
            headline: "wash 스캔으로 WPS 활성 · 미잠금 공유기(Home_WiFi) 발견",
            meta: ["Beacon WPS IE 수집", "Locked = No", "최대 경우의 수 11,000"],
            pinHalves: { first: "0000~9999", second: "000~999", checksum: "자동", firstState: "idle", secondState: "idle" },
            activeStage: 0,
            nackAt: null,
            locked: false,
            pskStatus: "노출 전 (대상 BSSID·채널 확인)",
            note: "Beacon/Probe Response의 WPS IE를 읽어 WPS가 켜져 있고 잠금(Locked)이 해제된 공유기를 대상으로 선정합니다."
          },
          {
            status: "attack",
            badge: "S6 PIN 대입 탐지",
            headline: "M1→M2→M3→M4 → WSC_NACK 반복 폭증 (앞 4자리 탐색 중)",
            meta: ["시도 4,211회", "WSC_NACK 폭증", "E-S1/E-S2 수집"],
            pinHalves: { first: "1234?", second: "???", checksum: "자동", firstState: "testing", secondState: "idle" },
            activeStage: 4,
            nackAt: 4,
            locked: false,
            pskStatus: "앞 4자리 집중 대입 (M4에서 NACK 반복)",
            note: "앞 4자리가 틀리면 M4 직후 WSC_NACK가 즉시 돌아옵니다. 동일 송신원의 M1~M4 및 WSC_NACK 반복이 S6 탐지의 직접 근거입니다."
          },
          {
            status: "attack",
            badge: "PIN 확정 · PSK 노출",
            headline: "M5→M6 통과 후 M7/M8에서 WPA2 PSK 평문 전달",
            meta: ["PIN 1234-567-0 확정", "M7/M8 도달", "WSC_Done 완료"],
            pinHalves: { first: "1234", second: "567", checksum: "0", firstState: "cracked", secondState: "cracked" },
            activeStage: 8,
            nackAt: null,
            locked: false,
            pskStatus: "위험! WPA2 PSK 평문 노출됨",
            note: "앞 4자리(1234)가 맞으면 M5/M6으로 넘어가 뒤 3자리(567)만 최대 1,000번 확인합니다. 유효 PIN이 확정되면 공유기가 M7/M8에 WPA PSK를 실어 보냅니다."
          },
          {
            status: "defense",
            badge: "WPS 잠금 · 방어 완료",
            headline: "S6 탐지 후 AP Setup Locked = Yes · WPS 비활성화 적용",
            meta: ["AP Setup Locked = 1", "신규 M1 차단", "PSK 변경 권고"],
            pinHalves: { first: "차단됨", second: "차단됨", checksum: "🔒", firstState: "locked", secondState: "locked" },
            activeStage: 0,
            nackAt: null,
            locked: true,
            pskStatus: "보호됨 (WPS 기능 비활성화 · 잠금)",
            note: "센서가 반복 WSC_NACK를 탐지하면 WPS 잠금(AP Setup Locked=1) 또는 기능 비활성화로 추가 PIN 시도를 원천 차단합니다."
          }
        ]
      },
      phases: [
        {
          label: "정상 상태", kicker: "WPS ENABLED",
          title: "WPS가 켜져 있지만 인증 시도는 없습니다",
          description: "공유기는 WPS(Configured · Locked=No)를 광고하고 있으며 정상 사용자만 WPA2로 연결되어 있습니다.",
          plain: "간편 연결 기능이 켜져 있을 뿐, 아무도 PIN을 시도하지 않는 평상시 기준 상태입니다.",
          focus: "공격 전 Beacon의 WPS 상태(Configured · Locked=No)와 시도 0회 기준선을 확인하세요.",
          severity: "neutral", rate: 24, alerts: 0,
          evidence: ["Beacon WPS IE: State=Configured · AP Setup Locked=No", "EAP-WSC 시도 0회 · WSC_NACK 0회", "정상 클라이언트만 WPA2 연결 유지"],
          states: { client: "normal", "real-ap": "normal", attacker: "idle", sensor: "normal" },
          links: [link("real-ap", "client", "normal", "WPA2 연결"), link("real-ap", "sensor", "normal", "WPS 기준선")],
          packet: packet("real-ap", "client", "DATA", "normal"),
          event: event("WPS Baseline", "normal", "Home_WiFi", "WPS Enabled · Locked=No · 시도 0회", "정상"),
          packetFields: { "SSID": "Home_WiFi", "Security": "WPA2-PSK", "WPS State": "Configured (2)", "AP Setup Locked": "No (0)" }
        },
        {
          label: "공격 준비", kicker: "WPS DISCOVERY",
          title: "공격자가 WPS 활성 · 미잠금 AP를 찾습니다",
          description: "wash로 주변 AP의 Beacon/Probe Response에서 WPS 버전과 잠금(Locked) 여부를 수집합니다.",
          plain: "공격자가 간편 연결이 켜져 있고 잠기지 않은 공유기를 먼저 골라내는 단계입니다.",
          focus: "Beacon의 WPS IE 정보만으로 대상 AP가 식별되는 과정을 확인하세요.",
          severity: "low", rate: 40, alerts: 0,
          evidence: ["wash 스캔으로 Home_WiFi (CH 6) WPS 활성 관측", "AP Setup Locked=No 확인 (잠금 미적용)", "아직 EAP-WSC PIN 시도는 시작 전"],
          states: { client: "normal", "real-ap": "normal", attacker: "warning", sensor: "normal" },
          links: [link("attacker", "real-ap", "warning", "WPS IE 스캔"), link("attacker", "sensor", "warning", "Probe 관측")],
          packet: packet("attacker", "real-ap", "WPS SCAN", "warning"),
          event: event("WPS Discovery", "warning", "Home_WiFi", "WPS v2.0 · Unlocked 식별", "관찰"),
          packetFields: { "Tool": "wash", "WPS Version": "2.0", "AP Setup Locked": "No", "Target": "Home_WiFi (CH 6)" }
        },
        {
          label: "공격 진행", kicker: "PIN BRUTEFORCE · S6",
          title: "EAP-WSC(M1~M4)와 WSC_NACK가 대량 반복됩니다",
          description: "reaver가 앞 4자리 PIN을 대입하며 M1~M4 교환과 WSC_NACK 거절을 반복하거나, Pixie Dust용 난수(E-S1/E-S2)를 수집합니다.",
          plain: "공격자가 짧은 시간에 수천 번 PIN을 대입하고, 공유기가 계속 거절(WSC_NACK) 응답을 보내는 상태입니다.",
          focus: "앞 4자리 검증 실패 시 M4 직후 WSC_NACK가 반복되는 패턴(S6)을 주목하세요.",
          severity: "high", rate: 188, alerts: 19,
          evidence: ["동일 송신원(DE:AD:BE:EF:11:07)의 EAP-WSC 인증 폭증", "M4 이후 WSC_NACK 연속 관측 (S6 탐지 기준 초과)", "Pixie Dust 오프라인 계산용 E-S1/E-S2 파라미터 수집"],
          states: { client: "normal", "real-ap": "warning", attacker: "danger", sensor: "warning" },
          links: [link("attacker", "real-ap", "attack", "M1/M3 PIN 시도"), link("real-ap", "attacker", "warning", "M4 → WSC_NACK"), link("attacker", "sensor", "attack", "S6 폭증 감지")],
          packet: packet("attacker", "real-ap", "WPS M4", "attack"),
          event: event("WPS S6 Alert", "attack", "DE:AD:BE:EF:11:07", "M1~M4 · WSC_NACK 반복 폭증", "위험"),
          packetFields: { "Method": "EAP-WSC (Type 254)", "Stage": "M1–M4 반복", "Response": "WSC_NACK (Error 18)", "Signal": "S6 (Brute-force)" }
        },
        {
          label: "영향 발생", kicker: "PIN CRACKED · PSK LEAK",
          title: "유효 PIN이 확정되어 WPA2 비밀번호가 노출됩니다",
          description: "M5/M6 통과로 앞 4자리·뒤 3자리가 모두 확정되면 AP가 M7/M8 메시지에 WPA PSK를 실어 보냅니다.",
          plain: "8자리 PIN이 맞는 순간 복잡한 와이파이 비밀번호 전체가 공격자에게 그대로 전달됩니다.",
          focus: "M4에서 멈추던 흐름이 M5~M8·WSC_Done까지 넘어가는 전환 지점을 확인하세요.",
          severity: "critical", rate: 96, alerts: 27,
          evidence: ["M5/M6 통과 — 앞 4자리(1234) + 뒤 3자리(567) 확정", "M7/M8 · WSC_Done 도달 — WPA2 PSK 평문 전달", "복구된 PSK로 일반 WPA2 클라이언트처럼 무단 접속 가능"],
          states: { client: "warning", "real-ap": "danger", attacker: "danger", sensor: "danger" },
          links: [link("attacker", "real-ap", "attack", "M5/M6 유효 PIN"), link("real-ap", "attacker", "attack", "M7/M8 PSK 전달"), link("sensor", "attacker", "warning", "M7/M8 노출 추적")],
          packet: packet("real-ap", "attacker", "WPS M7", "attack"),
          event: event("WPS PIN Cracked", "attack", "DE:AD:BE:EF:11:07", "M7/M8 도달 → WPA2 PSK 노출", "심각"),
          packetFields: { "WPS PIN": "1234-567-0", "Stage": "M5 → M6 → M7 → M8 → WSC_Done", "Recovered PSK": "노출됨", "Impact": "WPA2 전면 침해" }
        },
        {
          label: "탐지·대응", kicker: "WPS LOCKED",
          title: "S6 탐지 후 WPS 잠금 및 비활성화로 차단합니다",
          description: "센서는 동일 출처의 EAP-WSC / WSC_NACK 임계 초과(S6)를 탐지하고, 공유기의 WPS 잠금(AP Setup Locked=1) 또는 기능 비활성화로 공격을 차단합니다.",
          plain: "비정상 PIN 반복 시도를 감지해 간편 연결 기능을 잠그거나 꺼서 더 이상 시도하지 못하게 막습니다.",
          focus: "Beacon의 AP Setup Locked=1 전환이 추가 PIN 시도를 어떻게 차단하는지 확인하세요.",
          severity: "resolved", rate: 26, alerts: 0,
          evidence: ["동일 출처 WSC_NACK 임계 초과로 S6 판정", "공유기 Beacon WPS IE: AP Setup Locked=1 전환(또는 WPS 끄기)", "신규 EAP-WSC M1 요청 차단 · WPA2 비밀번호 교체 권고"],
          states: { client: "defense", "real-ap": "defense", attacker: "danger", sensor: "defense" },
          links: [link("real-ap", "client", "defense", "정상 WPA2 유지"), link("sensor", "attacker", "defense", "WPS 잠금 차단")],
          packet: packet("real-ap", "sensor", "WPS LOCKED", "defense"),
          event: event("WPS Locked", "defense", "Home_WiFi", "AP Setup Locked=1 · WPS 비활성화 적용", "대응 완료"),
          packetFields: { "Detection": "S6 WPS Brute-force", "AP Setup Locked": "Yes (1)", "Policy": "WPS Disabled + PSK Rotation" }
        }
      ]
    }
  ];

  scenarios.forEach((scenario) => {
    scenario.glossary = [...scenario.glossary, ...commonGlossary].slice(0, 6);
    scenario.phases.forEach((phase, index) => {
      phase.index = index;
      if (scenario.beaconLearning) {
        const bin = scenario.beaconLearning.bins[phase.beaconBin];
        phase.rate = bin.count;
        phase.aps = bin.bssids;
        phase.sensor = phase.severity === "resolved" ? "방어 적용" : phase.alerts ? "의심 (S4)" : "관측 중";
        phase.apsDelta = phase.severity === "resolved" ? "비인가 격리 · CH 11 대피" : `이 구간에서 처음 관측 ${bin.newBssids}개`;
        phase.alertsDelta = phase.severity === "resolved" ? "WIPS 억제 · 채널 전환 완료" : phase.alerts ? "S4 의심 그룹 관측" : "의심 그룹 관측 전";
        phase.rateDelta = phase.severity === "resolved" ? "방어 적용 후 안정화" : `${phase.beaconBin}–${phase.beaconBin + 1}초 관측`;
        phase.sensorDelta = phase.severity === "resolved" ? "허용 목록 · Rate-Limit · RRM" : "고정 채널 · 학습용 예시";
        return;
      }
      if (scenario.arpLearning) {
        phase.aps = scenario.arpLearning.hosts;
        phase.sensor = phase.severity === "resolved" ? "방어 적용" : phase.severity === "critical" ? "MITM 경고" : phase.severity === "high" ? "충돌 감지" : "감시 중";
        phase.apsDelta = "단말 · 공유기 · 공격자 (동일 LAN)";
        phase.alertsDelta = phase.alerts === 0
          ? (phase.severity === "resolved" ? "정상 매핑 복원 완료" : "매핑 충돌 없음")
          : `단말·공유기 ${phase.alerts}건 오염`;
        phase.rateDelta = index === 0 ? "정상 ARP 기준선" : index === 1 ? "LAN 스캔 증가" : index === 4 ? "복구 후 안정화" : "위조 ARP Reply 주입";
        phase.sensorDelta = phase.severity === "resolved" ? "정적 ARP · DAI 적용" : "LAN ARP 감시 · 학습 예시";
        return;
      }
      if (scenario.wpsLearning) {
        phase.aps = scenario.wpsLearning.aps;
        phase.sensor = phase.severity === "resolved" ? "WPS 잠금" : phase.severity === "critical" ? "PSK 노출" : phase.severity === "high" ? "S6 탐지" : "감시 중";
        phase.apsDelta = "WPS ON 1개 · WPS OFF 1개";
        phase.alertsDelta = phase.alerts === 0
          ? (phase.severity === "resolved" ? "WPS 잠금·차단 완료" : "WSC_NACK 없음")
          : `S6 · 반복 NACK / M5~M8 경고 ${phase.alerts}건`;
        phase.rateDelta = index === 0 ? "정상 기준선 (시도 0)" : index === 1 ? "wash 스캔 관측" : index === 4 ? "WPS 잠금 후 안정화" : "EAP-WSC 교환 급증";
        phase.sensorDelta = phase.severity === "resolved" ? "AP Setup Locked=1" : "EAP-WSC S6 감시 · 학습 예시";
        return;
      }
      phase.aps = typeof phase.aps === "number" ? phase.aps : scenario.baseAps;
      phase.sensor = phase.severity === "resolved" ? "방어 적용" : phase.severity === "critical" ? "경고" : "정상";
      phase.apsDelta = phase.aps === scenario.baseAps ? "기준선과 동일" : `기준선보다 +${phase.aps - scenario.baseAps}`;
      phase.alertsDelta = phase.alerts === 0 ? "활성 경고 없음" : phase.alerts === 1 && phase.severity === "resolved" ? "공격 세션 1건 정리" : `현재 단계 누적 ${phase.alerts}건`;
      phase.rateDelta = index < 2 ? "정상 범위" : index === 4 ? "대응 후 안정화" : `기준선 대비 ${Math.max(2, Math.round(phase.rate / scenario.phases[0].rate))}배`;
      phase.sensorDelta = phase.severity === "resolved" ? "탐지·대응 정책 활성" : phase.severity === "critical" ? "즉시 확인 필요" : "wlan1mon · 교육 모드";
    });
  });

  window.WFSAT_SCENARIOS = scenarios;
})();
