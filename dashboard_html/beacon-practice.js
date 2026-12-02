/* Real-time Beacon Flood practice & defense renderer (streaming WIDS S4/S4-burst, OUI/Allowlist, WIPS Rate-Limit, RRM Channel Switch, Normal Usage Impact). */
(function (root) {
  "use strict";

  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const time = (value) => (value ? new Date(value).toISOString().replace("T", " ").replace("Z", "") : "—");

  function deriveView(session, detections) {
    const e = session?.evidence?.kind === "beacon-flood" ? session.evidence : {};
    const offlineMetrics = detections?.beacon_timeline?.metrics || null;
    const metrics = e.metrics || offlineMetrics || {};
    const defense = e.defense || {};
    const impact = e.impact || {};
    const baseline = e.baseline || null;
    const active = !!session?.active;
    const isCli = session?.source === "cli";
    const isVirtual = !!session?.virtual;
    const stopping = session?.status === "stopping";
    const runningAttack = ["starting", "running"].includes(session?.attack_status);

    const liveFindings = Array.isArray(e.findings) && e.findings.length
      ? e.findings
      : (Array.isArray(detections?.findings) ? detections.findings.filter((f) => f?.type === "Beacon Flood") : []);
    const s4Groups = Array.isArray(e.s4_groups) ? e.s4_groups : [];
    const unauthorizedOuis = Array.isArray(e.unauthorized_ouis) ? e.unauthorized_ouis : [];
    const authorizedBssids = Array.isArray(e.authorized_bssids) ? e.authorized_bssids : [];
    const authorizedOuis = Array.isArray(e.authorized_ouis) ? e.authorized_ouis : [];
    const aps = Array.isArray(e.aps) ? e.aps : [];
    const normalAp = aps.find((ap) => ap.bssid === e.normal_bssid) || aps.find((ap) => ap.authorized) || null;

    const allowlistOn = !!defense.allowlist_enabled;
    const clientPinned = !!defense.client_bssid_pinned;
    const ratelimitOn = !!defense.ratelimit_enabled;
    const ratelimitPps = defense.ratelimit_pps || 30;
    const channelHopOn = !!defense.channel_hop_enabled;
    const attackChannel = defense.attack_channel || 6;
    const cleanChannel = defense.clean_channel || 11;
    const normalChannel = defense.observed_normal_channel ?? defense.normal_channel ?? normalAp?.channel ?? attackChannel;
    const channelHopVerified = !!defense.channel_hop_verified;
    const wipsMitigated = !!defense.wips_mitigated;
    const suppressedBeacons = defense.suppressed_beacons || 0;
    const quarantinedCount = defense.quarantined_bssid_count || 0;

    const peakPps = metrics.peak_pps ?? 0;
    const currentPps = metrics.current_pps ?? 0;
    const peakNewBssids = metrics.peak_new_bssids ?? 0;
    const ieRatioPct = Math.round((metrics.ie_dominant_ratio ?? 0) * 100);
    const unauthBssids = metrics.unauthorized_bssid_count ?? 0;
    const unauthOuis = metrics.unauthorized_oui_count ?? unauthorizedOuis.length;
    const laaCount = metrics.laa_bssid_count ?? e.laa_bssid_count ?? 0;
    const hadAttack = !!(e.attack_at || liveFindings.length > 0 || peakPps >= 30);
    const anyDefense = allowlistOn || ratelimitOn || channelHopOn;
    const defenseVerified = wipsMitigated || channelHopVerified || (allowlistOn && suppressedBeacons > 0);

    let stage = 0;
    if (active || session) {
      if (!baseline) stage = 1;
      else if (!hadAttack && !runningAttack) stage = 2;
      else if (runningAttack && !anyDefense) stage = 3;
      else stage = 4;
    } else if (liveFindings.length > 0) {
      stage = 4;
    }

    const findings = [];
    for (const f of liveFindings) {
      const isBurst = f.pattern === "burst-new-bssid";
      findings.push({
        ref: f.ref || "",
        tone: "attack",
        text: isBurst
          ? `실시간 WIDS S4-burst 탐지 · 비숫자/랜덤 SSID ${f.count || 0}개 (최대 ${f.peak_new_bssids ?? peakNewBssids} BSSID/초 · IE 일치 ${Math.round((f.ie_similarity ?? metrics.ie_dominant_ratio ?? 0) * 100)}%)`
          : `실시간 WIDS S4 탐지 · 숫자형 SSID 그룹 ${f.ssid || f.base || "—"} (${f.count || 0}개 BSSID)`,
        interpretation: isBurst
          ? "무작위·비숫자 SSID라도 1초 내 신규 BSSID 폭증과 동일한 IE 지문 반복을 실시간으로 포착했습니다."
          : "고정 접두사 + 숫자 접미사 SSID가 서로 다른 다수 BSSID로 대량 송출되는 전형적 Beacon Flood(S4) 패턴입니다.",
      });
    }
    if (unauthBssids >= 5) {
      findings.push({
        ref: "",
        tone: "warning",
        text: `비인가 BSSID/OUI 관측 · 미등록 ${unauthBssids}개 · 비인가 OUI ${unauthOuis}종 · LAA(임의 MAC) ${laaCount}개`,
        interpretation: "인가 AP 화이트리스트에 없는 BSSID와 Locally Administered MAC(LAA)이 단시간에 집중 출현했습니다.",
      });
    }
    if (allowlistOn) {
      findings.push({
        ref: normalAp?.ref || "",
        tone: "defense",
        text: `인가 BSSID/OUI 허용 목록 방어 활성 · 비인가 ${quarantinedCount}개 격리 · 가짜 Beacon ${suppressedBeacons}건 필터링${clientPinned ? " · 단말 BSSID 고정" : ""}`,
        interpretation: "기준선에서 확보한 인가 AP만 허용하고 미등록 BSSID/OUI를 WIDS에서 즉시 격리합니다. 가상 단말은 인가 AP BSSID에 고정되어 가짜 SSID 혼잡의 영향을 받지 않습니다.",
      });
    }
    if (wipsMitigated) {
      findings.push({
        ref: defense.wips_mitigated_ref || "",
        tone: "defense",
        text: `WIPS Beacon Rate-Limit 자동 억제 완료 · ${defense.wips_mitigated_reason || `임계 ${ratelimitPps} PPS 초과`}`,
        interpretation: "실시간 WIDS가 S4 또는 Rate-Limit 임계 초과를 감지하자 WIPS가 송출기를 자동 억제해 채널 혼잡을 즉시 해소했습니다.",
      });
    } else if (ratelimitOn) {
      findings.push({
        ref: "",
        tone: "defense",
        text: `WIDS/WIPS Beacon Rate-Limit 감시 중 · 임계 ${ratelimitPps} PPS · 누적 억제 ${suppressedBeacons}건`,
        interpretation: `비인가 Beacon이 초당 ${ratelimitPps}개 또는 S4 임계를 초과하면 실시간 자동 억제가 발동합니다.`,
      });
    }
    if (channelHopVerified) {
      findings.push({
        ref: defense.channel_hop_ref || normalAp?.ref || "",
        tone: "defense",
        text: `RRM 회피 채널 전환 검증 완료 · 정상 AP CH ${attackChannel} → CH ${cleanChannel} 대피`,
        interpretation: `공격이 집중된 CH ${attackChannel}에서 벗어나 깨끗한 CH ${cleanChannel}로 정상 AP와 단말이 이동하여 정상 통신과 스캔 목록이 복구되었습니다.`,
      });
    } else if (channelHopOn) {
      findings.push({
        ref: "",
        tone: "defense",
        text: `RRM 회피 채널 전환 적용 중 · 목표 CH ${cleanChannel}`,
        interpretation: `정상 AP와 단말을 CH ${cleanChannel}로 전환하고 있습니다.`,
      });
    }

    return {
      e, metrics, defense, impact, baseline, active, isCli, isVirtual, stopping, runningAttack,
      liveFindings, s4Groups, unauthorizedOuis, authorizedBssids, authorizedOuis, aps, normalAp,
      allowlistOn, clientPinned, ratelimitOn, ratelimitPps, channelHopOn,
      attackChannel, cleanChannel, normalChannel, channelHopVerified, wipsMitigated,
      suppressedBeacons, quarantinedCount, peakPps, currentPps, peakNewBssids, ieRatioPct,
      unauthBssids, unauthOuis, laaCount, hadAttack, anyDefense, defenseVerified, stage, findings,
    };
  }

  function render(doc, session, detections, enabled, busy = false) {
    const $ = (id) => doc.getElementById(id);
    const bfSession = session?.scenario === "beacon-flood" ? session : null;
    const v = deriveView(bfSession, detections);
    const put = (id, text) => { if ($(id)) $(id).textContent = text; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };

    // Always update impact metric in existing beacon summary panel
    if ($("beaconImpactStatus")) {
      const imp = v.impact;
      if (imp.measured || v.defenseVerified || v.unauthBssids > 0) {
        put("beaconImpactStatus", imp.status || "측정 중");
      } else {
        put("beaconImpactStatus", bfSession ? "정상 AP·단말 측정 대기" : "세션 시작 후 자동 측정");
      }
    }

    if (!$("beaconPracticePanel")) return;

    // 1. Source badge
    const srcBadge = $("beaconSourceBadge");
    if (srcBadge) {
      if (!bfSession) {
        srcBadge.textContent = v.liveFindings.length ? "저장된 PCAP 분석 결과" : "대기 중";
        srcBadge.dataset.state = v.liveFindings.length ? "stopped" : "idle";
      } else if (v.isCli) {
        srcBadge.textContent = v.active ? "Kali CLI 가상 랩 연동" : "Kali CLI 최종 기록";
        srcBadge.dataset.state = v.active ? "running" : "stopped";
      } else {
        const tag = v.isVirtual ? "가상 랩(hwsim)" : "실기 세션";
        srcBadge.textContent = v.active ? `${tag} 실행 중` : `${tag} ${bfSession.status || "종료"}`;
        srcBadge.dataset.state = v.active ? "running" : "stopped";
      }
    }

    // 2. Controls
    const canControl = enabled && !busy && !v.isCli;
    if ($("beaconStartBtn")) $("beaconStartBtn").disabled = !enabled || busy || v.active;
    if ($("beaconAttackBtn")) $("beaconAttackBtn").disabled = !canControl || !v.active || !v.baseline || v.runningAttack || v.stopping;
    if ($("beaconAllowlistBtn")) {
      $("beaconAllowlistBtn").disabled = !canControl || !v.active || v.stopping;
      $("beaconAllowlistBtn").textContent = v.allowlistOn ? "3. 인가 BSSID/OUI 허용 목록 해제" : "3. 인가 BSSID/OUI 허용 목록";
      $("beaconAllowlistBtn").classList.toggle("is-active-defense", v.allowlistOn);
    }
    if ($("beaconRatelimitBtn")) {
      $("beaconRatelimitBtn").disabled = !canControl || !v.active || v.stopping;
      $("beaconRatelimitBtn").textContent = v.ratelimitOn ? "4. WIDS/WIPS Rate-Limit 해제" : "4. WIDS/WIPS Rate-Limit 억제";
      $("beaconRatelimitBtn").classList.toggle("is-active-defense", v.ratelimitOn);
    }
    if ($("beaconChannelBtn")) {
      $("beaconChannelBtn").disabled = !canControl || !v.active || v.stopping;
      $("beaconChannelBtn").textContent = v.channelHopOn
        ? `5. 기본 채널 복귀 (CH ${v.attackChannel})`
        : `5. RRM 회피 채널 전환 (CH ${v.cleanChannel})`;
      $("beaconChannelBtn").classList.toggle("is-active-defense", v.channelHopOn);
    }
    if ($("beaconStopAttackBtn")) $("beaconStopAttackBtn").disabled = !canControl || !v.active || !v.runningAttack || v.stopping;
    if ($("beaconStopBtn")) $("beaconStopBtn").disabled = !canControl || !v.active || v.stopping;
    if ($("beaconResetBtn")) {
      $("beaconResetBtn").disabled = !enabled || busy || v.stopping;
      $("beaconResetBtn").textContent = v.stopping ? "초기화 중…" : "↺ 초기화";
    }

    // 3. Stepper & top guide
    $("beaconPhaseSteps")?.querySelectorAll("li").forEach((li, index) => {
      li.classList.toggle("is-done", index < v.stage);
      if (index === v.stage) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    const stageGuides = [
      "아래 '세션 시작'을 누르거나 콘솔에 session start (또는 beacon)을 입력하세요. 물리 어댑터가 2개 미만이면 mac80211_hwsim 가상 랩(정상 AP + 가상 단말 + 센서)이 자동 구성됩니다.",
      "정상 AP와 무선 캡처가 준비되었습니다. 정상 Beacon과 인가 BSSID/OUI 화이트리스트 기준선을 자동으로 확보하고 있습니다.",
      "정상 기준선 확보 완료! 이제 'Beacon Flood 공격'으로 실시간 S4·비인가 OUI·단말 스캔 오염을 관측하거나, 방어를 먼저 켜고 공격을 비교해 보세요.",
      "Beacon Flood 송출 중입니다! 실시간 WIDS 경보와 단말 영향(RTT·스캔 오염)을 확인한 뒤 '허용 목록', 'WIDS/WIPS Rate-Limit 억제', 'RRM 회피 채널 전환' 방어를 적용해 효과를 검증하세요.",
      "방어 적용 또는 공격 중지 상태입니다. 기준선·공격·방어 후 지표(PPS, 격리 BSSID, 채널, RTT)를 비교한 뒤 '전체 종료'로 장치를 복원하세요.",
    ];
    put("beaconCurrentGuide", bfSession?.errors?.length
      ? bfSession.errors.at(-1)
      : (!v.active && bfSession ? "세션이 종료되었습니다. 실시간·오프라인 PCAP 분석 결과와 방어 검증 이력을 확인할 수 있습니다." : stageGuides[v.stage]));

    // 4. Defense banner & pills
    const banner = $("beaconDefenseBanner");
    const badge = $("beaconDefenseBadge");
    if (banner) {
      banner.classList.toggle("is-protected", v.anyDefense);
      banner.classList.toggle("is-verified", v.defenseVerified);
    }
    if (badge) {
      badge.className = "arp-state-chip " + (
        v.defenseVerified ? "state-protected"
          : v.anyDefense ? "state-normal"
            : v.liveFindings.length > 0 ? "state-poisoned" : "state-idle"
      );
      badge.textContent = v.wipsMitigated
        ? "WIPS 자동 억제 완료"
        : v.channelHopVerified
          ? `RRM CH ${v.cleanChannel} 대피 확인`
          : v.allowlistOn && v.suppressedBeacons > 0
            ? `허용 목록 필터링 (${v.suppressedBeacons}건 차단)`
            : v.anyDefense
              ? "방어 정책 활성"
              : v.liveFindings.length > 0
                ? "WIDS S4 경보 (방어 미적용)"
                : "방어 대기";
    }
    const defSummary = v.wipsMitigated
      ? `WIPS Rate-Limit 자동 억제 완료 · ${v.defense.wips_mitigated_reason || "임계 초과"} (비인가 ${v.quarantinedCount}개 격리 · ${v.suppressedBeacons}건 차단)`
      : v.channelHopVerified
        ? `RRM 회피 채널 전환 확인 · 정상 AP·단말이 CH ${v.cleanChannel}로 대피해 혼잡 채널(CH ${v.attackChannel}) 영향 해소`
        : v.allowlistOn
          ? `인가 BSSID/OUI 허용 목록 활성 · 인가 AP ${v.authorizedBssids.length}개 보호, 비인가 ${v.quarantinedCount}개 격리${v.clientPinned ? " 및 가상 단말 BSSID 고정" : ""}`
          : v.ratelimitOn
            ? `WIDS/WIPS Beacon Rate-Limit 감시 활성 (임계 ${v.ratelimitPps} PPS · 초과 시 자동 억제)`
            : v.liveFindings.length > 0
              ? `실시간 WIDS S4 탐지 중 (최대 ${v.peakPps} PPS · 비인가 ${v.unauthBssids}개) — 상단 방어 버튼으로 완화 효과를 체험하세요.`
              : "방어 미적용 · 기본 모니터링 모드 (허용 목록 · WIPS Rate-Limit · RRM 회피 채널 전환을 실시간 토글할 수 있습니다)";
    put("beaconDefenseSummary", defSummary);

    html("beaconDefensePills", [
      `<span class="evil-defense-pill ${v.liveFindings.length > 0 ? "is-warn" : v.active ? "is-on" : ""}">WIDS 실시간: ${v.liveFindings.length > 0 ? `S4 탐지 (${v.peakPps} PPS)` : v.active ? "정상 감시" : "대기"}</span>`,
      `<span class="evil-defense-pill ${v.allowlistOn ? "is-on" : ""}">허용 목록/OUI: ${v.allowlistOn ? `활성 (격리 ${v.quarantinedCount}개)` : "비활성"}</span>`,
      `<span class="evil-defense-pill ${v.wipsMitigated || v.ratelimitOn ? "is-on" : ""}">Rate-Limit/WIPS: ${v.wipsMitigated ? "자동 억제 완료" : v.ratelimitOn ? `≤${v.ratelimitPps} PPS 감시` : "미사용"}</span>`,
      `<span class="evil-defense-pill ${v.channelHopVerified || v.channelHopOn ? "is-on" : ""}">RRM 채널: ${v.channelHopVerified ? `CH ${v.cleanChannel} 확인` : v.channelHopOn ? `CH ${v.cleanChannel} 전환 중` : `CH ${v.normalChannel}`}</span>`,
      `<span class="evil-defense-pill ${v.suppressedBeacons > 0 ? "is-on" : ""}">차단·필터링 Beacon: ${v.suppressedBeacons}건</span>`,
    ].join(""));

    // 5. 4 Live host/telemetry cards
    const roles = bfSession?.roles || [];
    const txRole = roles.find((r) => r.role === "transmitter");
    const radioRole = roles.find((r) => r.role === "radio");
    const apRole = roles.find((r) => String(r.role || "").startsWith("normal_ap"));
    const vicRole = roles.find((r) => String(r.role || "").startsWith("victim"));
    const imp = v.impact;

    const hostCards = [
      {
        title: "정상 AP (인가)",
        tag: v.channelHopVerified ? `CH ${v.cleanChannel} 대피` : `CH ${v.normalChannel}`,
        main: v.normalAp
          ? `${v.normalAp.ssid || "Beacon_Lab_AP"} · ${v.normalAp.bssid}`
          : (apRole ? `${apRole.name} · ${apRole.mac || "—"}` : (v.authorizedBssids.length ? `인가 AP ${v.authorizedBssids.length}개 등록` : "정상 AP 기준 대기")),
        sub: imp.normal_ap_interval_ms != null
          ? `Beacon 간격 ${imp.normal_ap_interval_ms}ms (지터 ±${imp.normal_ap_jitter_ms ?? 0}ms)`
          : `인가 OUI ${v.authorizedOuis.length}종 · 허용 목록 ${v.allowlistOn ? "적용" : "대기"}`,
        cls: v.channelHopVerified ? "is-ready" : v.normalAp ? "is-ready" : "",
      },
      {
        title: "Flood 송신기",
        tag: v.wipsMitigated ? "WIPS 억제됨" : v.runningAttack ? "송출 중" : (txRole ? txRole.name : "mdk4"),
        main: v.runningAttack
          ? `현재 ${v.currentPps} PPS · 최대 ${v.peakPps} PPS`
          : v.wipsMitigated
            ? `WIPS 자동 차단 완료 (최대 ${v.peakPps} PPS)`
            : v.hadAttack
              ? `송출 중지됨 (최대 ${v.peakPps} PPS)`
              : "공격 시작 전",
        sub: `신규 BSSID 최대 ${v.peakNewBssids}개/초 · IE 일치율 ${v.ieRatioPct}%`,
        cls: v.wipsMitigated ? "is-ready" : (v.runningAttack || v.liveFindings.length > 0) ? "is-attack" : txRole ? "is-ready" : "",
      },
      {
        title: "WIDS / WIPS 센서",
        tag: radioRole ? radioRole.name : "monitor",
        main: bfSession?.capture?.radio
          ? `radio: ${bfSession.capture.radio.status} (${bfSession.capture.radio.count}개)`
          : "센서 캡처 대기",
        sub: `비인가 BSSID ${v.unauthBssids}개 · 비인가 OUI ${v.unauthOuis}종 · LAA ${v.laaCount}개`,
        cls: v.defenseVerified ? "is-ready" : v.unauthBssids >= 5 ? "is-poisoned" : bfSession?.capture?.radio?.status === "receiving" ? "is-ready" : "",
      },
      {
        title: "정상 이용 영향",
        tag: v.clientPinned ? "BSSID 고정" : (vicRole ? "가상 단말" : "실시간 계측"),
        main: imp.ping_rtt_ms != null
          ? `RTT ${imp.ping_rtt_ms}ms · 손실 ${imp.ping_loss_pct ?? 0}%`
          : (imp.status || "측정 대기"),
        sub: imp.scan_total_bss > 0
          ? `스캔 목록 ${imp.scan_total_bss}개 (인가 ${imp.scan_authorized_bss} · 가짜 ${imp.scan_fake_bss}) · CH ${imp.client_channel ?? "—"}`
          : (v.unauthBssids > 0 ? `관측된 가짜 SSID/BSSID +${v.unauthBssids}개 · ${imp.status || ""}` : "세션 시작 시 RTT·스캔 혼잡 자동 측정"),
        cls: v.defenseVerified ? "is-ready" : (imp.scan_fake_bss >= 5 || (imp.ping_loss_pct ?? 0) >= 10 || v.unauthBssids >= 8) ? "is-poisoned" : imp.measured ? "is-ready" : "",
      },
    ];
    html("beaconLiveHosts", hostCards.map((c) => `
      <article class="arp-live-host ${c.cls}">
        <header><strong>${escape(c.title)}</strong><code>${escape(c.tag)}</code></header>
        <p class="mono">${escape(c.main)}</p>
        <small>${escape(c.sub)}</small>
      </article>
    `).join(""));

    // 6. Baseline vs Current comparison table
    const base = v.baseline;
    const compareRows = [
      [
        "초당 Beacon 수 (현재 / 최대 PPS)",
        base ? `${base.pps ?? 0} PPS` : null,
        `${v.currentPps} PPS (최대 ${v.peakPps} PPS · 평균 ${v.metrics.avg_pps ?? 0})`,
        v.peakPps >= 30 && v.peakPps > (base?.pps ?? 0),
      ],
      [
        "신규 BSSID 집중 / 관측 AP 수",
        base ? `인가 AP ${base.ap_count ?? 0}개` : null,
        `신규 최대 ${v.peakNewBssids}개/초 · 총 ${v.metrics.unique_bssids ?? v.aps.length}개 AP`,
        v.peakNewBssids >= 8,
      ],
      [
        "IE 지문 일치율 · 실시간 S4 탐지",
        base ? "S4 미관측" : null,
        `${v.ieRatioPct}% · ${v.liveFindings.length > 0 ? `S4 경보 ${v.liveFindings.length}건` : "미관측"}`,
        v.liveFindings.length > 0,
      ],
      [
        "비인가 BSSID · OUI / LAA(임의 MAC)",
        base ? `인가 OUI ${(base.authorized_ouis || []).length}종 · 비인가 0개` : null,
        `비인가 ${v.unauthBssids}개 · OUI ${v.unauthOuis}종 · LAA ${v.laaCount}개`,
        v.unauthBssids > 0,
      ],
      [
        "정상 AP 채널 / 단말 Ping RTT · 손실",
        base ? `CH ${base.normal_channel ?? v.attackChannel}${base.rtt_ms != null ? ` · RTT ${base.rtt_ms}ms` : ""}` : null,
        `CH ${v.normalChannel}${imp.ping_rtt_ms != null ? ` · RTT ${imp.ping_rtt_ms}ms · 손실 ${imp.ping_loss_pct ?? 0}%` : ` · ${imp.status || "측정 대기"}`}`,
        v.channelHopVerified || (imp.ping_loss_pct ?? 0) >= 10,
      ],
      [
        "단말 Wi-Fi 스캔 오염 (가짜 / 전체)",
        base ? "가짜 0개 (정상 AP만 표시)" : null,
        imp.scan_total_bss > 0
          ? `가짜 ${imp.scan_fake_bss}개 / 전체 ${imp.scan_total_bss}개${v.clientPinned ? " (단말 BSSID 고정)" : ""}`
          : (v.unauthBssids > 0 ? `공중 가짜 BSSID +${v.unauthBssids}개${v.allowlistOn ? " (허용 목록 필터링)" : ""}` : "오염 없음"),
        imp.scan_fake_bss > 0 || v.unauthBssids > 0,
      ],
      [
        "WIDS/WIPS 방어 · 차단 Beacon / 격리 BSSID",
        base ? "방어 대기 (차단 0건)" : null,
        `차단 ${v.suppressedBeacons}건 · 격리 ${v.quarantinedCount}개${v.wipsMitigated ? " · WIPS 자동 억제 완료" : ""}`,
        v.suppressedBeacons > 0 || v.wipsMitigated || v.channelHopVerified,
      ],
    ];
    html("beaconCompareBody", compareRows.map(([label, before, after, changed]) => `
      <tr>
        <th>${escape(label)}</th>
        <td class="mono">${escape(base ? (before ?? "—") : (bfSession ? "기준 확보 대기" : "—"))}</td>
        <td class="mono ${changed ? "is-changed" : ""}">${escape(after)}</td>
      </tr>
    `).join(""));

    put("beaconBaselineInfo", base
      ? `정상 기준 및 인가 AP 화이트리스트 자동 확보 ${time(base.time)} · 인가 AP ${(base.authorized_bssids || []).length}개 · 기준 ${base.pps ?? 0} PPS${v.e.attack_at ? ` / 공격 시작 ${time(v.e.attack_at)}` : ""}`
      : bfSession
        ? "정상 AP Beacon이 수신되면 공격 전 기준 PPS와 인가 BSSID/OUI 화이트리스트를 자동 확보합니다."
        : "실습 세션을 시작하면 정상 AP 기준선과 인가 BSSID/OUI 화이트리스트를 자동으로 확보합니다.");

    // 7. Unauthorized OUI / Allowlist cards
    const ouiCards = [];
    if (v.authorizedOuis.length || v.authorizedBssids.length) {
      ouiCards.push(`
        <article class="ap-card arp-cache-card state-protected">
          <header class="ap-card-head">
            <strong>인가 AP 화이트리스트 (Allowlist)</strong>
            <span class="arp-state-chip state-protected">${v.allowlistOn ? "필터 적용 중" : "기준선 등록"}</span>
          </header>
          <p class="arp-owner-sub mono">인가 BSSID: ${escape(v.authorizedBssids.join(", ") || "—")}</p>
          <p class="arp-owner-sub mono">인가 OUI: ${escape(v.authorizedOuis.join(", ") || "—")}</p>
        </article>
      `);
    }
    if (v.unauthorizedOuis.length) {
      const chips = v.unauthorizedOuis.map((item) => `
        <span class="karma-ssid-chip ${item.is_laa ? "is-controlled" : "is-unadv"}">
          <code>${escape(item.oui)}</code>
          <small>${item.count} BSSID${item.is_laa ? " · LAA" : ""}</small>
        </span>
      `).join("");
      ouiCards.push(`
        <article class="ap-card arp-cache-card ${v.allowlistOn || v.wipsMitigated ? "state-warning" : "state-poisoned"}">
          <header class="ap-card-head">
            <strong>비인가 OUI · 임의 MAC(LAA) 감시</strong>
            <span class="arp-state-chip ${v.allowlistOn || v.wipsMitigated ? "state-warning" : "state-poisoned"}">${v.unauthOuis}종 · ${v.unauthBssids} BSSID</span>
          </header>
          <p class="arp-owner-sub">LAA(Locally Administered MAC) ${v.laaCount}개 · 격리됨 ${v.quarantinedCount}개</p>
          <div class="karma-ssid-list">${chips}</div>
        </article>
      `);
    }
    html("beaconOuiCards", ouiCards.length
      ? ouiCards.join("")
      : '<p class="live-empty arp-grid-empty">아직 등록된 인가/비인가 OUI 현황이 없습니다. 세션을 시작하면 정상 AP 기준선과 비인가 OUI 모니터링이 자동으로 표시됩니다.</p>');

    // 8. Live WIDS / Defense findings
    html("beaconFindings", v.findings.map((f) => {
      const cls = f.tone === "defense" ? "evil-finding-defense" : "";
      const refAttr = f.ref ? `data-packet-ref="${escape(f.ref)}"` : "";
      const btn = f.ref
        ? `<button type="button" class="exec-chip" ${refAttr}>${escape(f.text)} · ${escape(f.ref)}</button>`
        : `<span class="exec-chip">${escape(f.text)}</span>`;
      return `<article class="${cls}">${btn}<p>${escape(f.interpretation)}</p></article>`;
    }).join("") || "<p class=\"live-empty\">현재 실시간 탐지 경보나 방어 이벤트가 없습니다. 공격을 실행하거나 방어 버튼을 눌러 효과를 확인하세요.</p>");
  }

  const api = { deriveView, render };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.WFSATBeaconPractice = api;
})(typeof window === "undefined" ? globalThis : window);
