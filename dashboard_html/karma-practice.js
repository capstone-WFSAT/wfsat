/* Real-time KARMA practice renderer (packet-attributed Probe Request/Response + S5 + DHCP). */
(function (root) {
  "use strict";

  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const time = (value) => (value ? new Date(value).toISOString().replace("T", " ").replace("Z", "") : "—");

  function deriveView(session, detections) {
    const e = session?.evidence?.kind === "karma" ? session.evidence : {};
    const offlineTimeline = detections?.karma_timeline || null;
    const devices = e.devices || {};
    const baseline = e.baseline || null;
    const active = !!session?.active;
    const isCli = session?.source === "cli";
    const isVirtual = !!session?.virtual;
    const stopping = session?.status === "stopping";

    const responders = Array.isArray(e.responders) && e.responders.length
      ? e.responders
      : Array.isArray(offlineTimeline?.responders) ? offlineTimeline.responders : [];
    const pairs = Array.isArray(e.probe_pairs) && e.probe_pairs.length
      ? e.probe_pairs
      : (offlineTimeline?.pairs || []).map((p) => ({
          req_id: p.req_frame ? `radio:${p.req_frame}` : null,
          req_frame: p.req_frame,
          req_time: p.req_time_ms,
          client: p.client,
          ssid: p.ssid,
          is_controlled: !!p.is_controlled,
          resp_id: p.resp_frame ? `radio:${p.resp_frame}` : null,
          resp_frame: p.resp_frame,
          resp_time: p.resp_time_ms,
          bssid: p.bssid,
          latency_ms: p.latency_ms,
          unadvertised: !!p.unadvertised,
          suspect_bssid: responders.some((r) => r.bssid?.toLowerCase() === (p.bssid || "").toLowerCase() && r.verdict !== "normal"),
        }));
    const exposedSsids = Array.isArray(e.exposed_ssids) && e.exposed_ssids.length
      ? e.exposed_ssids
      : (offlineTimeline?.exposed_ssids || []);
    const luredClients = Array.isArray(e.lured_clients) ? e.lured_clients : [];
    const suspects = responders.filter((r) => r.verdict !== "normal");
    const maxSsids = e.max_ssids_per_bssid ?? offlineTimeline?.metrics?.max_ssids_per_bssid ?? 0;
    const controlledSent = e.controlled_sent ?? offlineTimeline?.metrics?.controlled_sent ?? 0;
    const controlledResponded = e.controlled_responded ?? offlineTimeline?.metrics?.controlled_responded ?? 0;
    const unadvertisedCount = e.unadvertised_resp_count ?? responders.reduce((acc, r) => acc + (r.unadvertised_ssids?.length || 0), 0);
    const defense = e.defense || offlineTimeline?.defense || {};
    const autoJoinDisabled = !!defense.auto_join_disabled;
    const macRandEnabled = !!defense.mac_randomization;
    const autoJoinVerified = !!defense.auto_join_verified;
    const macRandVerified = !!defense.mac_rand_verified;
    const anyDefense = autoJoinDisabled || macRandEnabled;
    const defenseVerified = autoJoinVerified || macRandVerified;
    const wildcardProbes = defense.wildcard_probe_count ?? offlineTimeline?.metrics?.wildcard_probes ?? 0;
    const postDefWildcard = defense.post_defense_wildcard_probes ?? 0;
    const postDefPnl = defense.post_defense_pnl_probes ?? 0;
    const postDefLured = defense.post_defense_lured ?? 0;
    const postDefLaaMacs = Array.isArray(defense.post_defense_laa_macs) ? defense.post_defense_laa_macs : [];
    const postDefPermProbes = defense.post_defense_permanent_mac_probes ?? 0;

    const runningAttack = session?.attack_status === "running";
    const hadAttack = !!(e.attack_at || suspects.length > 0);

    let stage = 0;
    if (active || session) {
      if (!baseline) stage = 1;
      else if (!hadAttack && !runningAttack) stage = 2;
      else if (runningAttack && !defenseVerified) stage = 3;
      else stage = 4;
    } else if (suspects.length > 0) {
      stage = 4;
    }

    const findings = [];
    if (autoJoinVerified) {
      findings.push({
        ref: defense.auto_join_verified_ref || "",
        tone: "defense",
        text: `방어 검증 · Open 자동 연결 해제 확인 (Wildcard 탐색 ${postDefWildcard}건 · 방어 후 PNL 노출 0건 · 유인 0건)`,
        interpretation: "저장된 Open Wi-Fi 자동 연결을 해제한 뒤 단말이 PNL SSID를 노출하지 않는 Wildcard 탐색으로 전환되었으며, KARMA AP로의 자동 연결·DHCP 유인이 차단된 것이 실제 패킷으로 확인되었습니다.",
      });
    } else if (autoJoinDisabled && (postDefPnl > 0 || postDefLured > 0)) {
      findings.push({
        ref: "",
        tone: "warning",
        text: `자동 연결 해제 후 PNL/유인 패킷 관측 · PNL Probe ${postDefPnl}건 · 유인 ${postDefLured}건`,
        interpretation: "자동 연결 해제 정책 이후에도 Directed Probe 또는 연결 패킷이 관측되었습니다. 다른 외부 기기이거나 단말 설정 반영 전 패킷인지 확인하세요.",
      });
    }
    if (macRandVerified) {
      findings.push({
        ref: defense.mac_rand_verified_ref || "",
        tone: "defense",
        text: `방어 검증 · MAC 랜덤화 확인 (임시 LAA MAC ${postDefLaaMacs.slice(0, 3).join(", ")} · 고정 MAC 미노출)`,
        interpretation: `단말 고정 MAC(${defense.permanent_victim_mac || "—"}) 대신 로컬 관리 임시 주소(LAA)로 Probe Request가 송출되어 기기 추적과 고유 식별자 노출이 차단되었습니다.`,
      });
    } else if (macRandEnabled && postDefPermProbes > 0) {
      findings.push({
        ref: "",
        tone: "warning",
        text: `MAC 랜덤화 활성 중 고정 MAC(${defense.permanent_victim_mac || "—"}) Probe ${postDefPermProbes}건 관측`,
        interpretation: "MAC 랜덤화 적용 이후에도 고정 MAC 송출이 남아 있습니다. 단말 설정 또는 드라이버 지원 여부를 확인하세요.",
      });
    }
    for (const r of suspects) {
      const ssids = r.responded_ssids || [];
      const unadv = r.unadvertised_ssids || [];
      const ctrl = r.controlled_hits || [];
      const label = r.verdict === "attack" ? "S5 KARMA 다중 SSID 응답" : "미광고 다중 SSID 응답 의심";
      findings.push({
        ref: r.ref || "",
        tone: r.verdict === "attack" ? "attack" : "warning",
        text: `${label} · ${r.bssid} → 서로 다른 ${ssids.length}개 SSID 응답 (${ssids.slice(0, 4).join(", ")}${ssids.length > 4 ? "…" : ""})`,
        interpretation: unadv.length
          ? `사전 Beacon 광고 없이 Probe Request에 즉시 응답한 SSID ${unadv.length}개(${unadv.slice(0, 3).join(", ")})가 관측되었습니다.${r.avg_latency_ms != null ? ` 평균 응답 지연 ${r.avg_latency_ms}ms.` : ""}`
          : "단일 BSSID가 여러 저장 네트워크 이름에 연속 응답했습니다. 다중 SSID 정상 AP와 구분하려면 사전 Beacon 여부와 통제 Probe 응답을 함께 확인하세요.",
      });
      if (ctrl.length) {
        findings.push({
          ref: r.ref || "",
          tone: "attack",
          text: `통제 Probe 거짓 응답 검증 · ${r.bssid} → 존재하지 않는 테스트 SSID ${ctrl.length}건 응답 (${ctrl.slice(0, 3).join(", ")})`,
          interpretation: "실제로 존재하지 않는 무작위 SSID 질의에도 동일 BSSID가 응답했으므로, 모든 Probe에 응답하는 KARMA 동작의 강력한 근거입니다.",
        });
      }
    }
    for (const c of luredClients) {
      if (c.dhcp_ip) {
        findings.push({
          ref: c.dhcp_ref || c.assoc_ref || "",
          tone: "attack",
          text: `클라이언트 자동 연결 및 DHCP 할당 · ${c.mac} → ${c.dhcp_ip} (GW ${c.dhcp_gateway || "—"})`,
          interpretation: "기기가 KARMA AP에 연결된 뒤 공격자 DHCP(at0)로부터 IP와 게이트웨이를 할당받은 실제 패킷 근거입니다.",
        });
      } else if (c.associated_bssid) {
        findings.push({
          ref: c.assoc_ref || "",
          tone: "warning",
          text: `클라이언트 연결 수락 관측 · ${c.mac} → ${c.associated_bssid}${c.associated_ssid ? ` ('${c.associated_ssid}')` : ""}`,
          interpretation: "Association Response(status=0)가 관측되었습니다. DHCP ACK나 데이터 프레임이 이어지는지 함께 확인하세요.",
        });
      }
    }

    return {
      e, devices, baseline, active, isCli, isVirtual, stopping,
      responders, pairs, exposedSsids, luredClients, suspects,
      maxSsids, controlledSent, controlledResponded, unadvertisedCount,
      defense, autoJoinDisabled, macRandEnabled, autoJoinVerified, macRandVerified,
      anyDefense, defenseVerified, wildcardProbes, postDefWildcard, postDefPnl,
      postDefLured, postDefLaaMacs, postDefPermProbes,
      runningAttack, hadAttack, stage, findings,
    };
  }

  function filterPairs(pairs, filter) {
    const list = Array.isArray(pairs) ? pairs : [];
    if (filter === "suspect") return list.filter((p) => p.suspect_bssid || p.unadvertised);
    if (filter === "controlled") return list.filter((p) => p.is_controlled);
    if (filter === "unanswered") return list.filter((p) => !p.bssid);
    return list;
  }

  let activePairFilter = "all";
  let lastSessionId = "";

  function render(doc, session, detections, enabled, busy = false) {
    const $ = (id) => doc.getElementById(id);
    if (!$("karmaPracticePanel")) return;

    const karmaSession = session?.scenario === "karma" ? session : null;
    if (lastSessionId !== (karmaSession?.id || "")) {
      activePairFilter = "all";
      lastSessionId = karmaSession?.id || "";
    }

    const v = deriveView(karmaSession, detections);
    const {
      e, devices, baseline, active, isCli, isVirtual, stopping,
      responders, pairs, exposedSsids, luredClients, suspects,
      maxSsids, controlledSent, controlledResponded, unadvertisedCount,
      defense, autoJoinDisabled, macRandEnabled, autoJoinVerified, macRandVerified,
      anyDefense, defenseVerified, wildcardProbes, postDefWildcard, postDefPnl,
      postDefLured, postDefLaaMacs, postDefPermProbes,
      runningAttack, hadAttack,
    } = v;
    const put = (id, text) => { if ($(id)) $(id).textContent = text; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };

    // 1. Source badge & control buttons
    const srcBadge = $("karmaSourceBadge");
    if (srcBadge) {
      if (!karmaSession) {
        srcBadge.textContent = suspects.length ? "저장된 PCAP 분석 결과" : "대기 중";
        srcBadge.dataset.state = suspects.length ? "stopped" : "idle";
      } else if (isCli) {
        srcBadge.textContent = active ? "Kali CLI 가상 랩 연동" : "Kali CLI 최종 기록";
        srcBadge.dataset.state = active ? "running" : "stopped";
      } else {
        const tag = isVirtual ? "가상 랩(hwsim)" : "실기 세션";
        srcBadge.textContent = active ? `${tag} 실행 중` : `${tag} ${karmaSession.status || "종료"}`;
        srcBadge.dataset.state = active ? "running" : "stopped";
      }
    }

    const canControl = enabled && !busy && !isCli;
    if ($("karmaStartBtn")) $("karmaStartBtn").disabled = !enabled || busy || active;
    if ($("karmaAttackBtn")) $("karmaAttackBtn").disabled = !canControl || !active || !baseline || runningAttack || stopping;
    if ($("karmaProbeTestBtn")) $("karmaProbeTestBtn").disabled = !canControl || !active || stopping;
    if ($("karmaAutojoinBtn")) {
      $("karmaAutojoinBtn").disabled = !canControl || !active || stopping;
      $("karmaAutojoinBtn").textContent = autoJoinDisabled ? "4. Open 자동 연결 다시 허용" : "4. Open 자동 연결 해제";
      $("karmaAutojoinBtn").classList.toggle("is-active-defense", autoJoinDisabled);
    }
    if ($("karmaMacRandBtn")) {
      $("karmaMacRandBtn").disabled = !canControl || !active || stopping;
      $("karmaMacRandBtn").textContent = macRandEnabled ? "5. MAC 랜덤화 해제" : "5. MAC 랜덤화 적용";
      $("karmaMacRandBtn").classList.toggle("is-active-defense", macRandEnabled);
    }
    if ($("karmaStopAttackBtn")) $("karmaStopAttackBtn").disabled = !canControl || !active || !runningAttack || stopping;
    if ($("karmaStopBtn")) $("karmaStopBtn").disabled = !canControl || !active || stopping;
    if ($("karmaAnalyzeBtn")) $("karmaAnalyzeBtn").disabled = !enabled || busy;
    if ($("karmaResetBtn")) {
      $("karmaResetBtn").disabled = !enabled || busy || stopping;
      $("karmaResetBtn").textContent = stopping ? "초기화 중…" : "↺ 초기화";
    }

    // 2. Stepper & top guide
    $("karmaPhaseSteps")?.querySelectorAll("li").forEach((li, index) => {
      li.classList.toggle("is-done", index < v.stage);
      if (index === v.stage) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    const stageGuides = [
      "대시보드에서 '세션 시작'을 누르거나 Kali 터미널에서 'sudo python3 -m practice.karma_lab'을 실행하세요. 물리 어댑터가 없으면 mac80211_hwsim 가상 랩이 자동 구성됩니다.",
      "무선 캡처와 가상 PNL 단말이 준비되었습니다. 저장 네트워크(Cafe_Free_WiFi 등) Directed Probe가 관측되면 정상 기준이 자동 확보됩니다.",
      "정상 기준(PNL 탐색 · 응답 KARMA AP 없음)이 확보되었습니다. 'KARMA 공격 실행'으로 모든 Probe에 응답하는 AP를 시작해 보세요.",
      "KARMA AP가 실행 중입니다. '통제 Probe 검증'으로 거짓 응답을 증명한 뒤, 'Open 자동 연결 해제'와 'MAC 랜덤화 적용' 버튼으로 단말 방어 효과를 실시간 패킷으로 검증해 보세요.",
      "단말 방어가 검증되었거나 공격이 중지되었습니다. 방어 전후 PNL 노출·MAC 변경·유인 차단 근거와 오프라인 S5 분석 결과를 확인한 뒤 '전체 종료'로 장치를 정리하세요.",
    ];
    put("karmaCurrentGuide", karmaSession?.errors?.length
      ? karmaSession.errors.at(-1)
      : (!active && karmaSession ? "세션이 종료되었습니다. 마지막 관측 근거와 보존된 PCAP·S5 분석 결과를 확인할 수 있습니다." : stageGuides[v.stage]));

    // 2.5 Defense status banner & pills
    const defBanner = $("karmaDefenseBanner");
    const defBadge = $("karmaDefenseBadge");
    if (defBanner) {
      defBanner.classList.toggle("is-protected", anyDefense);
      defBanner.classList.toggle("is-verified", defenseVerified);
    }
    if (defBadge) {
      defBadge.className = "arp-state-chip " + (
        defenseVerified ? "state-protected"
          : anyDefense ? "state-normal"
            : suspects.length > 0 ? "state-poisoned" : "state-idle"
      );
      defBadge.textContent = (autoJoinVerified && macRandVerified)
        ? "자동연결 차단 · MAC 랜덤화 검증 완료"
        : autoJoinVerified
          ? "Open 자동 연결 해제 검증됨"
          : macRandVerified
            ? "MAC 랜덤화 검증됨"
            : anyDefense
              ? "방어 적용 중 (패킷 검증 대기)"
              : suspects.length > 0
                ? "KARMA 유인 취약 (방어 미적용)"
                : "방어 대기";
    }
    const defSummary = (autoJoinVerified && macRandVerified)
      ? `Open 자동 연결 해제(Wildcard ${postDefWildcard}건 · PNL 0건 · 유인 0건) 및 MAC 랜덤화(${postDefLaaMacs.slice(0, 2).join(", ")})가 실제 패킷으로 모두 확인되었습니다.`
      : autoJoinVerified
        ? `Open 자동 연결 해제 확인 · Wildcard 탐색 ${postDefWildcard}건 관측, 방어 후 PNL 노출 0건 · KARMA 유인 0건`
        : macRandVerified
          ? `MAC 랜덤화 확인 · 고정 MAC(${defense.permanent_victim_mac || "—"}) 미노출, 임시 LAA MAC(${postDefLaaMacs.slice(0, 2).join(", ")}) 송출 관측`
          : anyDefense
            ? `단말 방어 활성 (${[autoJoinDisabled ? "Open 자동 연결 해제" : "", macRandEnabled ? "MAC 랜덤화" : ""].filter(Boolean).join(" · ")}) — 새 Probe 패킷 수신 시 자동 검증됩니다.`
            : suspects.length > 0
              ? "KARMA AP 다중 응답이 관측되고 있습니다 — 상단 'Open 자동 연결 해제' · 'MAC 랜덤화 적용' 버튼으로 방어 효과를 검증하세요."
              : "방어 미적용 · 저장된 Open PNL 자동 연결 허용 및 고정 MAC 탐색 (KARMA 유인 취약)";
    put("karmaDefenseSummary", defSummary);

    html("karmaDefensePills", [
      `<span class="evil-defense-pill ${autoJoinVerified ? "is-on" : autoJoinDisabled ? "is-on" : suspects.length ? "is-warn" : ""}">Open 자동 연결: ${autoJoinVerified ? "해제 · 검증됨" : autoJoinDisabled ? "해제 (검증 대기)" : "허용 (PNL 노출)"}</span>`,
      `<span class="evil-defense-pill ${macRandVerified ? "is-on" : macRandEnabled ? "is-on" : ""}">MAC 랜덤화: ${macRandVerified ? `활성 · LAA ${postDefLaaMacs.length}건` : macRandEnabled ? "활성 (검증 대기)" : "비활성 (고정 MAC)"}</span>`,
      `<span class="evil-defense-pill ${postDefWildcard > 0 ? "is-on" : ""}">Wildcard 탐색: ${autoJoinDisabled ? `방어 후 ${postDefWildcard}건` : `${wildcardProbes}건`}</span>`,
      `<span class="evil-defense-pill ${autoJoinDisabled && postDefLured === 0 && postDefPnl === 0 ? "is-on" : (postDefLured > 0 || postDefPnl > 0) ? "is-warn" : ""}">방어 후 PNL/유인: ${autoJoinDisabled ? `PNL ${postDefPnl} · 유인 ${postDefLured}` : `전체 유인 ${luredClients.length}대`}</span>`,
    ].join(""));

    // 3. Role / device cards
    const roles = karmaSession?.roles || [];
    const txRole = roles.find((r) => r.role === "transmitter");
    const radioRole = roles.find((r) => r.role === "radio");
    const victimRole = roles.find((r) => String(r.role || "").startsWith("victim"));
    const at0Capture = karmaSession?.capture?.karma_ap;

    const currentVictimMac = defense.current_victim_mac || victimRole?.mac || devices.victim?.mac || "—";
    const permVictimMac = defense.permanent_victim_mac || victimRole?.permanent_mac || devices.victim?.permanent_mac || "";
    const victimDefenseTags = [
      autoJoinDisabled ? "자동연결 해제" : "",
      macRandEnabled ? "MAC 랜덤화" : "",
    ].filter(Boolean);
    const victimSub = victimDefenseTags.length
      ? `방어: ${victimDefenseTags.join(" · ")}${permVictimMac && currentVictimMac !== permVictimMac ? ` (고정 ${permVictimMac})` : ""}`
      : (exposedSsids.length ? `노출 PNL: ${exposedSsids.slice(0, 4).join(", ")}` : (devices.victim?.pnl?.length ? `설정 PNL: ${devices.victim.pnl.join(", ")}` : "저장된 Wi-Fi 이름 탐색 대기"));

    const hostCards = [
      {
        title: "가상 PNL 단말",
        tag: victimDefenseTags.length ? victimDefenseTags[0] : (victimRole ? (devices.victim?.netns || "netns") : "외부 기기"),
        main: victimRole ? `${victimRole.name} · MAC ${currentVictimMac}` : (exposedSsids.length ? `외부 단말 ${e.directed_probes?.length || 1}대 관측` : "Directed Probe 대기"),
        sub: victimSub,
        cls: defenseVerified ? "is-ready" : luredClients.length ? "is-poisoned" : exposedSsids.length ? "is-ready" : "",
      },
      {
        title: "KARMA AP 송신기",
        tag: txRole ? txRole.name : "airbase-ng -P",
        main: suspects.length ? `BSSID ${suspects[0].bssid} (${suspects[0].responded_ssids?.length || 0}개 SSID 응답)` : (runningAttack ? "KARMA AP 실행 중 · Probe 대기" : "공격 시작 전"),
        sub: txRole ? `${txRole.phy} · ${isVirtual ? "hwsim 가상 라디오" : "물리 어댑터"}` : "세션 시작 시 자동 배정",
        cls: runningAttack || suspects.length ? "is-attack" : txRole ? "is-ready" : "",
      },
      {
        title: "무선 탐지 센서",
        tag: radioRole ? radioRole.name : "monitor",
        main: karmaSession?.capture?.radio ? `radio: ${karmaSession.capture.radio.status} (${karmaSession.capture.radio.count}개)` : "캡처 대기",
        sub: `Probe Req ${e.counts?.["Probe Request"] || 0} · Probe Resp ${e.counts?.["Probe Response"] || 0}`,
        cls: karmaSession?.capture?.radio?.status === "receiving" ? "is-ready" : "",
      },
      {
        title: "AP 측 DHCP (at0)",
        tag: at0Capture ? "at0 캡처 중" : "10.0.0.1",
        main: luredClients.some((c) => c.dhcp_ip)
          ? luredClients.filter((c) => c.dhcp_ip).map((c) => `${c.dhcp_ip} (${c.mac})`).join(", ")
          : (at0Capture ? `at0: ${at0Capture.status} (${at0Capture.count}개)` : "DHCP ACK 미관측"),
        sub: luredClients.length ? `유인 기기 ${luredClients.length}대 관측` : "클라이언트 자동 연결 대기",
        cls: luredClients.some((c) => c.dhcp_ip) ? "is-attack" : at0Capture ? "is-ready" : "",
      },
    ];
    html("karmaLiveHosts", hostCards.map((c) => `
      <article class="arp-live-host ${c.cls}">
        <header><strong>${escape(c.title)}</strong><code>${escape(c.tag)}</code></header>
        <p class="mono">${escape(c.main)}</p>
        <small>${escape(c.sub)}</small>
      </article>
    `).join(""));

    // 4. BSSID multi-SSID responder cards
    html("karmaResponderCards", responders.length
      ? responders.map((r) => {
          const verdict = r.verdict || "normal";
          const cls = verdict === "attack" ? "state-poisoned" : verdict === "suspect" ? "state-warning" : "state-normal";
          const badge = verdict === "attack" ? "S5 KARMA 의심 (다중 응답)" : verdict === "suspect" ? "미광고 응답 주의" : "정상 단일 응답";
          const ssids = r.responded_ssids || [];
          const unadvSet = new Set(r.unadvertised_ssids || []);
          const ctrlSet = new Set(r.controlled_hits || []);
          const chips = ssids.map((s) => {
            const chipCls = ctrlSet.has(s) ? "is-controlled" : unadvSet.has(s) ? "is-unadv" : "";
            const tag = ctrlSet.has(s) ? "통제 Probe" : unadvSet.has(s) ? "미광고" : "Beacon";
            return `<span class="karma-ssid-chip ${chipCls}"><code>${escape(s)}</code><small>${tag}</small></span>`;
          }).join("");
          return `
            <article class="ap-card arp-cache-card karma-responder-card ${cls}">
              <header class="ap-card-head">
                <strong class="mono">${escape(r.bssid)}</strong>
                <span class="arp-state-chip ${cls}">${escape(badge)}</span>
              </header>
              <p class="arp-owner-sub">CH ${escape(r.channel ?? "—")} · ${escape(r.security || r.enc || "OPEN")} · 응답 ${r.probe_resp_count || 0}건${r.avg_latency_ms != null ? ` · 평균 ${r.avg_latency_ms}ms` : ""}</p>
              <div class="karma-ssid-list">${chips || '<span class="live-empty">응답 SSID 없음</span>'}</div>
            </article>
          `;
        }).join("")
      : '<p class="live-empty arp-grid-empty">아직 관측된 Probe Response 응답 BSSID가 없습니다. 정상 구간에서는 저장 네트워크가 주변에 없으면 응답이 관측되지 않습니다.</p>');

    // 5. Baseline vs Current comparison table
    const compareRows = [
      ["노출된 PNL SSID 수 (Directed Probe)", baseline ? `${baseline.exposed_ssids?.length || 0}개 (${(baseline.exposed_ssids || []).slice(0, 3).join(", ") || "—"})` : null, `${exposedSsids.length}개${exposedSsids.length ? ` (${exposedSsids.slice(0, 3).join(", ")}${exposedSsids.length > 3 ? "…" : ""})` : ""}`, false],
      ["단일 BSSID 최대 응답 SSID 수 (S5 기준 ≥ 3)", baseline ? `${baseline.max_ssids_per_bssid ?? 0}개` : null, `${maxSsids}개`, maxSsids >= 2 && maxSsids > (baseline?.max_ssids_per_bssid ?? 0)],
      ["사전 Beacon 미광고 Probe 응답 SSID", baseline ? "0개" : null, `${unadvertisedCount}개`, unadvertisedCount > 0],
      ["통제 Probe (가짜 SSID) 응답률", baseline ? "미실시" : null, controlledSent ? `${controlledResponded} / ${controlledSent} 응답` : "미실시", controlledResponded > 0],
      ["자동 연결 / DHCP 유인 기기", baseline ? `${baseline.lured_client_count ?? 0}대` : null, luredClients.length ? `${luredClients.length}대 (${luredClients.map((c) => c.dhcp_ip || c.mac).slice(0, 2).join(", ")})` : "0대", luredClients.length > 0 && !autoJoinVerified],
      [
        "Open 자동 연결 해제 (PNL 차단 · Wildcard 전환)",
        baseline ? "허용 (PNL 탐색)" : null,
        autoJoinVerified
          ? `검증됨 · Wildcard ${postDefWildcard}건 · PNL 0건 · 유인 0건`
          : autoJoinDisabled
            ? `적용 중 · Wildcard ${postDefWildcard}건 · PNL ${postDefPnl}건 · 유인 ${postDefLured}건`
            : "미적용 (자동 연결 허용)",
        autoJoinVerified,
      ],
      [
        "단말 MAC 랜덤화 (임시 LAA 송출 검증)",
        baseline ? (permVictimMac ? `고정 MAC (${permVictimMac})` : "고정 MAC") : null,
        macRandVerified
          ? `검증됨 · 임시 LAA ${postDefLaaMacs.slice(0, 2).join(", ")} (고정 MAC 미노출)`
          : macRandEnabled
            ? `적용 중 · LAA ${postDefLaaMacs.length}건 · 고정 MAC ${postDefPermProbes}건`
            : "미적용 (고정 MAC 사용)",
        macRandVerified,
      ],
    ];
    html("karmaCompareBody", compareRows.map(([label, before, after, changed]) => `
      <tr>
        <th>${escape(label)}</th>
        <td class="mono">${escape(baseline ? (before ?? "—") : (karmaSession ? "기준 확보 대기" : "—"))}</td>
        <td class="mono ${changed ? "is-changed" : ""}">${escape(after)}</td>
      </tr>
    `).join(""));

    put("karmaBaselineInfo", baseline
      ? `정상 기준 자동 확보 ${time(baseline.time)} · 기준 노출 PNL ${baseline.exposed_ssids?.length || 0}개 · 단일 BSSID 최대 응답 ${baseline.max_ssids_per_bssid ?? 0}개${e.attack_at ? ` / 공격 시작 ${time(e.attack_at)}` : ""}`
      : karmaSession
        ? "Directed Probe Request가 관측되면 공격 전 정상 기준을 자동으로 확보합니다."
        : "실습 세션을 시작하면 실제 무선 패킷으로 정상 기준을 자동 확보합니다.");

    // 6. Probe Request <-> Probe Response pairing table
    const shownPairs = filterPairs(pairs, activePairFilter);
    html("karmaProbePairBody", shownPairs.slice().reverse().slice(0, 120).map((p) => {
      const verdictText = !p.bssid
        ? "응답 없음 (정상)"
        : p.is_controlled
          ? "통제 Probe 거짓 응답!"
          : p.suspect_bssid
            ? "단일 BSSID 다중 응답 (S5)"
            : p.unadvertised
              ? "미광고 SSID 응답"
              : "단일 SSID 응답";
      const tone = !p.bssid ? "normal" : (p.is_controlled || p.suspect_bssid) ? "attack" : p.unadvertised ? "warning" : "normal";
      const reqCell = p.req_id
        ? `<button type="button" class="exec-chip" data-packet-ref="${escape(p.req_id)}">#${p.req_frame ?? "?"}</button>`
        : "—";
      const respCell = p.resp_id
        ? `<button type="button" class="exec-chip" data-packet-ref="${escape(p.resp_id)}">#${p.resp_frame ?? "?"}</button>`
        : "—";
      const ssidBadge = p.is_controlled ? ' <span class="karma-probe-tag">통제</span>' : "";
      return `
        <tr class="${tone === "attack" ? "detect-tone-attack" : ""}">
          <td>${reqCell}</td>
          <td class="mono">${escape(p.client || "—")}</td>
          <td><code>${escape(p.ssid || "—")}</code>${ssidBadge}</td>
          <td>${respCell}</td>
          <td class="mono">${escape(p.bssid || "응답 관측 안 됨")}</td>
          <td class="mono">${p.latency_ms != null ? `${p.latency_ms}ms` : "—"}</td>
          <td><span class="detect-verdict detect-tone-${tone}">${escape(verdictText)}</span></td>
        </tr>
      `;
    }).join("") || '<tr><td colspan="7">아직 캡처된 Directed Probe Request / Response 쌍이 없습니다.</td></tr>');

    put("karmaProbePairCount", `표시 ${Math.min(shownPairs.length, 120)}건 / 필터 일치 ${shownPairs.length}건 · 전체 쌍 ${pairs.length}건`);
    doc.querySelectorAll?.("[data-karma-filter]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.karmaFilter === activePairFilter));
    });

    // 7. Findings
    html("karmaFindings", v.findings.length
      ? v.findings.map((f) => `
          <article class="${f.tone === "defense" ? "evil-finding-defense" : ""}">
            ${f.ref ? `<button type="button" class="exec-chip" data-packet-ref="${escape(f.ref)}">${escape(f.text)}</button>` : `<strong>${escape(f.text)}</strong>`}
            <p>${escape(f.interpretation)}</p>
          </article>`).join("")
      : "<p class='live-empty'>현재 캡처 범위에서 관측된 S5 다중 응답·통제 Probe 거짓 응답·자동 연결·단말 방어 검증 근거가 아직 없습니다.</p>");

    // 8. Right-side KARMA practice guide
    let guide = {
      title: "KARMA 실습 세션 시작 (가상 랩 자동 지원)",
      command: "session start",
      description: "유휴 무선 어댑터 2개(없으면 mac80211_hwsim 3라디오 + 가상 PNL 단말 자동 생성)를 배정하고 무선 연속 캡처를 시작합니다.",
      observe: "가상 단말(또는 실습 기기)이 저장된 Wi-Fi 이름(Cafe_Free_WiFi, Library_Guest, Station_Guest)을 Directed Probe Request로 송출하고 응답이 없는 정상 상태를 확인하세요.",
    };
    if (isCli && active) {
      guide = runningAttack
        ? {
            title: "Kali CLI KARMA 공격 진행 중 — 통제 Probe · 방어 검증",
            command: "sudo python3 -m practice.karma_lab --probe-test",
            description: "다른 터미널에서 위 명령으로 존재하지 않는 테스트 SSID 3건을 보내 KARMA AP가 거짓 응답하는지 검증하세요. 방어 검증은 --disable-autojoin --mac-randomization 옵션으로 랩을 실행해 비교할 수 있습니다.",
            observe: "단일 BSSID의 다중 SSID 응답 카드, 통제 Probe 응답률, 자동 Association / DHCP ACK 및 방어 배너를 확인하세요.",
          }
        : {
            title: "Kali CLI 가상 랩 연동됨 — KARMA AP 실행",
            command: "sudo python3 -m practice.karma_lab --attack",
            description: "가상 PNL 단말의 Directed Probe 기준이 확보되었습니다. 다른 터미널에서 위 명령으로 airbase-ng -P를 시작하세요.",
            observe: "시작 직후 동일 BSSID가 모든 요청 SSID에 Probe Response를 보내고 가상 단말이 자동 연결되는지(또는 방어 모드에서 차단되는지) 확인하세요.",
          };
    } else if (active) {
      if (stopping) {
        guide = { title: "세션 정리 및 S5 자동 분석 중", command: "", description: "프로세스를 종료하고 가상 랩/장치를 복원하며 radio.pcapng 오프라인 분석을 수행합니다.", observe: "보존된 PCAP 경로와 최종 S5 탐지 결과를 확인하세요." };
      } else if (!baseline) {
        guide = { title: "정상 PNL 탐색 기준 자동 확보 중", command: "", description: isVirtual ? "가상 단말(wfsat-karma-victim)이 저장된 PNL SSID로 Directed Probe를 송출하고 있습니다." : "무선 캡처와 기기의 Directed Probe Request를 수신 중입니다.", observe: "Probe Request 표에 요청 SSID가 쌓이고 응답 BSSID가 비어 있는 정상 상태를 확인하세요." };
      } else if (!runningAttack && !hadAttack) {
        guide = { title: "KARMA AP (airbase-ng -P) 실행", command: "session attack", description: "정상 기준을 보존한 상태에서 모든 Probe Request에 응답하는 KARMA AP와 DHCP(at0)를 시작합니다.", observe: "단일 BSSID가 Cafe_Free_WiFi·Library_Guest·Station_Guest 등 서로 다른 이름에 모두 응답하고 단말이 자동 연결되는지 확인하세요." };
      } else if (runningAttack && controlledSent === 0) {
        guide = { title: "통제 Probe(가짜 SSID) 능동 검증", command: "session probe-test", description: "존재하지 않는 무작위 SSID 3건(WFSAT_ProbeTest_*)을 송출해 의심 BSSID가 거짓 응답하는지 검증합니다.", observe: "통제 Probe 3/3 응답이 관측되면 단순 다중 SSID 공유기가 아닌 KARMA AP임을 입증할 수 있습니다." };
      } else if (runningAttack && !autoJoinDisabled) {
        guide = { title: "방어 ① Open Wi-Fi 자동 연결 해제 적용", command: "session defend-autojoin", description: "가상 단말의 저장된 Open PNL 자동 연결을 끄고 Wildcard 탐색으로 전환합니다. KARMA AP가 켜진 상태에서도 유인이 차단되는지 검증할 수 있습니다.", observe: "상단 방어 배너에서 'Open 자동 연결 해제 검증됨'(Wildcard 증가 · 방어 후 PNL/유인 0건)을 확인하세요." };
      } else if (runningAttack && !macRandEnabled) {
        guide = { title: "방어 ② 단말 MAC 랜덤화 적용", command: "session defend-macrand", description: "단말에 preassoc_mac_addr=1 및 임시 LAA MAC을 적용해 Probe Request에서 고정 MAC 주소가 노출되지 않도록 차단합니다.", observe: "방어 배너와 가상 PNL 단말 카드에서 고정 MAC 대신 임시 LAA MAC이 패킷으로 검증되는지 확인하세요." };
      } else if (runningAttack) {
        guide = { title: "단말 방어 검증 완료 — 공격 중지 및 복구 확인", command: "session stop-attack", description: "KARMA AP(airbase-ng/dnsmasq)만 중지합니다. 센서 캡처와 가상 단말은 유지되어 방어 전후와 복구 구간을 비교할 수 있습니다.", observe: "공격 중지 후 새 Probe Request에 거짓 응답이 멈추는지 확인하고 '전체 종료'로 마무리하세요." };
      } else {
        guide = { title: "복구 확인 후 전체 종료 및 S5 분석", command: "session stop", description: "세션을 종료해 가상 랩/어댑터를 복원합니다. 종료 시 radio.pcapng에 대해 자동으로 S5 오프라인 탐지를 실행합니다.", observe: "PCAP 탐지 결과 표와 보존된 radio.pcapng 경로를 확인하세요." };
      }
    }
    put("karmaGuideTitle", guide.title);
    put("karmaGuideDescription", guide.description);
    put("karmaGuideCommand", guide.command || "");
    if ($("karmaGuideCommand")) $("karmaGuideCommand").hidden = !guide.command;
    put("karmaGuideObserve", guide.observe);

    if (!doc.__wfsatKarmaClicks) {
      doc.addEventListener("click", (ev) => {
        const flt = ev.target.closest?.("[data-karma-filter]");
        if (flt) {
          activePairFilter = flt.dataset.karmaFilter;
          render(doc, doc.__wfsatKarmaSession, doc.__wfsatKarmaDetections, doc.__wfsatKarmaEnabled, doc.__wfsatKarmaBusy);
        }
      });
      doc.__wfsatKarmaClicks = true;
    }
    doc.__wfsatKarmaSession = karmaSession;
    doc.__wfsatKarmaDetections = detections;
    doc.__wfsatKarmaEnabled = enabled;
    doc.__wfsatKarmaBusy = busy;
  }

  const api = { deriveView, render, filterPairs };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WFSATKarmaPractice = api;
})(typeof window === "undefined" ? globalThis : window);
