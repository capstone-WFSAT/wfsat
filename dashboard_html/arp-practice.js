/* Real-time ARP Spoofing practice renderer (packet + ip neigh + Static ARP/DAI defense + S7 offline). */
(function (root) {
  "use strict";

  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const time = (value) => (value ? new Date(value).toISOString().replace("T", " ").replace("Z", "") : "—");

  function deriveView(session, detections) {
    const e = session?.evidence || {};
    const devices = e.devices || {};
    const defense = e.defense || detections?.arp_timeline?.defense || {};
    const baseline = e.baseline || null;
    const active = !!session?.active;
    const isCli = session?.source === "cli";
    const isLan = session?.mode === "lan" || e.mode === "lan";
    const stopping = session?.status === "stopping";
    const poisoned = !!(e.client_poisoned || e.gateway_poisoned);
    const ttlDropped = !!e.ttl_dropped;
    const staticEnabled = !!defense.static_arp_enabled;
    const staticObserved = !!(defense.client_static_observed && defense.gateway_static_observed);
    const staticVerified = !!defense.static_arp_verified;
    const daiEnabled = !!defense.dai_enabled;
    const daiBackend = defense.dai_backend || "";
    const daiDropped = Number(defense.dai_dropped_packets || 0);
    const daiVerified = !!defense.dai_verified;
    const anyDefense = staticEnabled || daiEnabled;
    const defenseVerified = staticVerified || daiVerified;

    const runningAttack = session?.attack_status === "running" || poisoned || ttlDropped;
    const hadAttack = !!(e.attack_at || e.spoofed_arp_count > 0 || e.attacker_icmp_count > 0);
    const offlineFindings = Array.isArray(detections?.offline_findings)
      ? detections.offline_findings
      : (!session && Array.isArray(detections?.findings) ? detections.findings : []);
    const offlineTimeline = detections?.offline_arp_timeline || (!session ? detections?.arp_timeline : null);

    let stage = 0;
    if (active || session) {
      if (!baseline) stage = 1;
      else if (!hadAttack && !runningAttack) stage = 2;
      else if (runningAttack && !defenseVerified) stage = 3;
      else stage = 4;
    } else if (offlineFindings.length > 0) {
      stage = 4;
    }

    const findings = [];
    const gwIp = devices.gateway?.ip || "게이트웨이";
    const clIp = devices.client?.ip || "단말";
    const atkIface = devices.attacker?.iface || "공격자 인터페이스";

    if (staticVerified) {
      findings.push({
        ref: defense.static_arp_verified_ref || "",
        tone: "defense",
        text: `방어 검증 · 정적 ARP(PERMANENT) 적용으로 위조 ARP ${defense.post_static_spoofed_arp || 0}건 무시 및 정상 경로(TTL ${e.latest_client_reply_ttl ?? baseline?.client_reply_ttl ?? "—"}) 유지`,
        interpretation: "단말(client0)과 게이트웨이(br-lan) ARP 엔트리가 PERMANENT로 고정되어 커널이 위조 ARP Reply를 무시하고 직접 경로를 유지했습니다."
      });
    }
    if (daiVerified) {
      const dropLabel = daiDropped > 0 ? daiDropped : (defense.post_dai_attacker_spoofed_arp || 0);
      findings.push({
        ref: defense.dai_verified_ref || "",
        tone: "defense",
        text: `방어 검증 · 브리지 DAI${daiBackend ? ` (${daiBackend})` : ""} 필터가 위조 ARP ${dropLabel}건 차단 및 정상 매핑 유지`,
        interpretation: "게이트웨이 브리지(br-lan) 인그레스에서 IP–MAC–포트 바인딩과 일치하지 않는 위조 ARP 프레임이 드롭되어 단말과 게이트웨이에 도달하지 못했습니다."
      });
    }

    if (e.client_poisoned) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        tone: "attack",
        text: `단말 ARP 테이블 오염 · ${gwIp} → ${e.client_gw_mac} (원래 ${devices.gateway?.mac || "—"})`,
        interpretation: `단말이 게이트웨이(${gwIp})의 MAC을 다른 주소로 기억하고 있어 외부 트래픽이 그 장치로 향합니다.`
      });
    }
    if (e.gateway_poisoned) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        tone: "attack",
        text: `게이트웨이 ARP 테이블 오염 · ${clIp} → ${e.gateway_client_mac} (원래 ${devices.client?.mac || "—"})`,
        interpretation: `게이트웨이가 단말(${clIp})의 MAC을 다른 주소로 기억하고 있어 응답 트래픽도 공격자를 거칩니다.`
      });
    }
    if (e.ttl_dropped) {
      findings.push({
        ref: e.latest_client_reply_ref || "",
        tone: "attack",
        text: `단말 수신 ICMP TTL 감소 · ${baseline?.client_reply_ttl ?? "—"} → ${e.latest_client_reply_ttl}`,
        interpretation: "패킷이 중간 홉(공격자 ip_forward)을 한 번 더 거쳐 TTL이 1 줄어들었습니다."
      });
    }
    if (e.attacker_icmp_count > 0) {
      findings.push({
        ref: e.last_attacker_icmp_ref || "",
        tone: "attack",
        text: `공격자(${atkIface})에서 단말↔서버 ICMP ${e.attacker_icmp_count}개 가로채기 관측`,
        interpretation: `정상 브리지 스위칭에서는 ${atkIface}에 잡히지 않던 단말↔서버 왕복 패킷이 공격자 인터페이스를 통과하고 있습니다.`
      });
    }
    if (e.spoofed_arp_count > 0 && !e.client_poisoned && !e.gateway_poisoned && !e.ttl_dropped) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        tone: defenseVerified ? "defense" : "warning",
        text: defenseVerified
          ? `위조 ARP Reply ${e.spoofed_arp_count}건 관측 — 방어 적용으로 캐시 오염 차단됨`
          : `위조 ARP Reply 누적 ${e.spoofed_arp_count}건 관측 후 정상 매핑 복구됨`,
        interpretation: defenseVerified
          ? "공격자가 위조 ARP Reply를 주입했으나 정적 ARP 또는 브리지 DAI 방어가 적용되어 양쪽 ARP 캐시와 직접 경로가 보호되었습니다."
          : "공격 중 위조 ARP Reply가 주입되었으며 현재는 원래 게이트웨이·단말 MAC으로 복원되었습니다."
      });
    }

    if (offlineFindings.length > 0 && (!session || !findings.length)) {
      for (const ofn of offlineFindings) {
        findings.push({
          ref: "",
          tone: ofn.severity === "HIGH" ? "attack" : "warning",
          text: `[오프라인 PCAP S7 · ${ofn.severity || "INFO"}] ${ofn.ssid || ofn.ip || ofn.type} (${ofn.suspect_bssid || "—"})`,
          interpretation: Array.isArray(ofn.reasons) && ofn.reasons.length
            ? ofn.reasons.join(" · ")
            : "오프라인 PCAP(et_detector.py --scenario arp-spoofing) 분석에서 탐지된 ARP 스푸핑 근거입니다."
        });
      }
    }

    return {
      e, devices, defense, baseline, active, isCli, isLan, stopping,
      poisoned, ttlDropped, runningAttack, hadAttack,
      staticEnabled, staticObserved, staticVerified,
      daiEnabled, daiBackend, daiDropped, daiVerified,
      anyDefense, defenseVerified,
      offlineFindings, offlineTimeline,
      stage, findings
    };
  }

  function filterFrames(frames, filter) {
    const list = Array.isArray(frames) ? frames : [];
    if (filter === "arp") return list.filter((f) => f.arp_op === 1 || f.arp_op === 2);
    if (filter === "icmp") return list.filter((f) => f.icmp_type === 0 || f.icmp_type === 8);
    if (filter === "attacker") return list.filter((f) => f.source === "attacker");
    return list;
  }

  function describeEndpoints(f) {
    if (f.arp_op === 1 || f.arp_op === 2) {
      const src = f.arp_src_ip ? `${f.arp_src_ip} (${f.arp_src_mac || f.src || "—"})` : (f.src || "—");
      const dst = f.arp_dst_ip ? `${f.arp_dst_ip}${f.arp_dst_mac ? ` (${f.arp_dst_mac})` : ""}` : (f.dst || "—");
      const note = f.arp_op === 2 ? "Reply (IP→MAC 주장)" : "Request (Who has?)";
      return { src, dst, note };
    }
    if (f.icmp_type === 0 || f.icmp_type === 8) {
      const src = `${f.ip_src || "—"} (${f.src || "—"})`;
      const dst = `${f.ip_dst || "—"} (${f.dst || "—"})`;
      const seq = f.icmp_seq != null ? ` · seq=${f.icmp_seq}` : "";
      const note = `TTL ${f.ttl ?? "—"}${seq}`;
      return { src, dst, note };
    }
    return { src: f.src || "—", dst: f.dst || "—", note: f.label || "—" };
  }

  let selectedId = null;
  let selectedFrame = null;
  let activeFilter = "all";
  let lastSessionId = "";

  function render(doc, session, detections, enabled, busy = false) {
    // Backward compatibility if called with legacy 4-arg signature (doc, session, enabled, busy)
    if (typeof detections === "boolean") {
      busy = !!enabled;
      enabled = detections;
      detections = null;
    }
    const $ = (id) => doc.getElementById(id);
    if (!$("arpPracticePanel")) return;

    const arpSession = session?.scenario === "arp-spoofing" ? session : null;
    if (lastSessionId !== (arpSession?.id || "")) {
      selectedId = null;
      selectedFrame = null;
      activeFilter = "all";
      lastSessionId = arpSession?.id || "";
    }

    const v = deriveView(arpSession, detections);
    const {
      e, devices, defense, baseline, active, isCli, isLan, stopping, runningAttack,
      staticEnabled, staticObserved, staticVerified,
      daiEnabled, daiBackend, daiDropped, daiVerified,
      anyDefense, defenseVerified, offlineFindings, offlineTimeline
    } = v;
    const put = (id, text) => { if ($(id)) $(id).textContent = text; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };

    // 1. Source badge & buttons
    const srcBadge = $("arpSourceBadge");
    if (srcBadge) {
      if (!arpSession) {
        srcBadge.textContent = offlineFindings.length ? "저장된 PCAP 분석(S7)" : "대기 중";
        srcBadge.dataset.state = offlineFindings.length ? "stopped" : "idle";
      } else if (isLan) {
        srcBadge.textContent = active ? "일반 LAN 실시간 탐지" : "일반 LAN 최종 기록";
        srcBadge.dataset.state = active ? "running" : "stopped";
      } else if (isCli) {
        srcBadge.textContent = active ? "Kali CLI 실시간 연동" : "Kali CLI 최종 기록";
        srcBadge.dataset.state = active ? "running" : "stopped";
      } else {
        srcBadge.textContent = active ? "대시보드 세션 실행 중" : `세션 ${arpSession.status || "종료"}`;
        srcBadge.dataset.state = active ? "running" : "stopped";
      }
    }

    const canControl = enabled && !busy && !isCli;
    if ($("arpStartBtn")) $("arpStartBtn").disabled = !enabled || busy || active;
    if ($("arpAttackBtn")) $("arpAttackBtn").disabled = !canControl || !active || !baseline || runningAttack || stopping;
    if ($("arpStaticBtn")) {
      $("arpStaticBtn").disabled = !canControl || !active || stopping;
      $("arpStaticBtn").textContent = staticEnabled ? "3. 정적 ARP 방어 해제" : "3. 정적 ARP 방어 적용";
      $("arpStaticBtn").classList.toggle("is-active-defense", staticEnabled);
    }
    if ($("arpDaiBtn")) {
      $("arpDaiBtn").disabled = !canControl || !active || stopping;
      $("arpDaiBtn").textContent = daiEnabled ? "4. 브리지 DAI 방어 해제" : "4. 브리지 DAI 방어 적용";
      $("arpDaiBtn").classList.toggle("is-active-defense", daiEnabled);
    }
    if ($("arpStopAttackBtn")) $("arpStopAttackBtn").disabled = !canControl || !active || (!runningAttack && arpSession?.attack_status !== "running") || stopping;
    if ($("arpStopBtn")) $("arpStopBtn").disabled = !canControl || !active || stopping;
    if ($("arpAnalyzeBtn")) $("arpAnalyzeBtn").disabled = !enabled || busy;
    if ($("arpResetBtn")) {
      $("arpResetBtn").disabled = !enabled || busy || stopping;
      $("arpResetBtn").textContent = stopping ? "초기화 중…" : "↺ 초기화";
    }

    // 2. Stepper & top guide
    $("arpPhaseSteps")?.querySelectorAll("li").forEach((li, index) => {
      li.classList.toggle("is-done", index < v.stage);
      if (index === v.stage) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    const stageGuides = [
      "대시보드에서 '세션 시작'을 누르거나 Kali 터미널에서 'sudo python3 -m practice.arp_network'를 실행하세요.",
      "4개 격리 네임스페이스와 tshark 캡처가 준비되었습니다. 2초 주기 ping으로 정상 ARP·TTL(63) 기준을 자동 확보 중입니다.",
      "정상 기준(게이트웨이 MAC · TTL 63)이 확보되었습니다. 'ARP 스푸핑 실행'으로 공격을 시작하거나 방어를 미리 적용해 보세요.",
      "양방향 ARP 오염과 MITM(TTL 감소·atk0 가로채기)이 관측 중입니다. '정적 ARP 방어' 또는 '브리지 DAI 방어'로 스푸핑을 실시간 차단해 보세요.",
      defenseVerified
        ? "방어 효과(정적 ARP 또는 브리지 DAI 차단)가 실제 커널 상태·패킷으로 검증되었습니다. '세션 PCAP 분석 (S7)' 후 '전체 종료'로 정리하세요."
        : "공격이 중지되어 정상 ARP와 TTL(63)이 복구되었습니다. 전후 변화와 S7 오프라인 분석을 확인한 뒤 '전체 종료'로 가상망을 정리하세요."
    ];
    put("arpCurrentGuide", arpSession?.errors?.length
      ? arpSession.errors.at(-1)
      : (!active && arpSession ? "실습망이 정리되었습니다. 마지막 관측 상태와 S7 오프라인 분석 결과·원본 PCAP 경로를 확인할 수 있습니다." : stageGuides[v.stage]));

    // 2.5 Defense status banner & pills
    const defBanner = $("arpDefenseBanner");
    const defBadge = $("arpDefenseBadge");
    if (defBanner) {
      defBanner.classList.toggle("is-protected", anyDefense);
      defBanner.classList.toggle("is-verified", defenseVerified);
    }
    if (defBadge) {
      defBadge.className = "arp-state-chip " + (
        defenseVerified ? "state-protected"
          : anyDefense ? "state-normal"
            : (v.poisoned || v.ttlDropped) ? "state-poisoned" : "state-idle"
      );
      defBadge.textContent = (staticVerified && daiVerified)
        ? "정적 ARP · 브리지 DAI 모두 검증 완료"
        : staticVerified
          ? "정적 ARP 방어 검증됨"
          : daiVerified
            ? "브리지 DAI 방어 검증됨"
            : anyDefense
              ? "방어 적용 중 (공격 차단 검증 대기)"
              : (v.poisoned || v.ttlDropped)
                ? "ARP 스푸핑 취약 (방어 미적용)"
                : "방어 대기";
    }
    const defSummary = (staticVerified && daiVerified)
      ? `정적 ARP(PERMANENT)와 브리지 DAI(${daiBackend || "bridge"} · 차단 ${daiDropped}건)가 모두 작동해 위조 ARP 오염과 MITM이 차단되었습니다.`
      : staticVerified
        ? `정적 ARP(PERMANENT) 검증 완료 · 방어 후 위조 ARP ${defense.post_static_spoofed_arp || 0}건 무시, 양쪽 ARP 정상·TTL ${e.latest_client_reply_ttl ?? baseline?.client_reply_ttl ?? "—"} 유지`
        : daiVerified
          ? `브리지 DAI(${daiBackend || "bridge"}) 검증 완료 · 게이트웨이 브리지에서 위조 ARP ${daiDropped || defense.post_dai_attacker_spoofed_arp || 0}건 드롭, 단말 도달 0건`
          : anyDefense
            ? `방어 활성 (${[staticEnabled ? "정적 ARP(PERMANENT)" : "", daiEnabled ? `브리지 DAI(${daiBackend || "bridge"})` : ""].filter(Boolean).join(" · ")}) — 공격 실행 중 위조 ARP 차단이 자동 검증됩니다.`
            : (v.poisoned || v.ttlDropped)
              ? "현재 ARP 테이블이 오염되었습니다 — 상단 '3. 정적 ARP 방어 적용' 또는 '4. 브리지 DAI 방어 적용'으로 실시간 차단을 검증해 보세요."
              : "방어 미적용 · 동적 ARP 캐시 사용 및 브리지 ARP 무필터 (스푸핑 취약)";
    put("arpDefenseSummary", defSummary);

    html("arpDefensePills", [
      `<span class="evil-defense-pill ${staticVerified || staticObserved ? "is-on" : staticEnabled ? "is-on" : v.poisoned ? "is-warn" : ""}">정적 ARP: ${staticVerified ? "PERMANENT · 검증됨" : staticObserved ? "PERMANENT 적용" : staticEnabled ? "적용 중" : "미적용 (동적)"}</span>`,
      `<span class="evil-defense-pill ${daiVerified || daiEnabled ? "is-on" : v.poisoned ? "is-warn" : ""}">브리지 DAI: ${daiVerified ? `활성(${daiBackend || "bridge"}) · 검증됨` : daiEnabled ? `활성(${daiBackend || "bridge"})` : "비활성"}</span>`,
      `<span class="evil-defense-pill ${daiDropped > 0 ? "is-on" : ""}">DAI 차단 패킷: ${daiDropped}건</span>`,
      `<span class="evil-defense-pill ${defenseVerified ? "is-on" : (v.poisoned || v.ttlDropped) ? "is-warn" : ""}">방어 후 오염: ${anyDefense ? (v.poisoned ? "오염 감지" : "0건 (보호됨)") : (v.poisoned ? "오염됨" : "대기")}</span>`
    ].join(""));

    // 3. Live 4-host cards + real ip neigh ARP tables (only populated from actual session devices)
    const hasDevices = !!(arpSession && Object.keys(devices).length);
    const hostList = isLan
      ? [
          { key: "client", title: "감시 호스트 (LAN)" },
          { key: "gateway", title: "기준 게이트웨이" },
          ...(devices.target ? [{ key: "target", title: "추가 감시 대상" }] : [])
        ]
      : [
          { key: "client", title: "가상 단말" },
          { key: "attacker", title: "가상 공격자" },
          { key: "gateway", title: "게이트웨이(브리지)" },
          { key: "server", title: "테스트 서버" }
        ];
    html("arpLiveHosts", hasDevices
      ? hostList.map(({ key, title }) => {
          const info = devices[key] || {};
          const stateClass = key === "attacker" && runningAttack ? "is-attack"
            : (key === "client" && e.client_poisoned) || (key === "gateway" && e.gateway_poisoned) ? "is-poisoned"
            : info.mac ? "is-ready" : "";
          const extra = key === "gateway" && daiEnabled ? ` · DAI(${daiBackend || "on"})`
            : (key === "client" && defense.client_static_observed) || (key === "gateway" && defense.gateway_static_observed) ? " · PERMANENT" : "";
          return `
            <article class="arp-live-host ${stateClass}">
              <header><strong>${escape(title)}</strong><code>${escape((info.ns || "—") + extra)}</code></header>
              <p class="mono">${escape(info.iface || "—")} · ${escape(info.ip || "—")}</p>
              <small class="mono">MAC ${escape(info.mac || "미확인")}</small>
            </article>
          `;
        }).join("")
      : '<p class="live-empty arp-grid-empty">실행 중인 ARP 실습망이 없습니다. 세션을 시작하면 실제 생성된 네임스페이스·IP·MAC이 표시됩니다.</p>');

    function renderNeighCard(title, ownerIp, targetIp, expectedMac, currentMac, currentState, poisoned, isStatic, isDai) {
      const badge = !currentMac ? "관측 대기"
        : poisoned ? "오염됨 (공격자 MAC)"
        : isStatic ? "정적 고정 (PERMANENT)"
        : isDai ? "정상 매핑 (DAI 보호)"
        : "정상 매핑";
      const cls = !currentMac ? "state-idle"
        : poisoned ? "state-poisoned"
        : (isStatic || isDai) ? "state-protected"
        : "state-normal";
      const macMarkup = poisoned && expectedMac
        ? `<span class="arp-mac-change"><del>${escape(expectedMac)}</del><span class="arp-mac-arrow">→</span><strong class="arp-mac-poisoned">${escape(currentMac)}</strong></span>`
        : `<span class="ap-field-value">${escape(currentMac || "—")}${currentState ? ` <small class="arp-target-role">[${escape(currentState)}]</small>` : ""}</span>`;
      return `
        <article class="ap-card arp-cache-card ${cls}">
          <header class="ap-card-head">
            <strong>${escape(title)}</strong>
            <span class="arp-state-chip ${cls}">${escape(badge)}</span>
          </header>
          <p class="arp-owner-sub">호스트 <code>${escape(ownerIp)}</code> · 출처 <code>ip neigh</code></p>
          <div class="ap-field"><span class="ap-field-label">대상 IP</span><span class="ap-field-value">${escape(targetIp)}</span></div>
          <div class="ap-field ${poisoned ? "differ" : ""}"><span class="ap-field-label">현재 MAC</span>${macMarkup}</div>
        </article>
      `;
    }

    html("arpLiveTables", hasDevices && devices.client && devices.gateway
      ? (isLan
          ? renderNeighCard(
              `호스트 ARP 테이블 (${devices.client.iface})`,
              devices.client.ip, devices.gateway.ip, devices.gateway.mac,
              e.client_gw_mac, e.client_gw_state, !!e.client_poisoned,
              !!defense.client_static_observed, false
            )
          : `
            ${renderNeighCard(`단말 ARP 테이블 (${devices.client.iface})`, devices.client.ip, devices.gateway.ip, devices.gateway.mac, e.client_gw_mac, e.client_gw_state, !!e.client_poisoned, !!defense.client_static_observed, daiEnabled)}
            ${renderNeighCard(`게이트웨이 ARP 테이블 (${devices.gateway.iface})`, devices.gateway.ip, devices.client.ip, devices.client.mac, e.gateway_client_mac, e.gateway_client_state, !!e.gateway_poisoned, !!defense.gateway_static_observed, daiEnabled)}
          `)
      : '<p class="live-empty arp-grid-empty">아직 관측된 ARP 테이블이 없습니다.</p>');

    // 4. Baseline vs Current comparison table
    const gwIpLabel = devices.gateway?.ip ? ` (${devices.gateway.ip})` : "";
    const clIpLabel = devices.client?.ip ? ` (${devices.client.ip})` : "";
    const atkIfLabel = devices.attacker?.iface ? ` (${devices.attacker.iface})` : "";
    const compareRows = [
      [`단말이 기억하는 게이트웨이 MAC${gwIpLabel}`, baseline?.client_gw_mac, arpSession ? (e.client_gw_mac ? `${e.client_gw_mac}${e.client_gw_state ? ` [${e.client_gw_state}]` : ""}` : "관측 대기") : "—", !!e.client_poisoned],
      [`게이트웨이가 기억하는 단말 MAC${clIpLabel}`, baseline?.gateway_client_mac, arpSession ? (e.gateway_client_mac ? `${e.gateway_client_mac}${e.gateway_client_state ? ` [${e.gateway_client_state}]` : ""}` : "관측 대기") : "—", !!e.gateway_poisoned],
      ["단말 수신 ICMP Echo Reply TTL", baseline?.client_reply_ttl != null ? `TTL ${baseline.client_reply_ttl}` : null, !arpSession ? "—" : e.latest_client_reply_ttl != null ? `TTL ${e.latest_client_reply_ttl}` : "수신 대기", !!e.ttl_dropped],
      [`공격자${atkIfLabel} 가로채기 ICMP 패킷 수`, baseline ? `${baseline.attacker_icmp}개` : null, arpSession ? `${e.attacker_icmp_count || 0}개` : "—", (e.attacker_icmp_count || 0) > (baseline?.attacker_icmp || 0)],
      ["위조 ARP Reply / 비요청 Reply 수", baseline ? `${baseline.spoofed_arp}건` : null, arpSession ? `위조 ${e.spoofed_arp_count || 0}건 (비요청 ${e.unsolicited_arp_count || 0}건)` : (offlineTimeline?.metrics ? `비요청 ${offlineTimeline.metrics.unsolicited_replies || 0}건 · 충돌 IP ${offlineTimeline.metrics.conflict_ips || 0}개` : "—"), (e.spoofed_arp_count || 0) > (baseline?.spoofed_arp || 0)],
      [
        "정적 ARP 방어 (ip neigh PERMANENT)",
        baseline ? "동적 ARP (REACHABLE)" : null,
        staticVerified
          ? `검증됨 · PERMANENT 고정 (위조 ${defense.post_static_spoofed_arp || 0}건 무시)`
          : staticObserved
            ? "적용됨 (PERMANENT · 공격 검증 대기)"
            : staticEnabled
              ? "적용 중"
              : "미적용",
        staticVerified
      ],
      [
        "브리지 DAI 방어 (br-lan ARP 필터)",
        baseline ? "비활성 (무필터)" : null,
        daiVerified
          ? `검증됨 · ${daiBackend || "bridge"} 차단 ${daiDropped || defense.post_dai_attacker_spoofed_arp || 0}건 (단말 도달 0건)`
          : daiEnabled
            ? `활성 (${daiBackend || "bridge"} · 차단 ${daiDropped}건)`
            : "비활성",
        daiVerified
      ]
    ];
    html("arpCompareBody", compareRows.map(([label, before, after, changed]) => `
      <tr>
        <th>${escape(label)}</th>
        <td class="mono">${escape(baseline ? (before ?? "—") : (arpSession ? "기준 확보 대기" : "—"))}</td>
        <td class="mono ${changed ? "is-changed" : ""}">${escape(after)}</td>
      </tr>
    `).join(""));

    put("arpBaselineInfo", baseline
      ? `정상 기준 자동 확보 ${time(baseline.time)} · 기준 게이트웨이 MAC ${baseline.client_gw_mac}${baseline.client_reply_ttl != null ? ` · 기준 TTL ${baseline.client_reply_ttl}` : ""}`
      : arpSession
        ? "정상 ARP 응답과 단말→서버 ICMP 응답이 관측되면 기준을 자동 확보합니다."
        : (offlineTimeline?.metrics
          ? `저장된 오프라인 PCAP(S7) 분석 · ARP ${offlineTimeline.metrics.arp_packets || 0}건 · 충돌 IP ${offlineTimeline.metrics.conflict_ips || 0}개 · TTL 감소 ${offlineTimeline.metrics.ttl_drops || 0}건`
          : "실습 세션을 시작하면 실제 패킷으로 정상 기준을 자동 확보합니다."));

    // 5. Findings & History
    html("arpFindings", v.findings.length
      ? v.findings.map((f) => `
          <article class="${f.tone === "defense" ? "evil-finding-defense" : ""}">
            ${f.ref ? `<button type="button" class="exec-chip" data-arp-packet-ref="${escape(f.ref)}">${escape(f.text)}</button>` : `<strong>${escape(f.text)}</strong>`}
            <p>${escape(f.interpretation)}</p>
          </article>`).join("")
      : "<p class='live-empty'>현재 캡처 범위에서 관측된 ARP 오염·TTL 감소·방어 검증 근거가 아직 없습니다.</p>");

    const captureText = Object.entries(arpSession?.capture || {})
      .map(([src, c]) => `${src}: ${c.status} (${c.count}개)`).join(" / ") || "캡처 대기 중";
    put("arpCaptureStatus", captureText);
    const offlineSrc = detections?.capture_source?.filename
      ? ` · 최근 S7 분석: ${detections.capture_source.filename}${detections.capture_source.session_id ? ` (${detections.capture_source.session_id})` : ""}`
      : "";
    put("arpFilesInfo", (arpSession?.files?.length
      ? `원본 보존: ${arpSession.id}/private/ · ${arpSession.files.join(", ")}`
      : "원본 PCAP은 세션별 private 폴더에 보존됩니다.") + offlineSrc);

    // 6. ARP/ICMP Packet table & inspector
    const allFrames = Array.isArray(e.frames) ? e.frames : [];
    const shown = filterFrames(allFrames, activeFilter);
    const byId = new Map([...(e.reference_frames || []), ...allFrames].map((f) => [f.id, f]));

    html("arpPacketBody", shown.slice().reverse().slice(0, 150).map((f) => {
      const ep = describeEndpoints(f);
      const isHighlight = f.source === "attacker" && (f.icmp_type === 0 || f.icmp_type === 8);
      const isSpoof = f.arp_op === 2 && devices.attacker?.mac && f.arp_src_mac === devices.attacker.mac && (f.arp_src_ip === devices.gateway?.ip || f.arp_src_ip === devices.client?.ip);
      return `
        <tr class="${isHighlight || isSpoof ? "detect-tone-attack" : ""}">
          <td><button type="button" class="exec-chip" data-arp-packet-ref="${escape(f.id)}">${escape(f.source)} #${f.frame}</button></td>
          <td>${escape(time(f.time))}</td>
          <td>${escape(f.label)}</td>
          <td class="mono">${escape(ep.src)}</td>
          <td class="mono">${escape(ep.dst)}</td>
          <td class="mono">${escape(ep.note)}</td>
        </tr>`;
    }).join("") || '<tr><td colspan="6">캡처된 ARP/ICMP 프레임이 아직 없습니다.</td></tr>');

    put("arpPacketCount", `표시 ${Math.min(shown.length, 150)}개 / 필터 일치 ${shown.length}개 · 전체 수집 ${e.counts?.total || 0}개`);
    doc.querySelectorAll?.("[data-arp-filter]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.arpFilter === activeFilter));
    });

    selectedFrame = byId.get(selectedId) || (selectedFrame?.id === selectedId ? selectedFrame : null);
    put("arpPacketDetailTitle", selectedFrame
      ? `${selectedFrame.source} / ${selectedFrame.file} #${selectedFrame.frame} · ${selectedFrame.label}`
      : "프레임 번호를 선택하면 tshark 원본 필드를 볼 수 있습니다.");
    html("arpPacketDetail", selectedFrame
      ? Object.entries(selectedFrame.fields || {}).map(([k, val]) => `<tr><th>${escape(k)}</th><td class="mono">${escape(val)}</td></tr>`).join("")
      : "");

    // 7. Right-side ARP Practice Guide
    let guide = {
      title: "격리 가상망과 실시간 캡처 시작",
      command: "session start",
      description: "4개 네임스페이스(client·attacker·gateway·server)와 브리지(br-lan), 3곳의 tshark 캡처, 2초 주기 ping을 시작합니다.",
      observe: "정상 통신(TTL 63)과 단말·게이트웨이의 원래 MAC 주소가 기준표에 자동으로 채워집니다."
    };
    if (isLan && active) {
      guide = {
        title: "일반 LAN 실시간 ARP 스푸핑 감시 중",
        command: "detect",
        description: "실제 LAN 인터페이스에서 ARP Reply 충돌·비요청 Reply·호스트 ip neigh 변화를 실시간 감시 중입니다.",
        observe: "IP–MAC 충돌 또는 게이트웨이 MAC 변조가 발생하면 탐지 근거와 이벤트에 즉시 기록됩니다."
      };
    } else if (isCli && active) {
      guide = runningAttack
        ? {
            title: "Kali CLI 공격 진행 중 — 방어 적용 검증",
            command: "sudo python3 -m practice.arp_network --defend-dai on",
            description: "Kali 터미널에서 --defend-static on 또는 --defend-dai on 으로 스푸핑을 실시간 차단하거나, 공격 터미널 Ctrl+C로 복구를 확인하세요.",
            observe: "정적 ARP(PERMANENT) 고정이나 브리지 DAI 차단 카운터 증가, 원래 MAC·TTL 63 복귀를 확인하세요."
          }
        : {
            title: "Kali CLI 가상망 연동됨 — 공격 실행",
            command: "sudo python3 -m practice.arp_network --attack",
            description: "CLI에서 띄운 가상망과 정상 기준이 연동되었습니다. Kali 터미널에서 위 명령으로 ARP 스푸핑을 실행해 보세요.",
            observe: "실행 직후 대시보드의 ARP 테이블이 공격자 MAC으로 바뀌고 TTL이 62로 떨어집니다."
          };
    } else if (active) {
      if (stopping) {
        guide = { title: "가상망 정리 · S7 자동 분석 중", command: "", description: "캡처와 ping을 종료하고 gateway.pcapng S7 오프라인 분석과 4개 네임스페이스 정리를 진행 중입니다.", observe: "정리 완료 상태와 보존된 PCAP·S7 분석 결과를 확인하세요." };
      } else if (!baseline) {
        const gwRefIp = devices.gateway?.ip || "192.0.2.1";
        guide = { title: "정상 ARP·TTL 기준 자동 확보 중", command: "", description: "2초 주기 ping이 단말에서 서버로 전송되고 있습니다. 잠시 기다리면 정상 기준이 자동 기록됩니다.", observe: `단말 ARP 테이블(${gwRefIp} → 게이트웨이 MAC)과 ICMP TTL 63을 확인하세요.` };
      } else if (!runningAttack && !v.hadAttack) {
        guide = { title: "ARP 스푸핑 공격 실행", command: "session attack", description: "공격자(wfsat-attacker)에서 et_arp_spoof.sh를 실행해 단말과 게이트웨이 양쪽 ARP 테이블을 오염시킵니다.", observe: "양쪽 MAC이 atk0 MAC으로 바뀌고, ping은 유지된 채 TTL 63 → 62 감소와 atk0 가로채기가 잡힙니다." };
      } else if (runningAttack && !anyDefense) {
        guide = { title: "정적 ARP 또는 브리지 DAI 방어 적용", command: "session defend-dai", description: "공격이 진행 중입니다! session defend-static(단말·게이트웨이 PERMANENT 고정) 또는 session defend-dai(br-lan 위조 ARP 드롭)로 실시간 차단을 검증하세요.", observe: "방어 적용 즉시 ARP 테이블이 정상 MAC으로 복원되고 TTL 63 유지 및 DAI 차단 패킷 수가 증가합니다." };
      } else if (runningAttack) {
        guide = { title: "방어 효과 검증 완료 · 공격 중지", command: "session stop-attack", description: "방어 상태에서 위조 ARP 차단과 정상 경로 유지를 확인했습니다. 다른 방어를 비교하거나 공격을 중지하세요.", observe: "방어 배지와 DAI 차단 카운터, 공격 중지 후 정상 상태를 확인하세요." };
      } else {
        guide = { title: "S7 PCAP 분석 및 전체 종료", command: "session stop", description: "복구·방어 검증을 마쳤으면 detect로 S7 오프라인 분석을 확인하거나 session stop으로 4개 네임스페이스를 정리하세요.", observe: "세션 종료 시에도 자동으로 S7 오프라인 PCAP 분석이 수행됩니다." };
      }
    }
    put("arpGuideTitle", guide.title);
    put("arpGuideDescription", guide.description);
    put("arpGuideCommand", guide.command || "");
    if ($("arpGuideCommand")) $("arpGuideCommand").hidden = !guide.command;
    put("arpGuideObserve", guide.observe);

    if (!doc.__wfsatArpClicks) {
      doc.addEventListener("click", (ev) => {
        const ref = ev.target.closest?.("[data-arp-packet-ref]");
        const flt = ev.target.closest?.("[data-arp-filter]");
        if (ref) {
          selectedId = ref.dataset.arpPacketRef;
          const inspector = doc.getElementById("arpPacketInspector");
          if (inspector) inspector.open = true;
          inspector?.scrollIntoView({ block: "nearest" });
        }
        if (flt) activeFilter = flt.dataset.arpFilter;
        if (ref || flt) render(doc, doc.__wfsatArpSession, doc.__wfsatArpDetections, doc.__wfsatArpEnabled, doc.__wfsatArpBusy);
      });
      doc.__wfsatArpClicks = true;
    }
    doc.__wfsatArpSession = arpSession;
    doc.__wfsatArpDetections = detections;
    doc.__wfsatArpEnabled = enabled;
    doc.__wfsatArpBusy = busy;
  }

  const api = { deriveView, render, filterFrames };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WFSATArpPractice = api;
})(typeof window === "undefined" ? globalThis : window);
