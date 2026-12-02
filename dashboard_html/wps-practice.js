/* Real-time WPS practice renderer (packet-attributed WPS IE + EAP-WSC M1-M8 + S6 + Lockout). */
(function (root) {
  "use strict";

  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const time = (value) => (value ? new Date(value).toISOString().replace("T", " ").replace("Z", "") : "—");
  const M_STAGES = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"];

  function deriveView(session, detections) {
    const e = session?.evidence?.kind === "wps" ? session.evidence : {};
    const offlineTimeline = detections?.wps_timeline || null;
    const devices = e.devices || {};
    const baseline = e.baseline || null;
    const active = !!session?.active;
    const isCli = session?.source === "cli";
    const isVirtual = !!session?.virtual;
    const stopping = session?.status === "stopping";

    const wpsAps = Array.isArray(e.wps_aps) && e.wps_aps.length
      ? e.wps_aps
      : Array.isArray(offlineTimeline?.wps_aps) ? offlineTimeline.wps_aps : [];
    const actors = Array.isArray(e.actors) && e.actors.length
      ? e.actors
      : Array.isArray(offlineTimeline?.actors) ? offlineTimeline.actors : [];
    const exchanges = Array.isArray(e.exchanges) && e.exchanges.length
      ? e.exchanges
      : (offlineTimeline?.exchanges || []).map((ex) => ({
          id: ex.frame ? `radio:${ex.frame}` : null,
          frame: ex.frame,
          time: ex.timestamp_ms,
          bssid: ex.bssid,
          ssid: ex.ssid,
          peer: ex.peer,
          direction: ex.direction,
          msg_name: ex.msg_name,
          stage: ex.stage || 0,
          is_nack: !!ex.is_nack,
          is_success: !!ex.is_success,
          locked: !!ex.locked,
          config_error: ex.config_error,
        }));
    const credentials = Array.isArray(e.credentials) ? e.credentials : [];
    const suspects = actors.filter((a) => a.verdict !== "normal");
    const totalAttempts = e.total_attempts ?? offlineTimeline?.metrics?.total_attempts ?? 0;
    const totalNacks = e.total_nacks ?? offlineTimeline?.metrics?.total_nacks ?? 0;
    const maxStage = e.max_stage || offlineTimeline?.metrics?.max_stage || "미관측";
    const lockoutDetected = !!(e.lockout_detected ?? offlineTimeline?.metrics?.lockout_detected);
    const currentLocked = typeof e.target_locked === "boolean"
      ? e.target_locked
      : typeof devices.target_ap?.wps_locked === "boolean"
        ? devices.target_ap.wps_locked
        : lockoutDetected;
    const firstHalfCracked = !!(e.first_half_cracked ?? offlineTimeline?.metrics?.first_half_cracked);
    const pinCracked = !!(e.pin_cracked ?? offlineTimeline?.metrics?.pin_cracked);

    const runningAttack = session?.attack_status === "running";
    const hadAttack = !!(e.attack_at || totalAttempts > 0 || suspects.length > 0);

    let stage = 0;
    if (active || session) {
      if (!baseline) stage = 1;
      else if (!hadAttack && !runningAttack) stage = 2;
      else if (runningAttack) stage = 3;
      else stage = 4;
    } else if (suspects.length > 0 || totalAttempts > 0) {
      stage = 4;
    }

    const findings = [];
    for (const a of suspects) {
      const nacks = (a.nack_count || 0) + (a.eap_fail_count || 0);
      const label = a.verdict === "attack" ? "S6 WPS PIN 반복 시도 탐지" : "WPS 반복 인증 시도 의심";
      findings.push({
        ref: a.ref || "",
        tone: a.verdict === "attack" ? "attack" : "warning",
        text: `${label} · ${a.peer} → ${a.bssid} (시도 ${a.attempts || 0}회 · WSC_NACK ${nacks}회 · 최고 ${a.max_stage || "—"})`,
        interpretation: a.rate_per_min
          ? `동일 송신원이 분당 약 ${a.rate_per_min}회 속도로 EAP-WSC 인증을 반복했습니다. 정상 사용자의 단발성 PIN 오입력과 구분되는 핵심 근거입니다.`
          : "동일 송신원이 짧은 시간 동안 M1~M4 교환과 WSC_NACK 거절을 반복했습니다.",
      });
      if (a.first_half_cracked && !a.pin_cracked) {
        findings.push({
          ref: a.ref || "",
          tone: "attack",
          text: `WPS 앞 4자리 PIN 검증 통과(M5/M6) · ${a.peer} ↔ ${a.bssid}`,
          interpretation: "M4를 통과해 M5/M6 단계로 진입했습니다. 앞 4자리 PIN이 확정되었으며 뒤 3자리(최대 1,000가지) 탐색 구간입니다.",
        });
      }
      if (a.pin_cracked) {
        findings.push({
          ref: a.ref || "",
          tone: "attack",
          text: `WPS 유효 PIN 확정 및 자격증명 전달(M7/M8 · WSC_DONE) · ${a.peer} ↔ ${a.bssid}`,
          interpretation: "M7/M8 또는 WSC_DONE 프레임이 관측되었습니다. 유효 PIN 확인 후 AP가 WPA PSK를 전달한 패킷 근거입니다.",
        });
      }
    }
    if (lockoutDetected) {
      const lockedAp = wpsAps.find((ap) => ap.wps_locked);
      findings.push({
        ref: lockedAp?.ref || "",
        tone: "defense",
        text: `WPS 잠금(AP Setup Locked = 1) 적용 관측 · ${lockedAp ? `${lockedAp.ssid || lockedAp.bssid}` : "대상 AP"}`,
        interpretation: "Beacon의 WPS 정보 요소(또는 Config Error 15)에서 잠금 전환이 확인되었습니다. 추가 PIN 시도가 차단되는 방어 상태입니다.",
      });
    }
    for (const cred of credentials) {
      findings.push({
        ref: "",
        tone: "attack",
        text: `도구 로그 자격증명 확인 (${cred.type}) · ${cred.value}`,
        interpretation: "실습 도구의 출력 로그에서 확인된 값입니다. 무선 패킷의 M7/M8 및 WSC_DONE 교환과 함께 대조하세요.",
      });
    }

    return {
      e, devices, baseline, active, isCli, isVirtual, stopping,
      wpsAps, actors, exchanges, credentials, suspects,
      totalAttempts, totalNacks, maxStage, lockoutDetected, currentLocked,
      firstHalfCracked, pinCracked, runningAttack, hadAttack, stage, findings,
    };
  }

  function filterExchanges(exchanges, filter) {
    const list = Array.isArray(exchanges) ? exchanges : [];
    if (filter === "nack") return list.filter((x) => x.is_nack);
    if (filter === "m1_m4") return list.filter((x) => x.stage >= 1 && x.stage <= 4);
    if (filter === "m5_m8") return list.filter((x) => x.stage >= 5);
    if (filter === "lockout") return list.filter((x) => x.locked || x.msg_name === "WPS_LOCKED");
    return list;
  }

  let activeFilter = "all";
  let lastSessionId = "";

  function render(doc, session, detections, enabled, busy = false) {
    const $ = (id) => doc.getElementById(id);
    if (!$("wpsPracticePanel")) return;

    const wpsSession = session?.scenario === "wps" ? session : null;
    if (lastSessionId !== (wpsSession?.id || "")) {
      activeFilter = "all";
      lastSessionId = wpsSession?.id || "";
    }

    const v = deriveView(wpsSession, detections);
    const {
      e, devices, baseline, active, isCli, isVirtual, stopping,
      wpsAps, actors, exchanges, credentials, suspects,
      totalAttempts, totalNacks, maxStage, lockoutDetected, currentLocked,
      firstHalfCracked, pinCracked, runningAttack, hadAttack,
    } = v;
    const put = (id, text) => { if ($(id)) $(id).textContent = text; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };

    // 1. Source badge & buttons
    const srcBadge = $("wpsSourceBadge");
    if (srcBadge) {
      if (!wpsSession) {
        srcBadge.textContent = suspects.length ? "저장된 PCAP 분석 결과" : "대기 중";
        srcBadge.dataset.state = suspects.length ? "stopped" : "idle";
      } else if (isCli) {
        srcBadge.textContent = active ? "Kali CLI 가상 랩 연동" : "Kali CLI 최종 기록";
        srcBadge.dataset.state = active ? "running" : "stopped";
      } else {
        const tag = isVirtual ? "가상 랩(hwsim)" : "실기 세션";
        srcBadge.textContent = active ? `${tag} 실행 중` : `${tag} ${wpsSession.status || "종료"}`;
        srcBadge.dataset.state = active ? "running" : "stopped";
      }
    }

    const canControl = enabled && !busy && !isCli;
    if ($("wpsStartBtn")) $("wpsStartBtn").disabled = !enabled || busy || active;
    if ($("wpsAttackBtn")) $("wpsAttackBtn").disabled = !canControl || !active || !baseline || runningAttack || stopping;
    if ($("wpsPinTestBtn")) $("wpsPinTestBtn").disabled = !canControl || !active || !baseline || stopping;
    if ($("wpsLockBtn")) {
      $("wpsLockBtn").disabled = !canControl || !active || !isVirtual || stopping;
      $("wpsLockBtn").textContent = currentLocked ? "4. WPS 잠금 해제" : "4. WPS 잠금 적용";
      $("wpsLockBtn").classList.toggle("is-active-defense", currentLocked);
    }
    if ($("wpsStopAttackBtn")) $("wpsStopAttackBtn").disabled = !canControl || !active || !runningAttack || stopping;
    if ($("wpsStopBtn")) $("wpsStopBtn").disabled = !canControl || !active || stopping;
    if ($("wpsAnalyzeBtn")) $("wpsAnalyzeBtn").disabled = !enabled || busy;
    if ($("wpsResetBtn")) {
      $("wpsResetBtn").disabled = !enabled || busy || stopping;
      $("wpsResetBtn").textContent = stopping ? "초기화 중…" : "↺ 초기화";
    }

    // 2. Stepper & top guide
    $("wpsPhaseSteps")?.querySelectorAll("li").forEach((li, index) => {
      li.classList.toggle("is-done", index < v.stage);
      if (index === v.stage) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    const stageGuides = [
      "대시보드에서 '세션 시작'을 누르거나 Kali 터미널에서 'sudo python3 -m practice.wps_lab'을 실행하세요. 물리 어댑터가 없으면 mac80211_hwsim 가상 WPS AP가 자동 구성됩니다.",
      "가상 WPS AP(hostapd)와 무선 캡처가 준비되었습니다. WPS 정보 요소가 포함된 Beacon이 수신되면 정상 기준(시도 0회 · 미잠금)이 자동 확보됩니다.",
      "정상 WPS 기준이 확보되었습니다. 'PIN 공격 실행'으로 반복 M1~M4 / WSC_NACK(S6) 패턴을 관측하거나, '유효 PIN 검증'으로 M1~M8 등록 흐름을 확인해 보세요.",
      "WPS PIN 실습이 진행 중입니다. M1~M4 / WSC_NACK 폭증(S6)을 확인한 뒤 'WPS 잠금 적용'으로 AP Setup Locked=1 방어가 추가 시도를 막는 모습을 관찰하세요.",
      "공격이 중지되었습니다. 전후 WSC_NACK·잠금 상태 변화와 오프라인 S6 분석 결과를 확인한 뒤 '전체 종료'로 장치를 정리하세요.",
    ];
    put("wpsCurrentGuide", wpsSession?.errors?.length
      ? wpsSession.errors.at(-1)
      : (!active && wpsSession ? "세션이 종료되었습니다. 마지막 관측 근거와 보존된 PCAP·S6 분석 결과를 확인할 수 있습니다." : stageGuides[v.stage]));

    // 3. Role / device cards (4 cards)
    const roles = wpsSession?.roles || [];
    const txRole = roles.find((r) => r.role === "transmitter");
    const radioRole = roles.find((r) => r.role === "radio");
    const apRole = roles.find((r) => String(r.role || "").startsWith("target_ap"));
    const primaryAp = wpsAps[0] || null;
    const lockText = currentLocked ? "잠금(Locked=1)" : "미잠금(Locked=0)";

    const hostCards = [
      {
        title: "대상 WPS AP",
        tag: primaryAp ? (currentLocked ? "LOCKED" : "WPS ON") : (apRole ? apRole.name : "hostapd"),
        main: primaryAp ? `${primaryAp.ssid || "<hidden>"} · ${primaryAp.bssid}` : (apRole ? `${devices.target_ap?.ssid || "WPS_Lab_AP"} · ${apRole.mac || "—"}` : "WPS AP Beacon 대기"),
        sub: primaryAp ? `CH ${primaryAp.channel ?? "—"} · ${primaryAp.wps_state || "Configured"} · ${lockText}` : (devices.target_ap?.lab_pin ? `가상 랩 PIN: ${devices.target_ap.lab_pin}` : "Beacon WPS IE 수신 대기"),
        cls: currentLocked ? "is-ready" : pinCracked ? "is-attack" : primaryAp ? "is-poisoned" : "",
      },
      {
        title: "WPS 송신기",
        tag: txRole ? txRole.name : "reaver / wash",
        main: actors.length ? `${actors[0].peer} · 시도 ${totalAttempts}회` : (runningAttack ? "EAP-WSC 교환 시작 중…" : "공격 시작 전"),
        sub: txRole ? `${txRole.phy} · ${isVirtual ? "hwsim 가상 라디오" : "물리 어댑터"}` : "세션 시작 시 자동 배정",
        cls: runningAttack || suspects.length ? "is-attack" : txRole ? "is-ready" : "",
      },
      {
        title: "무선 탐지 센서",
        tag: radioRole ? radioRole.name : "monitor",
        main: wpsSession?.capture?.radio ? `radio: ${wpsSession.capture.radio.status} (${wpsSession.capture.radio.count}개)` : "캡처 대기",
        sub: `WSC_NACK ${totalNacks}회 · 최고 도달 ${maxStage}`,
        cls: wpsSession?.capture?.radio?.status === "receiving" ? "is-ready" : "",
      },
      {
        title: "PIN / PSK 상태",
        tag: pinCracked ? "노출(M7/M8)" : firstHalfCracked ? "앞 4자리 통과" : "보호됨",
        main: credentials.length
          ? credentials.map((c) => `${c.type}: ${c.value}`).join(" / ")
          : pinCracked
            ? "M7/M8 · WSC_DONE 관측 (PSK 전달)"
            : firstHalfCracked
              ? "M5/M6 진입 (앞 4자리 통과)"
              : "자격증명 미노출",
        sub: currentLocked ? "AP Setup Locked=1 방어 활성" : (devices.target_ap?.lab_pin ? `실습 검증용 랩 PIN: ${devices.target_ap.lab_pin}` : "M5~M8 및 도구 로그 감시"),
        cls: pinCracked ? "is-attack" : firstHalfCracked ? "is-poisoned" : currentLocked ? "is-ready" : "",
      },
    ];
    html("wpsLiveHosts", hostCards.map((c) => `
      <article class="arp-live-host ${c.cls}">
        <header><strong>${escape(c.title)}</strong><code>${escape(c.tag)}</code></header>
        <p class="mono">${escape(c.main)}</p>
        <small>${escape(c.sub)}</small>
      </article>
    `).join(""));

    // 4. WPS AP & Actor attempt cards (with M1-M8 live progress pills)
    const cardsMarkup = [];
    for (const a of actors) {
      const verdict = a.verdict || "normal";
      const cls = verdict === "attack" ? "state-poisoned" : verdict === "suspect" ? "state-warning" : "state-normal";
      const badge = a.pin_cracked
        ? "M7/M8 · PIN 확정"
        : verdict === "attack"
          ? "S6 PIN 대입 탐지"
          : verdict === "suspect"
            ? "반복 시도 의심"
            : "단발 관측";
      const nacks = (a.nack_count || 0) + (a.eap_fail_count || 0);
      const seenSet = new Set(a.stages_seen || []);
      const pills = M_STAGES.map((m, idx) => {
        const hit = seenSet.has(m);
        const pillCls = hit ? (idx >= 4 ? "is-cracked" : "is-active") : "is-idle";
        return `<span class="wps-m-pill ${pillCls}">${m}</span>`;
      }).join("");
      cardsMarkup.push(`
        <article class="ap-card arp-cache-card karma-responder-card wps-actor-card ${cls}">
          <header class="ap-card-head">
            <strong class="mono">${escape(a.peer)}</strong>
            <span class="arp-state-chip ${cls}">${escape(badge)}</span>
          </header>
          <p class="arp-owner-sub">대상 AP <code>${escape(a.bssid)}</code>${a.ssid ? ` (${escape(a.ssid)})` : ""} · 시도 ${a.attempts || 0}회 · NACK ${nacks}회${a.rate_per_min ? ` · ${a.rate_per_min}/분` : ""}</p>
          <div class="wps-m-strip">${pills}</div>
        </article>
      `);
    }
    for (const ap of wpsAps) {
      if (actors.some((a) => (a.bssid || "").toLowerCase() === (ap.bssid || "").toLowerCase())) continue;
      const cls = ap.wps_locked ? "state-protected" : "state-normal";
      const badge = ap.wps_locked ? "WPS 잠금 (Locked=1)" : "WPS 활성 (미잠금)";
      cardsMarkup.push(`
        <article class="ap-card arp-cache-card wps-actor-card ${cls}">
          <header class="ap-card-head">
            <strong>${escape(ap.ssid || "<hidden>")}</strong>
            <span class="arp-state-chip ${cls}">${escape(badge)}</span>
          </header>
          <p class="arp-owner-sub mono">${escape(ap.bssid)} · CH ${escape(ap.channel ?? "—")} · ${escape(ap.wps_state || "Configured")} · Beacon ${ap.count || 0}회</p>
          <small class="exec-note">아직 이 AP에 대한 EAP-WSC 인증 시도가 관측되지 않았습니다.</small>
        </article>
      `);
    }
    const atkSummary = pinCracked
      ? { cls: "state-poisoned", badge: "탈취 성공", text: `PIN/PSK 노출 완료 (${maxStage})` }
      : firstHalfCracked
        ? { cls: "state-poisoned", badge: "앞 4자리 통과", text: `M5~M8 진입 · 시도 ${totalAttempts}회` }
        : totalAttempts > 0
          ? { cls: "state-warning", badge: "공격 진행 중", text: `PIN 시도 ${totalAttempts}회 · 최고 ${maxStage}` }
          : runningAttack
            ? { cls: "state-warning", badge: "공격 시작됨", text: "EAP-WSC 프레임 송신 대기" }
            : { cls: "state-normal", badge: "공격 시작 전", text: "관측된 PIN 시도 없음" };
    const defSummary = currentLocked
      ? { cls: "state-protected", badge: "방어 성공 (Locked=1)", text: `AP 잠금 발동 · NACK ${totalNacks}회` }
      : totalNacks > 0
        ? { cls: "state-warning", badge: "거절 응답 중", text: `WSC_NACK ${totalNacks}회 · 아직 미잠금` }
        : wpsAps.length
          ? { cls: "state-normal", badge: "미잠금 (Locked=0)", text: "WPS 잠금 비활성 상태" }
          : { cls: "state-normal", badge: "대기 중", text: "WPS AP 관측 대기" };
    const summaryBanner = `
      <div class="wps-summary-bar" style="display:grid;grid-template-columns:1fr 1fr;gap:10px;grid-column:1/-1;margin-bottom:4px;">
        <article class="ap-card arp-cache-card ${atkSummary.cls}">
          <header class="ap-card-head"><strong>공격 진행 (Attack)</strong><span class="arp-state-chip ${atkSummary.cls}">${escape(atkSummary.badge)}</span></header>
          <p class="arp-owner-sub mono">${escape(atkSummary.text)}</p>
        </article>
        <article class="ap-card arp-cache-card ${defSummary.cls}">
          <header class="ap-card-head"><strong>방어 상태 (Defense)</strong><span class="arp-state-chip ${defSummary.cls}">${escape(defSummary.badge)}</span></header>
          <p class="arp-owner-sub mono">${escape(defSummary.text)}</p>
        </article>
      </div>
    `;
    html("wpsActorCards", summaryBanner + (cardsMarkup.length
      ? cardsMarkup.join("")
      : '<p class="live-empty arp-grid-empty">아직 관측된 WPS 활성 AP나 EAP-WSC 인증 시도가 없습니다. 세션을 시작하면 가상 WPS AP의 Beacon이 자동 관측됩니다.</p>'));

    // 5. Baseline vs Current comparison table
    const baseLockedTxt = baseline ? (baseline.target_locked ? "잠금 (Locked=1)" : "미잠금 (Locked=0)") : null;
    const curLockedTxt = wpsAps.length ? (currentLocked ? "잠금 (Locked=1)" : "미잠금 (Locked=0)") : "미관측";
    const compareRows = [
      ["대상 WPS AP / 잠금 상태", baseline ? `${baseline.target_ssid || baseline.target_bssid || "—"} · ${baseLockedTxt}` : null, `${primaryAp?.ssid || primaryAp?.bssid || "—"} · ${curLockedTxt}`, !!(baseline && baseline.target_locked !== currentLocked)],
      ["누적 PIN 인증 시도 (M1 / M4)", baseline ? `${baseline.total_attempts ?? 0}회` : null, `${totalAttempts}회`, totalAttempts > (baseline?.total_attempts ?? 0)],
      ["반복 거절 (WSC_NACK · S6 기준 ≥ 3)", baseline ? `${baseline.total_nacks ?? 0}회` : null, `${totalNacks}회`, totalNacks >= 2 && totalNacks > (baseline?.total_nacks ?? 0)],
      ["최고 도달 EAP-WSC 단계", baseline ? "미관측" : null, firstHalfCracked ? `${maxStage} (앞 4자리 통과!)` : maxStage, maxStage !== "미관측"],
      ["WPS PIN / WPA PSK 노출 여부", baseline ? "미노출" : null, credentials.length ? credentials.map((c) => `${c.type}=${c.value}`).join(", ") : pinCracked ? "M7/M8 · WSC_DONE 도달 (노출)" : "미노출", pinCracked],
    ];
    html("wpsCompareBody", compareRows.map(([label, before, after, changed]) => `
      <tr>
        <th>${escape(label)}</th>
        <td class="mono">${escape(baseline ? (before ?? "—") : (wpsSession ? "기준 확보 대기" : "—"))}</td>
        <td class="mono ${changed ? "is-changed" : ""}">${escape(after)}</td>
      </tr>
    `).join(""));

    put("wpsBaselineInfo", baseline
      ? `정상 WPS 기준 자동 확보 ${time(baseline.time)} · 대상 ${baseline.target_ssid || baseline.target_bssid || "—"} · 기준 시도 ${baseline.total_attempts ?? 0}회${e.attack_at ? ` / 실습 시작 ${time(e.attack_at)}` : ""}`
      : wpsSession
        ? "WPS 정보 요소가 포함된 AP Beacon이 수신되면 공격 전 정상 기준을 자동으로 확보합니다."
        : "실습 세션을 시작하면 실제 무선 패킷으로 WPS 정상 기준을 자동 확보합니다.");

    // 6. EAP-WSC exchange table
    const shown = filterExchanges(exchanges, activeFilter);
    html("wpsExchangeBody", shown.slice().reverse().slice(0, 120).map((ex) => {
      const verdictText = ex.msg_name === "WPS_LOCKED" || ex.locked
        ? "WPS 잠금 (방어)"
        : ex.stage >= 7
          ? "PSK 전달 (M7/M8)"
          : ex.stage >= 5
            ? "앞 4자리 통과 (M5/M6)"
            : ex.is_nack
              ? "PIN 거절 (WSC_NACK)"
              : ex.stage >= 1
                ? `PIN 교환 (${ex.msg_name})`
                : "EAP-WSC 시작";
      const tone = (ex.msg_name === "WPS_LOCKED" || ex.locked)
        ? "normal"
        : (ex.stage >= 5 || ex.is_nack)
          ? "attack"
          : ex.stage >= 1 ? "warning" : "normal";
      const frameBtn = ex.id
        ? `<button type="button" class="exec-chip" data-packet-ref="${escape(ex.id)}">#${ex.frame ?? "?"}</button>`
        : `#${ex.frame ?? "?"}`;
      return `
        <tr class="${tone === "attack" ? "detect-tone-attack" : ""}">
          <td>${frameBtn}</td>
          <td class="mono">${escape(time(ex.time))}</td>
          <td><code>${escape(ex.msg_name)}</code></td>
          <td>${escape(ex.direction || "—")}</td>
          <td class="mono">${escape(ex.peer || "—")}</td>
          <td class="mono">${escape(ex.bssid || "—")}</td>
          <td><span class="detect-verdict detect-tone-${tone}">${escape(verdictText)}</span></td>
        </tr>
      `;
    }).join("") || '<tr><td colspan="7">아직 캡처된 EAP-WSC / WPS 잠금 프레임이 없습니다.</td></tr>');

    put("wpsExchangeCount", `표시 ${Math.min(shown.length, 120)}건 / 필터 일치 ${shown.length}건 · 전체 교환 ${exchanges.length}건`);
    doc.querySelectorAll?.("[data-wps-filter]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.wpsFilter === activeFilter));
    });

    // 7. Findings
    html("wpsFindings", v.findings.length
      ? v.findings.map((f) => `
          <article class="${f.tone === "defense" ? "evil-finding-defense" : ""}">
            ${f.ref ? `<button type="button" class="exec-chip" data-packet-ref="${escape(f.ref)}">${escape(f.text)}</button>` : `<strong>${escape(f.text)}</strong>`}
            <p>${escape(f.interpretation)}</p>
          </article>`).join("")
      : "<p class='live-empty'>현재 캡처 범위에서 관측된 S6 반복 실패(WSC_NACK)·M5~M8 통과·잠금 전환 근거가 아직 없습니다.</p>");

    // 8. Right-side WPS practice guide
    let guide = {
      title: "WPS 실습 세션 시작 (가상 WPS AP 자동 지원)",
      command: "session start",
      description: "유휴 무선 어댑터가 없으면 mac80211_hwsim 3라디오로 격리된 hostapd WPS 2.0 AP(WPS_Lab_AP)와 연속 무선 캡처를 자동 시작합니다.",
      observe: "대상 WPS AP의 Beacon에서 WPS State=Configured · Locked=0 정상 기준이 자동 확보되는지 확인하세요.",
    };
    if (isCli && active) {
      guide = runningAttack
        ? {
            title: "Kali CLI WPS 실습 진행 중 — 잠금 방어 검증",
            command: "sudo python3 -m practice.wps_lab --lock",
            description: "M1~M4 / WSC_NACK 반복(S6)을 확인한 뒤 위 명령으로 가상 AP에 WPS 잠금을 적용하거나, --pin-test로 유효 PIN 등록(M5~M8)을 검증하세요.",
            observe: "EAP-WSC 교환 표에서 WSC_NACK 폭증과 AP Setup Locked=1 전환을 확인하세요.",
          }
        : {
            title: "Kali CLI 가상 WPS 랩 연동됨 — 실습 시작",
            command: "sudo python3 -m practice.wps_lab --attack",
            description: "가상 WPS AP와 정상 기준이 준비되었습니다. 다른 터미널에서 위 명령으로 WPS PIN 실습을 시작하세요.",
            observe: "동일 송신원의 M1~M4 / WSC_NACK 반복이 S6 탐지로 표시되는지 확인하세요.",
          };
    } else if (active) {
      if (stopping) {
        guide = { title: "세션 정리 및 S6 자동 분석 중", command: "", description: "프로세스를 종료하고 가상 WPS AP/장치를 복원하며 radio.pcapng 오프라인 S6 분석을 수행합니다.", observe: "보존된 PCAP 경로와 최종 S6 탐지 결과를 확인하세요." };
      } else if (!baseline) {
        guide = { title: "대상 WPS AP 정상 기준 확보 중", command: "", description: isVirtual ? "가상 WPS AP(hostapd)의 Beacon WPS 정보 요소를 수신하고 있습니다." : "주변 WPS 활성 AP의 Beacon 프레임을 수신 중입니다.", observe: "WPS 활성 AP 카드에 SSID·BSSID·Locked=0 상태가 표시되면 다음 단계가 열립니다." };
      } else if (!runningAttack && !hadAttack) {
        guide = { title: "WPS PIN 반복 시도 실행 (S6 관측)", command: "session attack", description: "정상 기준을 보존한 상태에서 대상 WPS AP에 PIN 인증 시도를 시작합니다.", observe: "EAP-WSC 교환 표에 M1→M2→M3→M4 → WSC_NACK가 반복되며 S6 경고가 뜨는지 확인하세요." };
      } else if (runningAttack && !currentLocked) {
        guide = { title: "유효 PIN(M5~M8) 또는 WPS 잠금 방어 체험", command: isVirtual ? "session lock-wps" : "session stop-attack", description: isVirtual ? "S6 탐지를 확인했다면 'session pin-test'로 유효 PIN(M5~M8) 노출 흐름을 보거나, 'session lock-wps'로 WPS 잠금 방어를 적용해 보세요." : "S6 반복 NACK 패턴을 확인한 뒤 공격을 중지하세요.", observe: "AP Setup Locked=1 전환 시 Beacon 상태와 추가 시도 차단 여부를 확인하세요." };
      } else if (runningAttack) {
        guide = { title: "잠금·탐지 확인 후 공격만 중지", command: "session stop-attack", description: "WPS 송신 프로세스만 중지하고 가상 AP와 센서 캡처는 유지합니다.", observe: "공격 중지 후 더 이상 EAP-WSC 실패 프레임이 발생하지 않는지 확인하세요." };
      } else {
        guide = { title: "복구 확인 후 전체 종료 및 S6 분석", command: "session stop", description: "세션을 종료해 가상 AP/어댑터를 복원합니다. 종료 시 radio.pcapng에 대해 자동으로 S6 오프라인 탐지를 실행합니다.", observe: "PCAP 탐지 결과 표의 S6 신호와 보존된 radio.pcapng 경로를 확인하세요." };
      }
    }
    put("wpsGuideTitle", guide.title);
    put("wpsGuideDescription", guide.description);
    put("wpsGuideCommand", guide.command || "");
    if ($("wpsGuideCommand")) $("wpsGuideCommand").hidden = !guide.command;
    put("wpsGuideObserve", guide.observe);

    if (!doc.__wfsatWpsClicks) {
      doc.addEventListener("click", (ev) => {
        const flt = ev.target.closest?.("[data-wps-filter]");
        if (flt) {
          activeFilter = flt.dataset.wpsFilter;
          render(doc, doc.__wfsatWpsSession, doc.__wfsatWpsDetections, doc.__wfsatWpsEnabled, doc.__wfsatWpsBusy);
        }
      });
      doc.__wfsatWpsClicks = true;
    }
    doc.__wfsatWpsSession = wpsSession;
    doc.__wfsatWpsDetections = detections;
    doc.__wfsatWpsEnabled = enabled;
    doc.__wfsatWpsBusy = busy;
  }

  const api = { deriveView, render, filterExchanges };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WFSATWpsPractice = api;
})(typeof window === "undefined" ? globalThis : window);
