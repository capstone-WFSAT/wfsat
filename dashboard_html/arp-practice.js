/* Real-time ARP Spoofing practice renderer (packet + ip neigh attributed). */
(function (root) {
  "use strict";

  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const time = (value) => (value ? new Date(value).toISOString().replace("T", " ").replace("Z", "") : "—");

  function deriveView(session) {
    const e = session?.evidence || {};
    const devices = e.devices || {};
    const baseline = e.baseline || null;
    const active = !!session?.active;
    const isCli = session?.source === "cli";
    const stopping = session?.status === "stopping";
    const poisoned = !!(e.client_poisoned || e.gateway_poisoned);
    const ttlDropped = !!e.ttl_dropped;
    const runningAttack = session?.attack_status === "running" || poisoned || ttlDropped;
    const hadAttack = !!(e.attack_at || e.spoofed_arp_count > 0 || e.attacker_icmp_count > 0);

    let stage = 0;
    if (active || session) {
      if (!baseline) stage = 1;
      else if (!hadAttack && !runningAttack) stage = 2;
      else if (runningAttack) stage = 3;
      else stage = 4;
    }

    const findings = [];
    const gwIp = devices.gateway?.ip || "게이트웨이";
    const clIp = devices.client?.ip || "단말";
    const atkIface = devices.attacker?.iface || "공격자 인터페이스";
    if (e.client_poisoned) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        text: `단말 ARP 테이블 오염 · ${gwIp} → ${e.client_gw_mac} (원래 ${devices.gateway?.mac || "—"})`,
        interpretation: `단말이 게이트웨이(${gwIp})의 MAC을 다른 주소로 기억하고 있어 외부 트래픽이 그 장치로 향합니다.`
      });
    }
    if (e.gateway_poisoned) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        text: `게이트웨이 ARP 테이블 오염 · ${clIp} → ${e.gateway_client_mac} (원래 ${devices.client?.mac || "—"})`,
        interpretation: `게이트웨이가 단말(${clIp})의 MAC을 다른 주소로 기억하고 있어 응답 트래픽도 공격자를 거칩니다.`
      });
    }
    if (e.ttl_dropped) {
      findings.push({
        ref: e.latest_client_reply_ref || "",
        text: `단말 수신 ICMP TTL 감소 · ${baseline?.client_reply_ttl ?? "—"} → ${e.latest_client_reply_ttl}`,
        interpretation: "패킷이 중간 홉(공격자 ip_forward)을 한 번 더 거쳐 TTL이 1 줄어들었습니다."
      });
    }
    if (e.attacker_icmp_count > 0) {
      findings.push({
        ref: e.last_attacker_icmp_ref || "",
        text: `공격자(${atkIface})에서 단말↔서버 ICMP ${e.attacker_icmp_count}개 가로채기 관측`,
        interpretation: `정상 브리지 스위칭에서는 ${atkIface}에 잡히지 않던 단말↔서버 왕복 패킷이 공격자 인터페이스를 통과하고 있습니다.`
      });
    }
    if (e.spoofed_arp_count > 0 && !findings.length) {
      findings.push({
        ref: e.last_spoofed_ref || "",
        text: `위조 ARP Reply 누적 ${e.spoofed_arp_count}건 관측 후 정상 매핑 복구됨`,
        interpretation: "공격 중 위조 ARP Reply가 주입되었으며 현재는 원래 게이트웨이·단말 MAC으로 복원되었습니다."
      });
    }

    return {
      e, devices, baseline, active, isCli, stopping,
      poisoned, ttlDropped, runningAttack, hadAttack, stage, findings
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

  function render(doc, session, enabled, busy = false) {
    const $ = (id) => doc.getElementById(id);
    if (!$("arpPracticePanel")) return;

    const arpSession = session?.scenario === "arp-spoofing" ? session : null;
    if (lastSessionId !== (arpSession?.id || "")) {
      selectedId = null;
      selectedFrame = null;
      activeFilter = "all";
      lastSessionId = arpSession?.id || "";
    }

    const v = deriveView(arpSession);
    const { e, devices, baseline, active, isCli, stopping, runningAttack } = v;
    const put = (id, text) => { if ($(id)) $(id).textContent = text; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };

    // 1. Source badge & buttons
    const srcBadge = $("arpSourceBadge");
    if (srcBadge) {
      if (!arpSession) {
        srcBadge.textContent = "대기 중";
        srcBadge.dataset.state = "idle";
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
    if ($("arpStopAttackBtn")) $("arpStopAttackBtn").disabled = !canControl || !active || !runningAttack || stopping;
    if ($("arpStopBtn")) $("arpStopBtn").disabled = !canControl || !active || stopping;

    // 2. Stepper & top guide
    $("arpPhaseSteps")?.querySelectorAll("li").forEach((li, index) => {
      li.classList.toggle("is-done", index < v.stage);
      if (index === v.stage) li.setAttribute("aria-current", "step");
      else li.removeAttribute("aria-current");
    });

    const stageGuides = [
      "대시보드에서 '세션 시작'을 누르거나 Kali 터미널에서 'sudo python3 -m practice.arp_network'를 실행하세요.",
      "4개 격리 네임스페이스와 tshark 캡처가 준비되었습니다. 2초 주기 ping으로 정상 ARP·TTL(63) 기준을 자동 확보 중입니다.",
      "정상 기준(게이트웨이 MAC · TTL 63)이 확보되었습니다. 'ARP 스푸핑 실행' 또는 CLI '--attack'으로 공격을 시작해 보세요.",
      "양방향 ARP 오염과 MITM 중계(TTL 감소 · atk0 가로채기)를 아래 표와 패킷 목록에서 실시간으로 확인하세요.",
      "공격이 중지되어 정상 ARP와 TTL(63)이 복구되었습니다. 전후 변화를 확인한 뒤 '전체 종료'로 가상망을 정리하세요."
    ];
    put("arpCurrentGuide", arpSession?.errors?.length
      ? arpSession.errors.at(-1)
      : (!active && arpSession ? "실습망이 정리되었습니다. 마지막 관측 상태와 원본 PCAP 경로를 확인할 수 있습니다." : stageGuides[v.stage]));

    // 3. Live 4-host cards + real ip neigh ARP tables (only populated from actual session devices)
    const hasDevices = !!(arpSession && Object.keys(devices).length);
    const hostList = [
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
          return `
            <article class="arp-live-host ${stateClass}">
              <header><strong>${escape(title)}</strong><code>${escape(info.ns || "—")}</code></header>
              <p class="mono">${escape(info.iface || "—")} · ${escape(info.ip || "—")}</p>
              <small class="mono">MAC ${escape(info.mac || "미확인")}</small>
            </article>
          `;
        }).join("")
      : '<p class="live-empty arp-grid-empty">실행 중인 ARP 실습망이 없습니다. 세션을 시작하면 실제 생성된 네임스페이스·IP·MAC이 표시됩니다.</p>');

    function renderNeighCard(title, ownerIp, targetIp, expectedMac, currentMac, poisoned) {
      const badge = !currentMac ? "관측 대기" : poisoned ? "오염됨 (공격자 MAC)" : "정상 매핑";
      const cls = !currentMac ? "state-idle" : poisoned ? "state-poisoned" : "state-normal";
      const macMarkup = poisoned && expectedMac
        ? `<span class="arp-mac-change"><del>${escape(expectedMac)}</del><span class="arp-mac-arrow">→</span><strong class="arp-mac-poisoned">${escape(currentMac)}</strong></span>`
        : `<span class="ap-field-value">${escape(currentMac || "—")}</span>`;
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
      ? `
        ${renderNeighCard(`단말 ARP 테이블 (${devices.client.iface})`, devices.client.ip, devices.gateway.ip, devices.gateway.mac, e.client_gw_mac, !!e.client_poisoned)}
        ${renderNeighCard(`게이트웨이 ARP 테이블 (${devices.gateway.iface})`, devices.gateway.ip, devices.client.ip, devices.client.mac, e.gateway_client_mac, !!e.gateway_poisoned)}
      `
      : '<p class="live-empty arp-grid-empty">아직 관측된 ARP 테이블이 없습니다.</p>');

    // 4. Baseline vs Current comparison table
    const gwIpLabel = devices.gateway?.ip ? ` (${devices.gateway.ip})` : "";
    const clIpLabel = devices.client?.ip ? ` (${devices.client.ip})` : "";
    const atkIfLabel = devices.attacker?.iface ? ` (${devices.attacker.iface})` : "";
    const compareRows = [
      [`단말이 기억하는 게이트웨이 MAC${gwIpLabel}`, baseline?.client_gw_mac, arpSession ? (e.client_gw_mac || "관측 대기") : "—", !!e.client_poisoned],
      [`게이트웨이가 기억하는 단말 MAC${clIpLabel}`, baseline?.gateway_client_mac, arpSession ? (e.gateway_client_mac || "관측 대기") : "—", !!e.gateway_poisoned],
      ["단말 수신 ICMP Echo Reply TTL", baseline ? `TTL ${baseline.client_reply_ttl}` : null, !arpSession ? "—" : e.latest_client_reply_ttl != null ? `TTL ${e.latest_client_reply_ttl}` : "수신 대기", !!e.ttl_dropped],
      [`공격자${atkIfLabel} 가로채기 ICMP 패킷 수`, baseline ? `${baseline.attacker_icmp}개` : null, arpSession ? `${e.attacker_icmp_count || 0}개` : "—", (e.attacker_icmp_count || 0) > (baseline?.attacker_icmp || 0)],
      ["위조 ARP Reply 관측 수", baseline ? `${baseline.spoofed_arp}건` : null, arpSession ? `${e.spoofed_arp_count || 0}건` : "—", (e.spoofed_arp_count || 0) > (baseline?.spoofed_arp || 0)]
    ];
    html("arpCompareBody", compareRows.map(([label, before, after, changed]) => `
      <tr>
        <th>${escape(label)}</th>
        <td class="mono">${escape(baseline ? (before ?? "—") : (arpSession ? "기준 확보 대기" : "—"))}</td>
        <td class="mono ${changed ? "is-changed" : ""}">${escape(after)}</td>
      </tr>
    `).join(""));

    put("arpBaselineInfo", baseline
      ? `정상 기준 자동 확보 ${time(baseline.time)} · 기준 게이트웨이 MAC ${baseline.client_gw_mac} · 기준 TTL ${baseline.client_reply_ttl}`
      : arpSession
        ? "정상 ARP 응답과 단말→서버 ICMP 응답이 관측되면 기준을 자동 확보합니다."
        : "실습 세션을 시작하면 실제 패킷으로 정상 기준을 자동 확보합니다.");

    // 5. Findings & History
    html("arpFindings", v.findings.length
      ? v.findings.map((f) => `
          <article>
            ${f.ref ? `<button type="button" class="exec-chip" data-arp-packet-ref="${escape(f.ref)}">${escape(f.text)}</button>` : `<strong>${escape(f.text)}</strong>`}
            <p>${escape(f.interpretation)}</p>
          </article>`).join("")
      : "<p class='live-empty'>현재 캡처 범위에서 관측된 ARP 오염·TTL 감소 근거가 아직 없습니다.</p>");

    const captureText = Object.entries(arpSession?.capture || {})
      .map(([src, c]) => `${src}: ${c.status} (${c.count}개)`).join(" / ") || "캡처 대기 중";
    put("arpCaptureStatus", captureText);
    put("arpFilesInfo", arpSession?.files?.length
      ? `원본 보존: ${arpSession.id}/private/ · ${arpSession.files.join(", ")}`
      : "원본 PCAP은 세션별 private 폴더에 보존됩니다.");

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
    if (isCli && active) {
      guide = runningAttack
        ? {
            title: "Kali CLI 공격 진행 중 — 변화 관측",
            command: "sudo python3 -m practice.arp_network --status",
            description: "Kali 터미널에서 실행한 가상망과 실시간 연동 중입니다. 공격 터미널에서 Ctrl+C를 누르면 정상 ARP 복구가 관측됩니다.",
            observe: "단말·게이트웨이 ARP 테이블 오염, TTL 63 → 62 감소, 공격자(atk0) 가로채기 ICMP 프레임을 확인하세요."
          }
        : {
            title: "Kali CLI 가상망 연동됨 — 공격 실행",
            command: "sudo python3 -m practice.arp_network --attack",
            description: "CLI에서 띄운 가상망과 정상 기준이 연동되었습니다. Kali 터미널에서 위 명령으로 ARP 스푸핑을 실행해 보세요.",
            observe: "실행 직후 대시보드의 ARP 테이블이 공격자 MAC으로 바뀌고 TTL이 62로 떨어집니다."
          };
    } else if (active) {
      if (stopping) {
        guide = { title: "가상망 정리 중", command: "", description: "캡처와 ping을 종료하고 4개 네임스페이스를 삭제하고 있습니다.", observe: "정리 완료 상태와 보존된 PCAP 파일 목록을 확인하세요." };
      } else if (!baseline) {
        guide = { title: "정상 ARP·TTL 기준 자동 확보 중", command: "", description: "2초 주기 ping이 단말에서 서버로 전송되고 있습니다. 잠시 기다리면 정상 기준이 자동 기록됩니다.", observe: "단말 ARP 테이블(192.0.2.1 → br-lan MAC)과 ICMP TTL 63을 확인하세요." };
      } else if (!runningAttack && !v.hadAttack) {
        guide = { title: "ARP 스푸핑 공격 실행", command: "session attack", description: "공격자(wfsat-attacker)에서 et_arp_spoof.sh를 실행해 단말과 게이트웨이 양쪽 ARP 테이블을 오염시킵니다.", observe: "양쪽 MAC이 atk0 MAC으로 바뀌고, ping은 유지된 채 TTL 63 → 62 감소와 atk0 가로채기가 잡힙니다." };
      } else if (runningAttack) {
        guide = { title: "MITM 관측 후 공격만 중지", command: "session stop-attack", description: "et_arp_spoof.sh만 중지합니다. 가상망·ping·캡처는 유지되므로 정상 ARP 재전송 복구 과정을 그대로 볼 수 있습니다.", observe: "공격 중지 직후 양쪽 ARP 테이블이 원래 MAC으로 돌아오고 TTL이 63으로 복귀하는지 확인하세요." };
      } else {
        guide = { title: "복구 확인 후 전체 종료", command: "session stop", description: "복구 상태를 확인했으면 세션을 종료해 4개 네임스페이스를 정리합니다. 원본 PCAP은 보존됩니다.", observe: "공격 전·중·후 프레임 목록을 비교해 볼 수 있습니다." };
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
        if (ref || flt) render(doc, doc.__wfsatArpSession, doc.__wfsatArpEnabled, doc.__wfsatArpBusy);
      });
      doc.__wfsatArpClicks = true;
    }
    doc.__wfsatArpSession = arpSession;
    doc.__wfsatArpEnabled = enabled;
    doc.__wfsatArpBusy = busy;
  }

  const api = { deriveView, render, filterFrames };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WFSATArpPractice = api;
})(typeof window === "undefined" ? globalThis : window);
