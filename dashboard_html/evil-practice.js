/* Packet-only presentation. Host process status never establishes a baseline. */
(function (root) {
  "use strict";
  const normalize = (s) => String(s ?? "").replace(/[\u200b\u200c\u200d\u2060\ufeff]/g, "");
  function view(session) {
    const e = session?.evidence || {}, normal = e.aps?.find((ap) => ap.bssid === e.normal_bssid);
    const baseline = e.baseline, client = e.client;
    const others = normal ? (e.aps || []).filter((ap) => ap.bssid !== normal.bssid && normalize(ap.ssid) === normalize(normal.ssid)) : [];
    const links = Object.entries(client?.aps || {}).sort((a, b) => (b[1].data_at || 0) - (a[1].data_at || 0));
    const latestData = links.find(([, link]) => link.data_at && link.data_at > (link.disconnect_at || 0));
    const actual = latestData?.[0];
    const connection = actual ? `데이터 프레임 관측 · ${actual}` : links.some(([, link]) => link.disconnect_at) ? "연결 해제 프레임 관측 · 이후 데이터 경로 미확인" : links.some(([, link]) => link.association_status === 0) ? "연결 수락 응답 관측 · 데이터 미확인" : "—";
    const findings = [];
    for (const ap of others) {
      const differences = [];
      if (ap.ssid_raw !== normal.ssid_raw) differences.push("SSID 원본 바이트 차이");
      if (ap.security !== normal.security) differences.push(`보안 광고 ${normal.security} → ${ap.security}`);
      if (ap.akm !== normal.akm) differences.push("RSN AKM 차이");
      if (ap.cipher !== normal.cipher) differences.push("RSN Cipher 차이");
      if (ap.pmf_required !== normal.pmf_required) differences.push("PMF Required 차이");
      findings.push({ ref: ap.ref, text: `동일 표시 SSID의 다른 BSSID ${ap.bssid}${differences.length ? ` · ${differences.join(", ")}` : ""}`,
        interpretation: "공격 의심 후보입니다. 정상 다중 AP/로밍·설정 차이 가능성과 피해자 프레임을 함께 확인하세요." });
    }
    const relevant = new Set([e.normal_bssid, ...others.map((ap) => ap.bssid)]);
    const disconnects = (e.frames || []).filter((f) => e.attack_at && f.time >= e.attack_at && relevant.has(f.bssid) && f.type === 0 && [10, 12].includes(f.subtype));
    if (disconnects.length) findings.push({text: `관련 AP의 연결 해제 프레임 관측 · 최근 ${disconnects.length}개`, ref: disconnects.at(-1).id, interpretation: "발신 주소만으로 실제 송신자를 확정하지 않습니다. 대상·Reason Code·보호 여부·후속 연결을 비교하세요."});
    if (actual && actual !== e.normal_bssid) findings.push({ text: `피해자의 다른 BSSID 데이터 경로 관측 · ${actual}`, ref: latestData[1].data_ref,
      interpretation: "피해자 주소의 Data 프레임에서 확인한 BSSID입니다. 공격자 신원은 이 정보만으로 확정하지 않습니다." });
    const source = actual === e.normal_bssid ? "normal" : "fake";
    const lease = client?.leases?.[source], external = client?.external?.[source];
    const stage = !normal ? 0 : !e.victim ? 1 : !baseline ? 2 : !e.attack_at ? 3 : 4;
    return { e, normal, baseline, client, others, actual, connection, findings, lease, external, stage, disconnects };
  }
  const escape = (value) => String(value ?? "—").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const time = (value) => value ? new Date(value).toISOString() : "—";
  function visibleFrames(e, filter) {
    let frames = filter === "baseline" ? e.baseline?.frames || [] : e.frames || [];
    if (filter === "victim") frames = frames.filter((f) => e.victim && [f.src, f.dst, f.tx, f.rx].includes(e.victim));
    const disconnect = (f) => f.type === 0 && [10, 12].includes(f.subtype);
    if (filter === "disconnect") frames = frames.filter(disconnect);
    if (!["raw", "baseline"].includes(filter)) {
      const keep = new Set(frames.filter(disconnect).slice(-10).map((f) => f.id));
      frames = frames.filter((f) => !disconnect(f) || keep.has(f.id));
    }
    return frames;
  }
  let selected = null, selectedFrame = null, frameFilter = "all", signature = "";
  function render(doc, session, enabled, busy = false) {
    const $ = (id) => doc.getElementById(id), v = view(session), { e, normal, baseline, client } = v;
    if (signature !== session?.id) { selected = null; selectedFrame = null; frameFilter = "all"; signature = session?.id; }
    if (session?.scenario && session.scenario !== "evil-twin" && ["victim", "baseline", "disconnect"].includes(frameFilter)) {
      frameFilter = "all";
    }
    const put = (id, value) => { if ($(id)) $(id).textContent = value; };
    const html = (id, markup) => { if ($(id) && $(id).innerHTML !== markup) $(id).innerHTML = markup; };
    const active = !!session?.active, stopping = session?.status === "stopping";
    const isCli = session?.source === "cli", isVirtual = !!session?.virtual;
    const runningAttack = ["starting", "running"].includes(session?.attack_status);
    if ($("practiceStart")) $("practiceStart").disabled = busy || !enabled || active;
    for (const id of ["evilApReset", "practiceStop"]) if ($(id)) $(id).disabled = busy || !enabled || !active || stopping || isCli;
    put("evilApReset", stopping ? "초기화 중…" : "초기화");
    const modeTag = isCli ? " · CLI 가상 랩 연동" : isVirtual ? " · 가상 랩 (hwsim)" : "";
    put("practiceSessionStatus", session ? `${session.id} · ${session.status}${modeTag}${!active ? " · 최종 관측" : ""}` : "실습 세션 대기");
    html("practiceRoles", (session?.roles || []).map((d) => `<tr><td>${d.slot}</td><td>${escape(d.role)}</td><td>${escape(d.name)}</td><td>${escape(d.phy)}</td><td>${escape(d.path)}</td></tr>`).join(""));
    put("practiceCaptureStatus", Object.entries(session?.capture || {}).map(([source, capture]) => `${source}: ${capture.status} · ${capture.count}개`).join(" / ") || "캡처 시작 전");
    put("practiceErrors", [...(session?.errors || []), ...(session?.warnings || [])].join("\n"));
    const fileList = (session?.files || []).join(", ");
    const beaconHint = session?.scenario === "beacon-flood" && (session.files || []).includes("radio.pcapng") ? " · 콘솔에서 detect 로 즉시 분석 가능" : "";
    put("practiceFiles", session ? `원본 보존: ${session.id}/private/ · ${fileList || "준비 중"} · frames.jsonl (전체 필드 기록)${beaconHint}` : "원본 PCAP과 분석 근거는 세션별로 보존됩니다.");
    if ($("practiceStart")) $("practiceStart").textContent = session?.scenario === "evil-twin" || !session ? "세션 시작 명령 입력하기" : "세션 시작 · 장치 배정 및 실행";
    let guide = {title: "정상 AP와 패킷 캡처 시작", command: "session start", description: "유휴 무선 장치 3개(없으면 mac80211_hwsim 가상 랩 자동 생성)를 배정하고 정상 AP와 연속 패킷 캡처를 시작합니다.", observe: "Beacon의 SSID·BSSID·채널·RSN을 확인하세요. 가상 랩에서는 가상 피해자 단말이 자동 접속하며, 실기에서는 AP 정보 창의 SSID와 암호로 연결합니다.", condition: "명령을 실행하면 장치 준비가 시작됩니다."};
    if (active) {
      if (stopping) guide = {title: "세션 정리 중", description: "프로세스를 종료하고 배정 장치의 이전 상태를 복원하고 있습니다.", observe: "정리 결과와 보존된 원본 파일을 확인하세요."};
      else if (session.errors?.length) guide = {title: "오류 확인 및 세션 종료", command: isCli ? "" : "session stop", description: isCli ? "실습을 실행한 콘솔 터미널에서 Ctrl+C로 종료하고 오류를 확인하세요." : "오류를 확인한 뒤 세션 작업을 정리하고 장치를 복원합니다.", observe: "상단 오류 내용과 정리 결과를 확인하세요."};
      else if (!normal) guide = {title: "정상 AP 광고 확인", description: "정상 AP 생성과 캡처를 진행하고 있습니다. 지금은 추가 명령을 실행할 필요가 없습니다.", observe: "실제 Beacon 또는 Probe Response가 수신되면 SSID·BSSID·채널이 표시됩니다.", condition: "AP 프로세스 준비와 실제 무선 광고 수신은 별개입니다."};
      else if (!baseline) guide = {title: e.victim ? "정상 연결 패킷 확보" : isVirtual ? "가상 피해자 단말 자동 접속 대기" : "피해자 기기를 정상 AP에 연결", description: isVirtual ? "격리 네임스페이스(wfsat-et-victim)의 가상 단말이 정상 AP에 자동으로 WPA2 접속·DHCP·ping을 진행 중입니다." : "PC/휴대폰의 Wi-Fi 설정에서 AP 정보 창에 표시된 SSID와 암호로 접속하세요. 이 단계는 콘솔 명령이 필요하지 않습니다.", observe: "Authentication → Association 성공 응답 → EAPOL 1–4 또는 Data 프레임을 확인하세요.", condition: "연결 수락과 키 교환 또는 데이터 패킷이 모이면 다음 단계가 열립니다."};
      else if (!e.attack_at) guide = isCli
        ? {title: "콘솔에서 Evil Twin 공격 실행", command: "sudo python3 -m practice.evil_lab --attack", description: "다른 터미널에서 위 명령(또는 lab_victim_ap.sh + aireplay-ng 수동 실행)을 실행하면 대시보드가 가짜 AP·Deauth·재연결을 자동 감지합니다.", observe: "같은 SSID의 다른 BSSID, RSN 차이, Deauth의 Reason Code와 피해자의 후속 데이터 BSSID를 비교하세요.", condition: "CLI 가상 랩 연동 중 · 콘솔에서 직접 공격을 시작하세요."}
        : {title: "Evil Twin 공격 시작", command: "session attack", description: "정상 기준을 보존하고 같은 SSID의 가짜 AP를 생성합니다. 가짜 AP 광고가 수신되면 연결 해제를 시작합니다.", observe: "같은 SSID의 다른 BSSID, RSN 차이, Deauth의 Reason Code와 피해자의 후속 데이터 BSSID를 비교하세요.", condition: session.capture?.radio?.status === "receiving" ? "정상 기준 확보 완료 · 명령을 입력하고 실행하세요." : "최근 무선 패킷 수신이 필요합니다. 캡처 상태를 확인하세요.", blocked: session.capture?.radio?.status !== "receiving"};
      else if (runningAttack) guide = isCli
        ? {title: "공격 변화 관측 후 콘솔에서 공격만 중지", description: "공격을 실행한 터미널에서 Ctrl+C를 누르면 가짜 AP와 Deauth만 중지되고, 정상 AP·캡처·대시보드 연동은 계속 유지됩니다.", observe: "연결 해제 전후의 Sequence·Retry·보안 필드와 피해자의 실제 데이터 경로·DHCP ACK를 비교하세요."}
        : {title: "공격 변화 관측 후 공격만 중지", command: "session stop-attack", description: "가짜 AP와 연결 해제 작업만 중지합니다. 정상 AP와 패킷 캡처는 계속 유지됩니다.", observe: "연결 해제 전후의 Sequence·Retry·보안 필드와 피해자의 실제 데이터 경로를 비교하세요. 가짜 AP 등장만으로 피해자 이동을 판정하지 않습니다."};
      else guide = isCli
        ? {title: "비교를 마친 뒤 실습망 콘솔 종료", description: "가상 랩을 실행한 첫 번째 터미널에서 Ctrl+C를 누르면 모든 프로세스와 가상 무선 장치가 자동 정리됩니다.", observe: "공격 중지 후 재연결 프레임을 확인하고 정상 구간과 비교하세요."}
        : {title: "비교를 마친 뒤 전체 종료", command: "session stop", description: "모든 세션 프로세스를 종료하고 배정 장치를 복원합니다. 원본 PCAP과 프레임 기록은 보존됩니다.", observe: "공격 중지 후 재연결 프레임을 확인하고 정상 구간과 비교하세요."};
    } else if (session && session.cleanup_complete === false) guide = {title: "이전 세션의 정리 결과 확인", description: "정리가 완료되지 않아 새 세션을 시작할 수 없습니다.", observe: "상단 오류와 장치 상태를 확인하세요."};
    put("practiceGuideTitle", guide.title);
    put("practiceGuideDescription", guide.description);
    put("practiceGuideCommand", guide.command || "");
    if ($("practiceGuideCommand")) $("practiceGuideCommand").hidden = !guide.command;
    put("practiceGuideCondition", isCli ? (guide.condition || "CLI 콘솔 세션과 실시간 연동 중입니다.") : !enabled ? "명령 콘솔 연결 또는 실행 권한이 필요합니다." : guide.condition || "안내된 명령을 직접 입력한 뒤 Enter 또는 실행을 누르세요.");
    put("practiceGuideObserve", guide.observe);
    const guideRef = v.findings.at(-1)?.ref || baseline?.ref || normal?.ref;
    html("practiceGuideEvidence", guideRef ? `<button type="button" class="exec-chip" data-packet-ref="${escape(guideRef)}">관측 근거 프레임 열기 · ${escape(guideRef)}</button>` : "");
    const descriptions = {normal_ap: "정상 AP · hostapd/DHCP/공유 설정을 담당하는 스크립트", fake_ap: "가짜 AP · 같은 SSID로 별도 AP 생성", deauth: "정상 AP 연결 해제 프레임 송신", "virtual-victim": "가상 피해자 단말 · 격리 netns 내 wpa_supplicant + DHCP + ping", "capture-radio": "무선 관리·데이터 프레임 캡처", "capture-normal": "정상 AP 측 데이터 캡처", "capture-fake": "가짜 AP 측 데이터 캡처"};
    html("practiceInternalCommands", (session?.commands || []).map((entry) => `<article><p>${escape(time(entry.time))} · ${escape(descriptions[entry.name] || entry.name)}</p><pre><code>${escape(entry.command)}</code></pre></article>`).join("") || "<p>아직 실행한 프로세스 기록이 없습니다. 세션을 시작하면 실제 배정된 인터페이스가 포함된 명령을 표시합니다.</p>");
    const guides = ["정상 AP를 생성하고 실제 Beacon 수신을 기다립니다.", "피해자 기기를 정상 AP에 연결하세요. 캡처는 이미 진행 중입니다.", "인증·연결 수락·EAPOL 교환 또는 데이터 프레임을 수집해 정상 기준을 자동 확보합니다.", "정상 연결 기준이 패킷으로 확보됐습니다. 정상 통신을 관찰한 뒤 공격 시작을 누르세요.", "정상 구간과 공격 구간을 비교하세요. 아래 근거와 프레임을 선택해 필드 차이를 확인할 수 있습니다."];
    put("evilCurrentGuide", session?.errors?.length ? session.errors.at(-1) : !active && session ? "실습이 종료됐습니다. 마지막 관측과 원본 증거는 보존됩니다." : guides[v.stage]);
    $("evilPhaseSteps")?.querySelectorAll("li").forEach((li, i) => { li.classList.toggle("is-done", i < v.stage); if (i === v.stage) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current"); });
    put("evilNetworkReal", normal ? `${normal.ssid}\n${normal.bssid}\nCH ${normal.channel ?? "미확인"} · ${normal.security}\nBeacon/Probe 수 ${normal.count}` : "정상 AP Beacon 미관측");
    put("evilNetworkClient", e.victim ? `${e.victim}\n연결·키 교환·데이터 프레임 추적` : "피해자 인증·연결 프레임 대기");
    const alternatePath = !!v.actual && v.actual !== e.normal_bssid;
    const disconnected = !v.actual && Object.values(client?.aps || {}).some((link) => link.disconnect_at);
    const normalLink = client?.aps?.[e.normal_bssid];
    const connectionValue = v.actual ? "데이터 통신 관측" : disconnected ? "연결 해제" : [1, 2, 3, 4].every((n) => normalLink?.messages?.includes(n)) ? "키 교환 완료" : normalLink?.association_status === 0 ? "연결 수락" : "—";
    const mark = (id, evidence) => $(id)?.classList.toggle("is-evidence", !!evidence);
    put("evilNetworkConnection", connectionValue);
    mark("evilNetworkConnection", alternatePath || disconnected);
    put("evilNetworkLink", v.actual === e.normal_bssid && v.actual ? "데이터 관측 ↔" : "미확인 / 변화 확인");
    put("evilNetworkOther", v.others.length ? v.others.map((ap) => `${ap.bssid} · ${ap.security}\n${ap.ssid_raw} · ${time(ap.last)}`).join("\n") : "동일 이름의 다른 AP 미관측 · 캡처 범위 내");
    const old = baseline?.client, oldLink = old?.aps?.[e.normal_bssid];
    const stats = e.attack_at ? e.post_counts || {} : e.counts || {};
    const rows = [
      ["SSID · 원본 bytes", baseline?.ap?.ssid_raw, normal?.ssid_raw], ["정상 AP BSSID", baseline?.ap?.bssid, normal?.bssid],
      ["AP 보안 광고 / AKM / Cipher", baseline ? `${baseline.ap.security} / ${baseline.ap.akm ?? "—"} / ${baseline.ap.cipher ?? "—"}` : null, normal ? `${normal.security} / ${normal.akm ?? "—"} / ${normal.cipher ?? "—"}` : null],
      ["피해자 데이터 BSSID", oldLink?.data ? e.normal_bssid : "데이터 미관측", v.actual || "미확인"],
      ["정상 AP EAPOL 메시지", oldLink?.messages?.join(", "), client?.aps?.[e.normal_bssid]?.messages?.join(", ")],
      ["전체 캡처 프레임 수 (주변·중복·모든 출처 포함)", baseline?.counts?.total, stats.total || 0], ["Retry 표시 프레임 수", baseline?.counts?.retry || 0, stats.retry || 0],
      ["Deauth / Disassoc 수", baseline ? `${baseline.counts.Deauthentication || 0} / ${baseline.counts.Disassociation || 0}` : null, `${stats.Deauthentication || 0} / ${stats.Disassociation || 0}`]
    ];
    const networkRows = Object.entries(client?.leases || {}).map(([source, lease]) => `<tr><td>${escape(source)}</td><td>${escape(lease.ip)}</td><td>${escape(lease.gateway)}</td><td><button type="button" class="exec-chip" data-packet-ref="${escape(lease.ref)}">${escape(lease.ref)}</button></td><td>${escape(time(lease.time))}</td></tr>`).join("");
    html("evilNetworkDetails", networkRows || "<tr><td colspan=5>AP 측 DHCP ACK 미관측 · 무선 연결 성공과 별개입니다.</td></tr>");
    html("evilCompareBody", rows.map(([label, before, after]) => `<tr><th>${escape(label)}</th><td>${escape(baseline ? before : "기준 확보 전")}</td><td class="${baseline && before !== after ? "is-changed" : ""}">${escape(after)}</td></tr>`).join(""));
    put("evilBaselineInfo", baseline ? `패킷 기준 자동 확보 ${time(baseline.time)} · 피해자 ${baseline.victim} · ${baseline.ref}${e.attack_at ? ` / 공격 구간 시작 ${time(e.attack_at)}` : " / 공격 시작 전까지 DHCP·통계 관측 갱신"}` : "AP 광고와 피해자의 연결 수락 + EAPOL 1–4 또는 데이터 프레임이 확보되면 정상 기준을 자동 생성합니다.");
    put("evilBaselineHint", baseline ? "정상 기준 자동 확보 완료 · 프레임 근거를 비교할 수 있습니다." : "패킷 수신·정상 AP 광고·피해자 연결 증거를 기다리는 중");
    for (const [id, value] of Object.entries({evilApSsid: normal?.ssid, evilApBssid: normal?.bssid, evilApChannel: normal?.channel, evilClientMac: e.victim, evilClientFirstSeen: time(e.first_seen), evilClientLastSeen: time(Math.max(0, ...Object.values(client?.aps || {}).map((l) => l.last || 0))), evilClientState: connectionValue, evilClientDataBssid: v.actual, evilDisconnectCount: v.disconnects.length, evilStepAp: normal ? "Beacon/Probe 관측" : "패킷 대기", evilStepClient: e.victim || "패킷 대기", evilStepSensor: v.others.length ? "동일 이름 다른 AP 관측" : "다른 AP 미관측", evilStepResult: v.connection, evilApNames: v.others.map((ap) => ap.bssid).join(", ") || "—", evilSensorEvidence: "출처: radio 원본 PCAP · 각 판단의 프레임 번호는 아래에서 확인"})) put(id, value ?? "—");
    mark("evilClientState", alternatePath || disconnected);
    mark("evilClientDataBssid", alternatePath);
    mark("evilApNames", v.others.length > 0);
    mark("evilDisconnectCount", v.disconnects.length > 0);
    mark("evilNetworkOther", v.others.length > 0);
    html("evilFindings", v.findings.map((f) => `<article><button type="button" class="exec-chip" ${f.ref ? `data-packet-ref="${escape(f.ref)}"` : 'data-packet-filter="disconnect"'}>${escape(f.text)}</button><p>${escape(f.interpretation)}</p></article>`).join("") || "<p>현재 캡처 범위에서 비교할 의심 근거가 아직 없습니다. 공격 없음의 확정 판정은 아닙니다.</p>");
    html("evilHistory", `<ol class="packet-history">${(e.events || []).map((ev) => `<li><button class="exec-chip" type="button" data-packet-ref="${escape(ev.ref)}">${escape(time(ev.time))} · ${escape(ev.text)}</button><small>${escape(ev.source)} / ${escape(ev.file)} #${ev.frame}</small></li>`).join("") || "<li>프레임 근거 대기 중</li>"}</ol>`);
    const byId = new Map([...(baseline?.frames || []), ...(e.reference_frames || []), ...(e.association_frames || []), ...(e.frames || [])].map((f) => [f.id, f]));
    const frames = visibleFrames(e, frameFilter);
    html("evilPacketBody", frames.map((f) => `<tr><td><button type="button" class="exec-chip" data-packet-ref="${escape(f.id)}">${escape(f.source)} #${f.frame}</button></td><td>${escape(time(f.time))}</td><td>${escape(f.label)}</td><td>${escape(f.bssid)}</td><td>${escape(f.src)} → ${escape(f.dst)}</td><td>${escape(f.seq)} / ${f.retry ? "Retry" : "—"}</td></tr>`).join(""));
    put("evilPacketCount", `${frames.length}개 표시 · 최근 ${e.visible_frame_limit || 400}개 범위${["raw", "baseline"].includes(frameFilter) ? "" : " · Deauth/Disassoc 최근 10개로 축약"} · 전체 수집 ${e.counts?.total || 0}개 · 원본은 PCAP/frames.jsonl에 보존`);
    doc.querySelectorAll?.("[data-packet-filter]").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.packetFilter === frameFilter)));
    // Keep one inspected packet even after the rolling capture window advances.
    selectedFrame = byId.get(selected) || (selectedFrame?.id === selected ? selectedFrame : null);
    const f = selectedFrame;
    put("evilPacketDetailTitle", f ? `${f.source} / ${f.file} #${f.frame} · ${f.label}` : selected ? "최근 표시 범위 밖 프레임입니다. 원본 PCAP/frames.jsonl에서 번호로 확인하세요." : "프레임 또는 의심 근거를 선택하세요.");
    html("evilPacketDetail", f ? Object.entries(f.fields).map(([key, value]) => `<tr><th>${escape(key)}</th><td>${escape(value)}</td></tr>`).join("") : "");
    if (!doc.__wfsatPacketClicks) {
      doc.addEventListener("click", (event) => {
        const ref = event.target.closest?.("[data-packet-ref]"), filter = event.target.closest?.("[data-packet-filter]");
        if (ref) {
          selected = ref.dataset.packetRef;
          const inspector = doc.getElementById("evilPacketInspector");
          if (inspector) inspector.open = true;
          inspector?.scrollIntoView({block: "nearest"});
        }
        if (filter) frameFilter = filter.dataset.packetFilter;
        if (ref || filter) render(doc, doc.__wfsatPacketSession, doc.__wfsatPacketEnabled, doc.__wfsatPacketBusy);
      });
      doc.__wfsatPacketClicks = true;
    }
    doc.__wfsatPacketSession = session; doc.__wfsatPacketEnabled = enabled; doc.__wfsatPacketBusy = busy;
  }
  const api = { view, render, normalize, visibleFrames };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.WFSATEvilPractice = api;
})(typeof window === "undefined" ? globalThis : window);
