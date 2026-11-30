/* Evidence model shared by the live dashboard and hardware-free tests. */
(function (root) {
  "use strict";
  const macPattern = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
  const normalize = (value) => String(value ?? "").replace(/[\u200b\u200c\u200d\u2060\ufeff]/g, "");
  function addEvent(run, time, label, source) {
    run.history ??= [];
    if (!run.history.some((item) => item.time === time && item.label === label && item.source === source)) {
      run.history.push({ time, label, source });
      run.history.sort((a, b) => a.time - b.time);
      run.history = run.history.slice(-100);
    }
  }
  function recordLine(run, line) {
    const parts = line.trimEnd().split("\t");
    if (parts[0] === "WFSAT-NET") {
      const [, time, gateway, uplink, nat] = parts;
      if (!(Number(time) > 0)) return;
      run.network = { gateway, uplink, nat: nat === "1" };
      addEvent(run, Number(time), `공유 설정 ${nat === "1" ? "완료" : "꺼짐"} · 업링크 ${uplink}`, "호스트 설정 · 인터넷 도달 여부는 휴대폰에서 확인");
    } else if (parts[0] === "WFSAT-LEASE") {
      const [, time, address, ip] = parts;
      if (!macPattern.test(address) || !(Number(time) > 0) || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return;
      run.leases ??= {};
      run.leases[address.toLowerCase()] = ip;
      addEvent(run, Number(time), `IP 임대 확인 · ${address} → ${ip}`, "dnsmasq 임대 파일");
    } else if (parts[0] === "WFSAT-AP") {
      const [, event, time, address, channel, ...ssid] = parts;
      const timestamp = Number(time);
      if (!macPattern.test(address) || !(timestamp > 0) || !Number.isFinite(timestamp)) return;
      const mac = address.toLowerCase();
      if (event === "ready") {
        run.ap = { bssid: mac, channel, ssid: ssid.join("\t"), readyAt: timestamp };
        addEvent(run, timestamp, `정상 AP 준비 완료 · ${mac}`, "hostapd AP-ENABLED");
      } else if (run.ap && event === "CONNECTED" && !run.client) {
        run.client = { mac, firstSeen: timestamp, lastSeen: timestamp, connected: true };
        addEvent(run, timestamp, `정상 AP 접속 · ${mac}`, "정상 AP hostapd");
      } else if (run.client?.mac === mac && ["CONNECTED", "DISCONNECTED"].includes(event)) {
        if (timestamp >= run.client.lastSeen) {
          run.client.lastSeen = timestamp;
          run.client.connected = event === "CONNECTED";
        }
        addEvent(run, timestamp, `${event === "CONNECTED" ? "정상 AP 접속" : "정상 AP 연결 해제"} · ${mac}`, "정상 AP hostapd");
      }
    }
  }
  function derive(run, detections) {
    const ap = run?.ap, client = run?.client;
    const rows = ap ? (detections?.ap_table ?? []).filter((row) =>
      normalize(row.ssid) === normalize(ap.ssid) && row.last_seen_ms >= ap.readyAt) : [];
    const others = rows.filter((row) => row.bssid?.toLowerCase() !== ap.bssid);
    const frames = client ? (detections?.association_timeline?.frames ?? []).filter((frame) =>
      frame.client?.toLowerCase() === client.mac && frame.timestamp_ms >= client.firstSeen
    ).sort((a, b) => a.timestamp_ms - b.timestamp_ms) : [];
    const alternate = frames.filter((frame) => frame.bssid?.toLowerCase() !== ap.bssid);
    const latest = alternate.at(-1);
    const accepted = latest?.event?.endsWith("_response") && latest.status === 0;
    const online = run?.phone?.internet === "online";
    const ip = client && run.leases?.[client.mac];
    const canSave = !!(run?.active && !run.logUnavailable && ap && client?.connected && ip && run.network?.nat && online &&
      run.phone.at >= client.lastSeen && (!run.phone.bssid || run.phone.bssid === ap.bssid) && !run.attackAt && others.length === 0);
    let connection = !run ? "AP 생성 대기" : !run.active ? "AP 관측 종료" : run.logUnavailable ? "AP 로그 연결 끊김 · 현재 미확인" :
      !client ? "기기 접속 대기" : client.connected ? "정상 AP 연결 관측" : "정상 AP 연결 해제 관측";
    if (accepted && (!client?.connected || latest.timestamp_ms > client.lastSeen)) connection += " · 다른 AP 수락 응답, 실제 연결 미확인";
    // Device observations stay separate from host/PCAP evidence.
    const internet = run?.phone ? ({ online: "인터넷 이용 성공", offline: "인터넷 이용 실패", unknown: "미확인" }[run.phone.internet] ?? "미확인") : "미확인";
    const stage = !ap ? 0 : !client?.connected || !ip ? (run?.baseline ? (run.attackAt ? 4 : 3) : 1) :
      !run.baseline ? 2 : !run.attackAt ? 3 : 4;
    return { rows, others, frames, alternate, latest, accepted, ip, canSave, connection, internet, stage };
  }
  const api = { recordLine, derive, addEvent, macPattern };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.WFSATEvilPractice = api;
})(typeof window === "undefined" ? globalThis : window);
