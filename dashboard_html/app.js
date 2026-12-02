(function () {
  "use strict";

  // 접속(페이지 로드)할 때마다 이전 상태를 초기화한다.
  // 학습 진행/사이드바 접힘/실습 단계 진행 등 브라우저에 저장된 상태를 모두 지운다.
  try {
    ["wfsat-learning-history-v1", "wfsat.sidebarCollapsed", "wfsat.ranSteps"]
      .forEach((k) => localStorage.removeItem(k));
  } catch (e) { /* localStorage 사용 불가 환경은 무시 */ }

  const scenarios = window.WFSAT_SCENARIOS || [];
  if (!scenarios.length) {
    document.body.innerHTML = "<p style='padding:2rem;color:white'>시나리오 데이터를 불러오지 못했습니다.</p>";
    return;
  }

  const $ = (id) => document.getElementById(id);
  const elements = {
    scenarioList: $("scenarioList"),
    scenarioCountBadge: $("scenarioCountBadge"),
    scenarioLayer: $("scenarioLayer"),
    scenarioEnglish: $("scenarioEnglish"),
    scenarioTitle: $("scenarioTitle"),
    scenarioSummary: $("scenarioSummary"),
    learningDuration: $("learningDuration"),
    learningObjectiveList: $("learningObjectiveList"),
    topStatus: $("topStatus"),
    topbarStatus: document.querySelector(".topbar-status"),
    resetButton: $("resetButton"),
    previousButton: $("previousButton"),
    nextButton: $("nextButton"),
    stepBarLabel: $("stepBarLabel"),
    stepBarFill: $("stepBarFill"),
    metricApsLabel: $("metricApsLabel"),
    metricAps: $("metricAps"),
    metricApsDelta: $("metricApsDelta"),
    metricAlertsLabel: $("metricAlertsLabel"),
    metricAlerts: $("metricAlerts"),
    metricAlertsDelta: $("metricAlertsDelta"),
    metricRateLabel: $("metricRateLabel"),
    metricRate: $("metricRate"),
    metricRateUnit: $("metricRateUnit"),
    metricRateDelta: $("metricRateDelta"),
    metricSensor: $("metricSensor"),
    metricSensorDelta: $("metricSensorDelta"),
    sensorIcon: $("sensorIcon"),
    phaseBadge: $("phaseBadge"),
    phaseNumber: $("phaseNumber"),
    phaseKicker: $("phaseKicker"),
    phaseTitle: $("phaseTitle"),
    phaseDescription: $("phaseDescription"),
    phaseFocus: $("phaseFocus"),
    plainExplanation: $("plainExplanation"),
    severityBadge: $("severityBadge"),
    evidenceList: $("evidenceList"),
    technicalExplanation: $("technicalExplanation"),
    packetFields: $("packetFields"),
    defenseHeading: $("defenseHeading"),
    defenseName: $("defenseName"),
    defenseDescription: $("defenseDescription"),
    defenseBeforeLabel: $("defenseBeforeLabel"),
    defenseBefore: $("defenseBefore"),
    defenseAfterLabel: $("defenseAfterLabel"),
    defenseAfter: $("defenseAfter"),
    progressFill: $("progressFill"),
    phaseTimeline: $("phaseTimeline"),
    nodeLayer: $("nodeLayer"),
    linkLayer: $("linkLayer"),
    packetLayer: $("packetLayer"),
    networkStage: $("networkStage"),
    trafficChart: $("trafficChart"),
    chartHeading: $("chartHeading"),
    chartSummary: $("chartSummary"),
    eventLog: $("eventLog"),
    identityList: $("identityList"),
    glossaryList: $("glossaryList"),
    signaturePanel: $("signaturePanel"),
    signatureKicker: $("signatureKicker"),
    signatureHeading: $("signatureHeading"),
    signatureBadge: $("signatureBadge"),
    signatureCaption: $("signatureCaption"),
    signatureBody: $("signatureBody"),
    signatureNote: $("signatureNote"),
    checkpointBadge: $("checkpointBadge"),
    checkpointGate: $("checkpointGate"),
    checkpointForm: $("checkpointForm"),
    checkpointQuestion: $("checkpointQuestion"),
    checkpointOptions: $("checkpointOptions"),
    checkpointSubmit: $("checkpointSubmit"),
    checkpointFeedback: $("checkpointFeedback"),
    checkpointFeedbackTitle: $("checkpointFeedbackTitle"),
    checkpointFeedbackText: $("checkpointFeedbackText"),
    reviewPhaseButton: $("reviewPhaseButton"),
    retryCheckpointButton: $("retryCheckpointButton"),
    toast: $("toast")
  };

  const severityLabels = {
    neutral: "관찰 중",
    low: "정보",
    medium: "주의",
    high: "위험",
    critical: "심각",
    resolved: "대응 완료"
  };

  const stateLabels = {
    normal: "정상",
    warning: "주의",
    danger: "공격",
    defense: "보호됨",
    idle: "대기",
    offline: "연결 끊김"
  };

  const verdictLabels = {
    same: "같은 이름",
    differ: "다름",
    downgrade: "보안 하향",
    "fake-stronger": "더 강함"
  };

  const verdictSymbols = {
    same: "=",
    differ: "≠",
    downgrade: "↓",
    "fake-stronger": "↑"
  };

  const fakeStatusLabels = {
    rogue: "Rogue AP",
    attacking: "Deauth 전송",
    blocked: "차단됨"
  };

  const phaseTime = ["00:00", "00:06", "00:12", "00:18", "00:24"];
  const phaseFocusLabels = [
    "평소의 정상 통신 모습을 먼저 기억하세요.",
    "공격 전에 새로 등장하거나 달라진 신호를 찾아보세요.",
    "누가 누구에게 어떤 프레임을 보내는지 따라가 보세요.",
    "사용자와 네트워크에 생긴 실제 변화를 확인하세요.",
    "탐지 근거가 어떤 방어 방법으로 이어지는지 연결해 보세요."
  ];
  const historyKey = "wfsat-learning-history-v1";
  const state = {
    scenarioId: scenarios[0].id,
    phaseIndex: 0,
    toastTimer: null,
    resizeTimer: null,
    checkpointSelection: null,
    checkpointResult: null
  };

  function getScenario() {
    return scenarios.find((scenario) => scenario.id === state.scenarioId) || scenarios[0];
  }

  function getPhase() {
    return getScenario().phases[state.phaseIndex];
  }

  function safeHistoryRead() {
    try {
      const stored = JSON.parse(localStorage.getItem(historyKey) || "[]");
      return Array.isArray(stored) ? stored : [];
    } catch (error) {
      return [];
    }
  }

  function safeHistoryWrite(history) {
    try {
      localStorage.setItem(historyKey, JSON.stringify(history));
      return true;
    } catch (error) {
      return false;
    }
  }

  function getHistoryEntry(scenarioId) {
    return safeHistoryRead().find((entry) => entry && entry.scenarioId === scenarioId) || null;
  }

  function getLearningConfig(scenario) {
    const learning = scenario.learning || {};
    const objectives = Array.isArray(learning.objectives) && learning.objectives.length
      ? learning.objectives.slice(0, 3)
      : ["공격 흐름을 단계별로 이해하기", "탐지 근거와 방어 방법 연결하기"];
    return {
      estimatedMinutes: Number.isFinite(learning.estimatedMinutes) ? learning.estimatedMinutes : 4,
      objectives,
      checkpoint: learning.checkpoint || null
    };
  }

  function isCheckpointValid(checkpoint) {
    if (!checkpoint || typeof checkpoint.prompt !== "string" || !Array.isArray(checkpoint.options)) return false;
    if (checkpoint.options.length < 2 || typeof checkpoint.correctOptionId !== "string") return false;
    return checkpoint.options.every((option) => option && typeof option.id === "string" && typeof option.label === "string")
      && checkpoint.options.some((option) => option.id === checkpoint.correctOptionId);
  }

  function escapeHtml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  function renderScenarioNavigation() {
    if (elements.scenarioCountBadge) elements.scenarioCountBadge.textContent = String(scenarios.length);
    const history = safeHistoryRead();
    elements.scenarioList.innerHTML = scenarios.map((scenario) => {
      const entry = history.find((item) => item && item.scenarioId === scenario.id);
      const progressClass = entry && entry.checkpointCorrect ? "checked" : entry && entry.checkpointAnswered ? "retry" : entry ? "complete" : "new";
      const progressLabel = entry && entry.checkpointCorrect ? "이해 확인 완료" : entry && entry.checkpointAnswered ? "문제 재도전" : entry ? "5단계 완료" : "학습 전";
      return `
      <button
        class="scenario-button"
        type="button"
        data-scenario="${escapeHtml(scenario.id)}"
        aria-current="${scenario.id === state.scenarioId ? "true" : "false"}"
        aria-label="${escapeHtml(scenario.title)} 시나리오 선택, ${progressLabel}"
      >
        <span class="scenario-icon" aria-hidden="true">${scenario.icon}</span>
        <span class="scenario-name">
          <strong>${escapeHtml(scenario.shortName)}</strong>
          <span>${escapeHtml(scenario.english)}</span>
          <small class="scenario-progress ${progressClass}">${progressLabel}</small>
        </span>
        <span class="scenario-arrow" aria-hidden="true">›</span>
      </button>
    `;
    }).join("");

    elements.scenarioList.querySelectorAll("[data-scenario]").forEach((button) => {
      button.addEventListener("click", () => selectScenario(button.dataset.scenario));
    });
  }

  function renderHero(scenario) {
    const learning = getLearningConfig(scenario);
    elements.scenarioLayer.textContent = scenario.layer;
    elements.scenarioEnglish.textContent = scenario.english;
    elements.scenarioTitle.textContent = scenario.title;
    elements.scenarioSummary.textContent = scenario.summary;
    $("karmaLearningPanel").hidden = scenario.id !== "karma";
    $("arpLearningPanel").hidden = scenario.id !== "arp-spoofing";
    $("wpsLearningPanel").hidden = scenario.id !== "wps";
    elements.learningDuration.textContent = `약 ${learning.estimatedMinutes}분`;
    elements.learningObjectiveList.innerHTML = learning.objectives.map((objective) => `<li>${escapeHtml(objective)}</li>`).join("");
  }

  function renderMetrics(scenario, phase) {
    const beaconLearning = scenario.beaconLearning;
    const arpLearning = scenario.arpLearning;
    const wpsLearning = scenario.wpsLearning;
    elements.metricApsLabel.textContent = beaconLearning ? "관측된 BSSID" : arpLearning ? "관측된 LAN 호스트" : wpsLearning ? "관측된 AP (WPS)" : "관측된 AP";
    elements.metricAlertsLabel.textContent = beaconLearning ? "의심 그룹" : arpLearning ? "ARP 매핑 충돌" : wpsLearning ? "WPS 실패·탐지(S6)" : "위협 이벤트";
    elements.metricRateLabel.textContent = beaconLearning ? "초당 Beacon 수" : arpLearning ? "ARP 프레임 수" : wpsLearning ? "EAP-WSC 프레임" : "패킷 처리량";
    elements.metricRateUnit.textContent = beaconLearning ? " 개/초" : " pkt/s";
    elements.metricAps.textContent = phase.aps;
    elements.metricApsDelta.textContent = phase.apsDelta;
    elements.metricAlerts.textContent = phase.alerts;
    elements.metricAlertsDelta.textContent = phase.alertsDelta;
    elements.metricRate.textContent = phase.rate.toLocaleString("ko-KR");
    elements.metricRateDelta.textContent = phase.rateDelta;
    elements.metricSensor.textContent = phase.sensor;
    elements.metricSensorDelta.textContent = phase.sensorDelta;
    elements.sensorIcon.textContent = phase.severity === "critical" ? "!" : phase.severity === "resolved" ? "✓" : "◉";
    elements.sensorIcon.className = `metric-icon ${phase.severity === "critical" ? "red" : phase.severity === "resolved" ? "green" : "green"}`;
  }

  function renderNarrative(scenario, phase) {
    elements.phaseBadge.textContent = `${state.phaseIndex + 1}단계 · ${phase.label}`;
    elements.phaseNumber.textContent = String(state.phaseIndex + 1).padStart(2, "0");
    elements.phaseKicker.textContent = phase.kicker;
    elements.phaseTitle.textContent = phase.title;
    elements.phaseDescription.textContent = phase.description;
    elements.phaseFocus.textContent = phase.focus ?? (phaseFocusLabels[state.phaseIndex] || phaseFocusLabels[0]);
    elements.plainExplanation.textContent = phase.plain;
    elements.severityBadge.textContent = phase.severityLabel ?? severityLabels[phase.severity];
    elements.severityBadge.className = `severity-badge ${phase.severity}`;
    elements.technicalExplanation.textContent = scenario.technical;

    elements.evidenceList.innerHTML = phase.evidence.map((item, index) => `
      <li>
        <span class="evidence-number">${index + 1}</span>
        <span>${escapeHtml(item)}</span>
      </li>
    `).join("");

    elements.packetFields.innerHTML = Object.entries(phase.packetFields || {}).map(([key, value]) => `
      <dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>
    `).join("");

    elements.defenseHeading.textContent = scenario.defense.heading ?? "추천 방어";
    elements.defenseName.textContent = scenario.defense.name;
    elements.defenseDescription.textContent = scenario.defense.description;
    elements.defenseBeforeLabel.textContent = scenario.defense.beforeLabel ?? "적용 전";
    elements.defenseBefore.textContent = scenario.defense.before;
    elements.defenseAfterLabel.textContent = scenario.defense.afterLabel ?? "적용 후";
    elements.defenseAfter.textContent = scenario.defense.after;
  }

  function renderTimeline(scenario) {
    const progressPct = `${(state.phaseIndex / (scenario.phases.length - 1)) * 100}%`;
    elements.progressFill.style.width = progressPct;
    elements.stepBarFill.style.width = progressPct;
    elements.phaseTimeline.innerHTML = scenario.phases.map((phase, index) => {
      const statusClass = index === state.phaseIndex ? "active" : index < state.phaseIndex ? "complete" : "";
      return `
        <li>
          <button
            class="phase-button ${statusClass}"
            type="button"
            data-phase="${index}"
            aria-current="${index === state.phaseIndex ? "step" : "false"}"
          >
            <small>STEP ${String(index + 1).padStart(2, "0")}</small>
            <strong>${escapeHtml(phase.label)}</strong>
            <span>${escapeHtml(phase.title)}</span>
          </button>
        </li>
      `;
    }).join("");

    elements.phaseTimeline.querySelectorAll("[data-phase]").forEach((button) => {
      button.addEventListener("click", () => {
        setPhase(Number(button.dataset.phase));
      });
    });
  }

  function renderTopology(scenario, phase) {
    if (!elements.nodeLayer) return;
    elements.nodeLayer.innerHTML = scenario.nodes.map((node) => {
      const nodeState = phase.states[node.id] || "idle";
      return `
        <button
          type="button"
          id="topology-${escapeHtml(node.id)}"
          class="topology-node ${escapeHtml(node.role)}"
          data-status="${escapeHtml(nodeState)}"
          title="${escapeHtml(node.label)} · ${escapeHtml(node.detail)} · ${stateLabels[nodeState]}"
          aria-label="${escapeHtml(node.label)}, ${escapeHtml(node.detail)}, 현재 상태 ${stateLabels[nodeState]}"
        >
          <span class="node-status-label" aria-hidden="true"></span>
          <span class="node-icon" aria-hidden="true">${node.icon}</span>
          <span class="node-label">${escapeHtml(node.label)}</span>
          <span class="node-detail">${escapeHtml(node.detail)}</span>
        </button>
      `;
    }).join("");

    elements.nodeLayer.querySelectorAll(".topology-node").forEach((node) => {
      node.addEventListener("click", () => showToast(node.getAttribute("aria-label")));
    });

    requestAnimationFrame(() => drawTopologyConnections(phase));
  }

  function getNodeCenter(nodeId) {
    const node = $(`topology-${nodeId}`);
    if (!node) return null;
    const stageRect = elements.networkStage.getBoundingClientRect();
    const nodeRect = node.getBoundingClientRect();
    return {
      x: nodeRect.left - stageRect.left + nodeRect.width / 2,
      y: nodeRect.top - stageRect.top + nodeRect.height / 2
    };
  }

  function drawTopologyConnections(phase) {
    elements.linkLayer.innerHTML = "";
    elements.packetLayer.innerHTML = "";

    phase.links.forEach((connection) => {
      const start = getNodeCenter(connection.from);
      const end = getNodeCenter(connection.to);
      if (!start || !end) return;
      const deltaX = end.x - start.x;
      const deltaY = end.y - start.y;
      const distance = Math.hypot(deltaX, deltaY);
      const angle = Math.atan2(deltaY, deltaX) * 180 / Math.PI;

      const lineElement = document.createElement("div");
      lineElement.className = `topology-link ${connection.type}`;
      lineElement.style.left = `${start.x}px`;
      lineElement.style.top = `${start.y}px`;
      lineElement.style.width = `${distance}px`;
      lineElement.style.transform = `rotate(${angle}deg)`;
      elements.linkLayer.appendChild(lineElement);

      const labelElement = document.createElement("span");
      labelElement.className = "link-label";
      labelElement.textContent = connection.label;
      labelElement.style.left = `${start.x + deltaX * 0.5}px`;
      labelElement.style.top = `${start.y + deltaY * 0.5}px`;
      elements.linkLayer.appendChild(labelElement);
    });

    animatePacket(phase.packet);
  }

  function animatePacket(packetData) {
    if (!packetData) return;
    const start = getNodeCenter(packetData.from);
    const end = getNodeCenter(packetData.to);
    if (!start || !end) return;

    const token = document.createElement("span");
    token.className = `packet-token ${packetData.tone || "normal"}`;
    token.textContent = packetData.label;
    token.style.left = "0";
    token.style.top = "0";
    elements.packetLayer.appendChild(token);

    const startTransform = `translate(${start.x - 11}px, ${start.y - 11}px)`;
    const endTransform = `translate(${end.x - 11}px, ${end.y - 11}px)`;
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reduceMotion || typeof token.animate !== "function") {
      token.style.transform = endTransform;
      return;
    }

    token.animate(
      [
        { transform: startTransform, opacity: 0 },
        { transform: startTransform, opacity: 1, offset: 0.08 },
        { transform: endTransform, opacity: 1, offset: 0.86 },
        { transform: endTransform, opacity: 0 }
      ],
      {
        duration: 1800,
        iterations: 2,
        easing: "ease-in-out"
      }
    );
  }

  function createTrafficSeries(scenario, phaseIndex) {
    if (scenario.beaconLearning) {
      const { bins } = scenario.beaconLearning;
      const { beaconBin } = scenario.phases[phaseIndex];
      const normalBins = bins.slice(0, 3);
      const baseline = Math.round(normalBins.reduce((sum, bin) => sum + bin.count, 0) / normalBins.length);
      return {
        baselineSeries: bins.map(() => baseline),
        observedSeries: bins.slice(0, beaconBin + 1).map((bin) => bin.count)
      };
    }

    const baseline = scenario.phases[0].rate;
    const current = scenario.phases[phaseIndex].rate;
    const count = 30;
    const pattern = [0, 0.08, -0.04, 0.12, -0.07, 0.05, -0.02];
    const baselineSeries = [];
    const observedSeries = [];

    for (let index = 0; index < count; index += 1) {
      const normalValue = Math.max(1, baseline * (1 + pattern[index % pattern.length]));
      baselineSeries.push(normalValue);

      if (phaseIndex < 2) {
        const multiplier = phaseIndex === 0 ? 1 : 1 + Math.max(0, index - 19) / 90;
        observedSeries.push(normalValue * multiplier);
      } else if (phaseIndex === 4) {
        const historicPeak = Math.max(...scenario.phases.slice(0, 4).map((phase) => phase.rate));
        if (index < 11) observedSeries.push(normalValue);
        else if (index < 20) observedSeries.push(normalValue + (historicPeak - normalValue) * ((index - 10) / 9));
        else observedSeries.push(current + (historicPeak - current) * ((29 - index) / 9));
      } else if (index < 11) {
        observedSeries.push(normalValue);
      } else {
        const progress = (index - 10) / 19;
        const shaped = Math.min(1, progress * (phaseIndex === 2 ? 1.35 : 1.8));
        const jitter = 1 + pattern[(index + 2) % pattern.length] * 1.8;
        observedSeries.push((normalValue + (current - normalValue) * shaped) * jitter);
      }
    }
    return { baselineSeries, observedSeries };
  }

  function drawTrafficChart(scenario, phase) {
    const canvas = elements.trafficChart;
    const context = canvas.getContext("2d");
    const rect = canvas.getBoundingClientRect();
    const beaconLearning = scenario.beaconLearning;
    const { baselineSeries, observedSeries } = createTrafficSeries(scenario, state.phaseIndex);
    elements.chartHeading.textContent = beaconLearning ? "초별 Beacon 수 변화" : scenario.arpLearning ? "ARP 프레임 변화" : scenario.wpsLearning ? "EAP-WSC 프레임 변화" : "패킷 변화";
    elements.chartSummary.textContent = beaconLearning
      ? `${scenario.title} 학습용 예시. 정상 구간 평균 약 ${baselineSeries[0]}개/초, ${phase.rateDelta} ${phase.rate}개/초입니다.`
      : `${scenario.title} ${phase.label}: 정상 기준선 ${scenario.phases[0].rate} 패킷/초, 현재 ${phase.rate} 패킷/초입니다.`;
    if (rect.width < 10) return;
    const width = Math.max(320, rect.width);
    const height = Math.max(190, rect.height);
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);

    const padding = { top: 17, right: 14, bottom: 25, left: 43 };
    const chartWidth = width - padding.left - padding.right;
    const chartHeight = height - padding.top - padding.bottom;
    const maximum = Math.max(50, ...baselineSeries, ...observedSeries) * 1.15;

    context.font = "8px ui-monospace, SFMono-Regular, Menlo, monospace";
    context.textAlign = "right";
    context.textBaseline = "middle";
    for (let lineIndex = 0; lineIndex <= 4; lineIndex += 1) {
      const y = padding.top + chartHeight * lineIndex / 4;
      const value = Math.round(maximum * (1 - lineIndex / 4));
      context.beginPath();
      context.moveTo(padding.left, y);
      context.lineTo(width - padding.right, y);
      context.strokeStyle = "rgba(142, 183, 219, 0.09)";
      context.lineWidth = 1;
      context.stroke();
      context.fillStyle = "#6e879c";
      context.fillText(value.toLocaleString("ko-KR"), padding.left - 7, y);
    }

    function point(index, value) {
      return {
        x: padding.left + chartWidth * index / (baselineSeries.length - 1),
        y: padding.top + chartHeight * (1 - value / maximum)
      };
    }

    function drawLine(series, color, lineWidth, dashed) {
      context.save();
      context.beginPath();
      series.forEach((value, index) => {
        const coordinate = point(index, value);
        if (index === 0) context.moveTo(coordinate.x, coordinate.y);
        else context.lineTo(coordinate.x, coordinate.y);
      });
      context.strokeStyle = color;
      context.lineWidth = lineWidth;
      context.lineJoin = "round";
      context.lineCap = "round";
      if (dashed) context.setLineDash([5, 5]);
      context.stroke();
      context.restore();
    }

    const observedColor = phase.severity === "resolved" ? "#3ed6a1" : state.phaseIndex >= 2 ? "#ff5d73" : "#34c8ff";
    const lastPoint = point(observedSeries.length - 1, observedSeries[observedSeries.length - 1]);
    if (state.phaseIndex >= 2) {
      const gradient = context.createLinearGradient(0, padding.top, 0, height - padding.bottom);
      gradient.addColorStop(0, "rgba(255, 93, 115, 0.22)");
      gradient.addColorStop(1, "rgba(255, 93, 115, 0.005)");
      context.beginPath();
      observedSeries.forEach((value, index) => {
        const coordinate = point(index, value);
        if (index === 0) context.moveTo(coordinate.x, coordinate.y);
        else context.lineTo(coordinate.x, coordinate.y);
      });
      context.lineTo(lastPoint.x, height - padding.bottom);
      context.lineTo(padding.left, height - padding.bottom);
      context.closePath();
      context.fillStyle = gradient;
      context.fill();
    }

    drawLine(baselineSeries, "rgba(145, 168, 188, 0.62)", 1.5, true);
    drawLine(observedSeries, observedColor, 2.3, false);

    context.textAlign = "center";
    context.textBaseline = "top";
    context.fillStyle = "#6e879c";
    const tickIndexes = beaconLearning ? [0, 2, 4, 7] : [0, 10, 20, 29];
    tickIndexes.forEach((index) => {
      const coordinate = point(index, 0);
      const label = beaconLearning ? `${index}–${index + 1}초` : `${index - 29}s`;
      context.fillText(label, coordinate.x, height - padding.bottom + 8);
    });

    context.beginPath();
    context.arc(lastPoint.x, lastPoint.y, 3.5, 0, Math.PI * 2);
    context.fillStyle = observedColor;
    context.fill();

  }

  function renderEventLog(scenario) {
    const visiblePhases = scenario.phases.slice(0, state.phaseIndex + 1).map((phase, index) => ({ ...phase, originalIndex: index })).reverse();
    elements.eventLog.innerHTML = visiblePhases.map((phase) => {
      const currentEvent = phase.event;
      const observedTime = scenario.beaconLearning ? `${phase.beaconBin}–${phase.beaconBin + 1}초` : `T+${phaseTime[phase.originalIndex]}`;
      return `
        <tr>
          <td>${escapeHtml(phase.eventTime ?? observedTime)}</td>
          <td><span class="event-type ${escapeHtml(currentEvent.tone)}">${escapeHtml(currentEvent.type)}</span></td>
          <td>${escapeHtml(currentEvent.source)}</td>
          <td>${escapeHtml(currentEvent.detail)}</td>
          <td><span class="event-status ${escapeHtml(currentEvent.tone)}">${escapeHtml(currentEvent.status)}</span></td>
        </tr>
      `;
    }).join("");
  }

  function renderIdentityList(scenario, phase) {
    elements.identityList.innerHTML = scenario.nodes.map((node) => {
      const nodeState = phase.states[node.id] || "idle";
      return `
        <div class="identity-row">
          <span class="identity-icon" aria-hidden="true">${node.icon}</span>
          <div><strong>${escapeHtml(node.label)}</strong><span>${escapeHtml(node.role)}</span></div>
          <code>${escapeHtml(node.detail)}</code>
          <span class="identity-state ${escapeHtml(nodeState)}">${stateLabels[nodeState]}</span>
        </div>
      `;
    }).join("");
  }

  function renderGlossary(scenario) {
    elements.glossaryList.innerHTML = scenario.glossary.map((item) => `
      <article class="glossary-item">
        <strong>${escapeHtml(item.term)}</strong>
        <p>${escapeHtml(item.description)}</p>
      </article>
    `).join("");
  }

  function setSignatureBody(title, bodyHtml, summary) {
    elements.signatureBody.innerHTML = `<p class="signature-frame-title">${escapeHtml(title)}</p>${bodyHtml}`;
    elements.signatureBody.setAttribute("aria-label", summary);
  }

  function renderApCompare(signature, data) {
    const fields = Array.isArray(signature.fields) ? signature.fields : [];
    const fakePresent = Boolean(data.fakePresent);
    const fakeStatus = data.fakeStatus || "idle";

    function connectionBadge(side) {
      if (data.connectedTo === side) return '<span class="ap-connected-badge">연결됨</span>';
      if (side === "real" && !data.connectedTo) return '<span class="ap-connected-badge lost">연결 끊김</span>';
      return "";
    }

    const realFields = fields.map((field) => `
      <div class="ap-field">
        <span class="ap-field-label">${escapeHtml(field.label)}</span>
        <span class="ap-field-value">${escapeHtml(field.real)}</span>
      </div>
    `).join("");

    const fakeFields = fields.map((field) => `
      <div class="ap-field ${escapeHtml(field.verdict)}">
        <span class="ap-field-label">${escapeHtml(field.label)}</span>
        <span class="ap-field-value">${escapeHtml(field.fake)}</span>
        <span class="ap-field-flag">${escapeHtml(verdictLabels[field.verdict] || "")}</span>
      </div>
    `).join("");

    const relations = fields
      .map((field) => `<span>${fakePresent ? escapeHtml(verdictSymbols[field.verdict] || "·") : "·"}</span>`)
      .join("");

    const statusChip = fakePresent && fakeStatusLabels[fakeStatus]
      ? `<span class="ap-status-chip ${escapeHtml(fakeStatus)}">${escapeHtml(fakeStatusLabels[fakeStatus])}</span>`
      : "";

    setSignatureBody(signature.title, `
      <div class="ap-compare">
        <article class="ap-card real">
          <header class="ap-card-head"><strong>정상 AP</strong>${connectionBadge("real")}</header>
          ${realFields}
        </article>
        <div class="ap-rel"><span class="ap-rel-spacer"></span>${relations}</div>
        <article class="ap-card fake ${fakePresent ? escapeHtml(fakeStatus) : "absent"}">
          <header class="ap-card-head"><strong>가짜 AP</strong>${statusChip}${connectionBadge("fake")}</header>
          ${fakePresent ? fakeFields : '<div class="ap-placeholder">같은 이름의 다른 AP가 아직 없습니다</div>'}
        </article>
      </div>
    `, `${fakePresent
      ? fields.map((field) => `${field.label}은 정상 AP ${field.real}, 가짜 AP ${field.fake}`).join(", ")
      : "같은 이름을 쓰는 AP가 정상 AP 하나뿐"}. ${data.connectedTo === "fake"
      ? "현재 기기가 가짜 AP에 연결됨"
      : data.connectedTo === "real" ? "현재 기기가 정상 AP에 연결됨" : "현재 기기의 연결이 끊김"}`);
  }

  function renderArpCache(signature, data) {
    const devices = signature.devices || {};
    const clientDevice = devices.client || { label: "피해 클라이언트", ip: "192.168.10.24" };
    const gatewayDevice = devices.gateway || { label: "공유기(게이트웨이)", ip: "192.168.10.1" };
    const routeStatus = data.routeStatus || "normal";

    function renderEntryCard(ownerLabel, ownerIp, entry) {
      const entryState = entry.state || "normal";
      const poisoned = entryState === "poisoned";
      const macHtml = poisoned
        ? `<span class="arp-mac-change"><del>${escapeHtml(entry.expectedMac)}</del><span class="arp-mac-arrow" aria-hidden="true">→</span><strong class="arp-mac-poisoned">${escapeHtml(entry.mac)}</strong></span>`
        : `<span class="ap-field-value">${escapeHtml(entry.mac)}</span>`;

      return `
        <article class="ap-card arp-cache-card state-${escapeHtml(entryState)}">
          <header class="ap-card-head">
            <strong>${escapeHtml(ownerLabel)} ARP 테이블</strong>
            <span class="arp-state-chip state-${escapeHtml(entryState)}">${escapeHtml(entry.badge || "")}</span>
          </header>
          <p class="arp-owner-sub">본인 주소 <code>${escapeHtml(ownerIp)}</code></p>
          <div class="ap-field">
            <span class="ap-field-label">대상 IP</span>
            <span class="ap-field-value">${escapeHtml(entry.ip)} <small class="arp-target-role">(${escapeHtml(entry.targetLabel)})</small></span>
          </div>
          <div class="ap-field ${poisoned ? "differ" : ""}">
            <span class="ap-field-label">기억 MAC</span>
            ${macHtml}
          </div>
        </article>
      `;
    }

    const clientCard = renderEntryCard(clientDevice.label, clientDevice.ip, data.clientEntry);
    const gatewayCard = renderEntryCard(gatewayDevice.label, gatewayDevice.ip, data.gatewayEntry);

    setSignatureBody(signature.title, `
      <div class="arp-route-bar status-${escapeHtml(routeStatus)}">
        <div class="arp-route-main">
          <span class="arp-route-badge status-${escapeHtml(routeStatus)}">${escapeHtml(data.routeBadge || "")}</span>
          <strong class="arp-route-path">${escapeHtml(data.routeLabel || "")}</strong>
        </div>
        <div class="arp-route-meta">
          <span class="arp-meta-pill">${escapeHtml(data.ttl || "")}</span>
          <span class="arp-meta-pill">${escapeHtml(data.forwardState || "")}</span>
        </div>
      </div>
      <div class="ap-compare arp-cache-grid">
        ${clientCard}
        <div class="ap-rel arp-cache-rel"><span class="arp-rel-symbol status-${escapeHtml(routeStatus)}" aria-hidden="true">${escapeHtml(data.relationSymbol || "⇄")}</span></div>
        ${gatewayCard}
      </div>
    `, `${data.routeLabel}. 단말 ARP 테이블 ${data.clientEntry.ip}는 ${data.clientEntry.mac}(${data.clientEntry.badge}), 게이트웨이 ARP 테이블 ${data.gatewayEntry.ip}는 ${data.gatewayEntry.mac}(${data.gatewayEntry.badge}). ${data.ttl}.`);
  }

  function renderKarmaProbe(signature, data) {
    const status = data.status || "normal";
    const probes = Array.isArray(data.probes) ? data.probes : [];
    const metaHtml = (data.meta || []).map((item) => `<span class="arp-meta-pill">${escapeHtml(item)}</span>`).join("");
    const probeRows = probes.map((p) => {
      const cls = p.status === "attack" ? "state-poisoned" : p.status === "defense" ? "state-protected" : p.status === "warning" ? "state-warning" : "state-normal";
      return `
        <div class="karma-sig-row ${cls}">
          <code>${escapeHtml(p.ssid)}</code>
          <span class="karma-sig-arrow" aria-hidden="true">→</span>
          <span class="mono">${escapeHtml(p.responder)}</span>
        </div>
      `;
    }).join("");

    setSignatureBody(signature.title, `
      <div class="arp-route-bar status-${escapeHtml(status)}">
        <div class="arp-route-main">
          <span class="arp-route-badge status-${escapeHtml(status)}">${escapeHtml(data.badge || "")}</span>
          <strong class="arp-route-path">${escapeHtml(data.headline || "")}</strong>
        </div>
        <div class="arp-route-meta">${metaHtml}</div>
      </div>
      <div class="karma-sig-grid">
        <article class="ap-card arp-cache-card state-${status === "attack" ? "poisoned" : status === "defense" ? "protected" : "normal"}">
          <header class="ap-card-head">
            <strong>Directed Probe → 응답 매핑</strong>
            <span class="arp-state-chip state-${status === "attack" ? "poisoned" : status === "defense" ? "protected" : "normal"}">응답 SSID ${escapeHtml(data.respondedCount ?? 0)}개</span>
          </header>
          <p class="arp-owner-sub">주요 응답 BSSID <code>${escapeHtml(data.responderBssid || "—")}</code></p>
          <div class="karma-sig-list">${probeRows}</div>
        </article>
      </div>
    `, `${data.headline}. 응답 BSSID ${data.responderBssid}. ${data.note || ""}`);
  }

  function renderWpsPin(signature, data) {
    const status = data.status || "normal";
    const metaHtml = (data.meta || []).map((item) => `<span class="arp-meta-pill">${escapeHtml(item)}</span>`).join("");
    const halves = data.pinHalves || { first: "????", second: "???", checksum: "?", firstState: "idle", secondState: "idle" };
    const stages = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8"];
    const activeStage = Number(data.activeStage || 0);
    const nackAt = data.nackAt || null;
    const stagePills = stages.map((m, idx) => {
      const n = idx + 1;
      let cls = "is-idle";
      if (data.locked) cls = "is-locked";
      else if (nackAt && n === nackAt) cls = "is-nack";
      else if (n <= activeStage) cls = n >= 5 ? "is-cracked" : "is-active";
      const suffix = nackAt && n === nackAt ? " → NACK" : n === 4 ? " (앞4)" : n === 6 ? " (뒤3)" : n === 8 ? " (PSK)" : "";
      return `<span class="wps-m-pill ${cls}">${m}${suffix}</span>`;
    }).join("");

    const cardState = status === "attack" ? "poisoned" : status === "defense" ? "protected" : status === "warning" ? "warning" : "normal";
    const lockBadge = data.locked ? "AP Setup Locked = 1" : "Locked = 0 (허용)";

    setSignatureBody(signature.title, `
      <div class="arp-route-bar status-${escapeHtml(status)}">
        <div class="arp-route-main">
          <span class="arp-route-badge status-${escapeHtml(status)}">${escapeHtml(data.badge || "")}</span>
          <strong class="arp-route-path">${escapeHtml(data.headline || "")}</strong>
        </div>
        <div class="arp-route-meta">${metaHtml}</div>
      </div>
      <div class="wps-sig-grid">
        <article class="ap-card arp-cache-card state-${cardState}">
          <header class="ap-card-head">
            <strong>8자리 PIN 분할 검증 구조 (10⁴ + 10³ = 11,000)</strong>
            <span class="arp-state-chip state-${data.locked ? "protected" : cardState}">${escapeHtml(lockBadge)}</span>
          </header>
          <div class="wps-pin-split" aria-label="WPS 8자리 PIN 분할 구조">
            <div class="wps-pin-part state-${escapeHtml(halves.firstState || "idle")}">
              <small>앞 4자리 (M4 검증)</small>
              <code class="mono">${escapeHtml(halves.first)}</code>
              <span>최대 10,000회</span>
            </div>
            <span class="wps-pin-plus" aria-hidden="true">+</span>
            <div class="wps-pin-part state-${escapeHtml(halves.secondState || "idle")}">
              <small>뒤 3자리 (M6 검증)</small>
              <code class="mono">${escapeHtml(halves.second)}</code>
              <span>최대 1,000회</span>
            </div>
            <span class="wps-pin-plus" aria-hidden="true">+</span>
            <div class="wps-pin-part is-checksum state-${escapeHtml(halves.secondState || "idle")}">
              <small>체크섬 1자리</small>
              <code class="mono">${escapeHtml(halves.checksum)}</code>
              <span>자동 계산</span>
            </div>
          </div>
          <p class="arp-owner-sub">WPA2 PSK 상태: <strong>${escapeHtml(data.pskStatus || "—")}</strong></p>
          <div class="wps-m-strip" aria-label="EAP-WSC M1부터 M8 진행 단계">${stagePills}</div>
        </article>
      </div>
    `, `${data.headline}. 앞 4자리 ${halves.first}, 뒤 3자리 ${halves.second}, 체크섬 ${halves.checksum}. ${data.pskStatus}. ${data.note || ""}`);
  }

  function renderSignature(scenario) {
    const signature = scenario.signature;
    const panel = elements.signaturePanel;
    const renderers = {
      "ap-compare": renderApCompare,
      "arp-cache": renderArpCache,
      "karma-probe": renderKarmaProbe,
      "wps-pin": renderWpsPin
    };
    const data = signature && Array.isArray(signature.phases) ? signature.phases[state.phaseIndex] : null;
    const renderer = signature ? renderers[signature.type] : null;

    if (!data || !renderer) {
      panel.hidden = true;
      return;
    }

    panel.hidden = false;
    if (elements.signatureKicker) elements.signatureKicker.textContent = signature.kicker || "02.5 · AP COMPARISON";
    if (elements.signatureHeading) elements.signatureHeading.textContent = signature.heading || "정상 AP와 사칭 AP 비교";
    elements.signatureBadge.textContent = `${state.phaseIndex + 1}단계`;
    elements.signatureCaption.textContent = signature.caption || "";
    elements.signatureNote.textContent = data.note || "";
    renderer(signature, data);
  }

  function renderCheckpoint(scenario) {
    const checkpoint = getLearningConfig(scenario).checkpoint;
    const unlocked = state.phaseIndex === scenario.phases.length - 1;
    const valid = isCheckpointValid(checkpoint);
    const historyEntry = getHistoryEntry(scenario.id);

    elements.checkpointGate.hidden = unlocked && valid;
    elements.checkpointForm.hidden = !unlocked || !valid || state.checkpointResult !== null;
    elements.checkpointFeedback.hidden = !unlocked || state.checkpointResult === null;

    if (!valid) {
      elements.checkpointBadge.textContent = "문제 준비 중";
      elements.checkpointBadge.className = "checkpoint-badge waiting";
      elements.checkpointGate.innerHTML = '<span aria-hidden="true">ℹ</span><div><strong>이 시나리오의 문제를 불러오지 못했습니다</strong><p>단계 학습은 계속 진행할 수 있습니다.</p></div>';
      return;
    }

    if (!unlocked) {
      elements.checkpointBadge.textContent = "5단계 후 열림";
      elements.checkpointBadge.className = "checkpoint-badge waiting";
      elements.checkpointGate.innerHTML = '<span aria-hidden="true">🔒</span><div><strong>아직 학습 중입니다</strong><p>공격 흐름을 5단계까지 확인하면 문제가 열립니다.</p></div>';
      return;
    }

    const previouslyCorrect = Boolean(historyEntry && historyEntry.checkpointCorrect);
    const needsRetry = Boolean(historyEntry && historyEntry.checkpointAnswered && !historyEntry.checkpointCorrect);
    elements.checkpointBadge.textContent = state.checkpointResult === true || previouslyCorrect
      ? "이해 확인 완료"
      : state.checkpointResult === false || needsRetry ? "재도전 가능" : "문제 풀기";
    elements.checkpointBadge.className = `checkpoint-badge ${state.checkpointResult === true || previouslyCorrect ? "complete" : state.checkpointResult === false || needsRetry ? "retry" : "ready"}`;
    elements.checkpointQuestion.textContent = checkpoint.prompt;
    elements.checkpointOptions.innerHTML = checkpoint.options.map((option) => `
      <label class="checkpoint-option">
        <input type="radio" name="checkpointAnswer" value="${escapeHtml(option.id)}" ${state.checkpointSelection === option.id ? "checked" : ""}>
        <span class="option-marker" aria-hidden="true">${escapeHtml(option.id.toUpperCase())}</span>
        <span>${escapeHtml(option.label)}</span>
      </label>
    `).join("");
    elements.checkpointSubmit.disabled = state.checkpointSelection === null;

    if (state.checkpointResult !== null) {
      const correct = state.checkpointResult;
      elements.checkpointFeedback.className = `checkpoint-feedback ${correct ? "correct" : "incorrect"}`;
      elements.checkpointFeedbackTitle.textContent = correct ? "정답입니다. 핵심을 잘 찾았어요." : "아직 괜찮습니다. 해설에서 근거를 다시 확인해 보세요.";
      elements.checkpointFeedbackText.textContent = checkpoint.explanation;
      elements.reviewPhaseButton.hidden = correct;
      elements.retryCheckpointButton.textContent = correct ? "한 번 더 풀기" : "다시 풀기";
    }
  }

  function saveCompletion(scenario) {
    const history = safeHistoryRead();
    const existingIndex = history.findIndex((entry) => entry && entry.scenarioId === scenario.id);
    const existing = existingIndex >= 0 ? history.splice(existingIndex, 1)[0] : null;
    const entry = {
      ...(existing || {}),
      scenarioId: scenario.id,
      title: scenario.title,
      icon: scenario.icon,
      timestamp: existing && existing.timestamp ? existing.timestamp : Date.now(),
      score: existing && existing.checkpointCorrect ? "이해 확인 완료" : existing && existing.checkpointAnswered ? "문제 재도전" : "5단계 완료"
    };
    safeHistoryWrite([entry, ...history].slice(0, 6));
  }

  function saveCheckpointResult(scenario, correct) {
    const history = safeHistoryRead();
    const existingIndex = history.findIndex((entry) => entry && entry.scenarioId === scenario.id);
    const existing = existingIndex >= 0 ? history.splice(existingIndex, 1)[0] : {};
    const checkpointCorrect = Boolean(existing.checkpointCorrect || correct);
    const entry = {
      ...existing,
      scenarioId: scenario.id,
      title: scenario.title,
      icon: scenario.icon,
      timestamp: Date.now(),
      score: checkpointCorrect ? "이해 확인 완료" : "문제 재도전",
      checkpointAnswered: true,
      checkpointCorrect,
      checkpointAttempts: Number(existing.checkpointAttempts || 0) + 1
    };
    safeHistoryWrite([entry, ...history].slice(0, 6));
  }

  // 단계 이동 버튼 상태와 상단바의 현재 단계 표시 갱신
  function updatePlaybackUi() {
    const scenario = getScenario();
    elements.previousButton.disabled = state.phaseIndex === 0;
    elements.nextButton.disabled = state.phaseIndex === scenario.phases.length - 1;
    elements.stepBarLabel.textContent = `${state.phaseIndex + 1}단계 · ${scenario.phases[state.phaseIndex].label}`;
    if (state.phaseIndex === scenario.phases.length - 1) elements.topStatus.textContent = "학습 단계 완료";
    else elements.topStatus.textContent = `${state.phaseIndex + 1}단계 · ${scenario.phases[state.phaseIndex].label}`;
  }

  function render(options = {}) {
    const scenario = getScenario();
    const phase = getPhase();
    if (state.phaseIndex === scenario.phases.length - 1 && options.recordCompletion !== false) {
      saveCompletion(scenario);
    }
    renderScenarioNavigation();
    renderHero(scenario);
    renderMetrics(scenario, phase);
    renderNarrative(scenario, phase);
    renderTimeline(scenario);
    renderTopology(scenario, phase);
    renderSignature(scenario);
    drawTrafficChart(scenario, phase);
    renderEventLog(scenario);
    renderIdentityList(scenario, phase);
    renderGlossary(scenario);
    renderCheckpoint(scenario);
    renderAssociationExample(scenario);
    renderBeaconLearningExample(scenario);
    renderArpLearningExample(scenario);
    renderWpsLearningExample(scenario);
    for (const panel of document.querySelectorAll("[data-live-scenarios]")) {
      panel.hidden = !panel.dataset.liveScenarios.split(" ").includes(scenario.id);
    }
    $("liveScenarioTitle").textContent = scenario.title;
    $("liveStatusNote").textContent = scenario.id === "evil-twin"
      ? "실행 여부·인터페이스·오류를 확인합니다. 피해자의 연결 변화는 정상 AP 상태와 패킷 근거에서 확인하세요."
      : "실습 호스트에 기록된 실행 여부·인터페이스·오류를 표시합니다.";
    const frameNotes = {
      "evil-twin": "파일 내 프레임 번호와 무선 Sequence Number는 다릅니다. radio는 무선 원본, normal/fake는 AP 측 데이터 캡처이며, 지원되지 않거나 암호화된 필드는 미확인으로 남습니다.",
      "beacon-flood": "파일 내 프레임 번호와 무선 Sequence Number는 다릅니다. radio는 무선 모니터 원본, normal은 정상 AP 측 데이터 캡처이며, 지원되지 않는 필드는 미확인으로 남습니다.",
      "karma": "파일 내 프레임 번호와 무선 Sequence Number는 다릅니다. radio는 무선 모니터 원본, karma_ap(at0)는 KARMA AP 측 DHCP·데이터 캡처입니다.",
      "wps": "파일 내 프레임 번호와 무선 Sequence Number는 다릅니다. radio는 무선 모니터 원본 캡처이며, EAP-WSC(wps.* · eap.*) 원본 필드를 함께 표시합니다."
    };
    if ($("evilFrameNote") && frameNotes[scenario.id]) $("evilFrameNote").textContent = frameNotes[scenario.id];
    updatePlaybackUi();
  }

  function renderBeaconLearningExample(scenario) {
    const panel = $("beaconLearningPanel");
    const example = scenario.beaconLearning;
    panel.hidden = !example;
    if (panel.hidden) return;

    const rows = example.bins.map((bin, index) => ({ ...bin, label: `${index}–${index + 1}초` }));
    rows.push({ ...example.denseNormal, label: "정상 밀집 환경 (1초)" });
    $("beaconLearningRows").innerHTML = rows.map(({ label, count, newBssids, matchingBssids, bssids }) => `
      <tr><th scope="row">${escapeHtml(label)}</th><td>${count}</td><td>${newBssids}</td><td>${matchingBssids} / ${bssids}</td></tr>
    `).join("");
  }

  function renderArpLearningExample(scenario) {
    const panel = $("arpLearningPanel");
    const tbody = $("arpLearningRows");
    if (!panel || !tbody) return;
    const example = scenario.arpLearning;
    panel.hidden = !example;
    if (panel.hidden) return;

    const frames = (example.frames || []).filter(({ phase }) => phase <= state.phaseIndex);
    tbody.innerHTML = frames.map((item) => {
      const tone = item.tone || "normal";
      const rowClass = tone === "attack" ? ' class="detect-tone-attack"' : "";
      const stepLabel = `${item.phase + 1}단계 · ${scenario.phases[item.phase].label}`;
      return `
        <tr${rowClass}>
          <td>${escapeHtml(stepLabel)}</td>
          <th scope="row">${escapeHtml(item.time)}</th>
          <td>${escapeHtml(item.kind)}</td>
          <td>${escapeHtml(item.target)}</td>
          <td class="mono">${escapeHtml(item.mac)}</td>
          <td><span class="detect-verdict detect-tone-${escapeHtml(tone)}">${escapeHtml(item.verdict)}</span></td>
        </tr>
      `;
    }).join("");
  }

  function renderWpsLearningExample(scenario) {
    const panel = $("wpsLearningPanel");
    const tbody = $("wpsLearningRows");
    if (!panel || !tbody) return;
    const example = scenario.wpsLearning;
    panel.hidden = !example;
    if (panel.hidden) return;

    const frames = (example.frames || []).filter(({ phase }) => phase <= state.phaseIndex);
    tbody.innerHTML = frames.map((item) => {
      const tone = item.tone || "normal";
      const rowClass = tone === "attack" ? ' class="detect-tone-attack"' : "";
      const stepLabel = `${item.phase + 1}단계 · ${scenario.phases[item.phase].label}`;
      return `
        <tr${rowClass}>
          <td>${escapeHtml(stepLabel)}</td>
          <th scope="row">${escapeHtml(item.time)}</th>
          <td><code>${escapeHtml(item.msg)}</code></td>
          <td>${escapeHtml(item.direction)}</td>
          <td>${escapeHtml(item.detail)}</td>
          <td><span class="detect-verdict detect-tone-${escapeHtml(tone)}">${escapeHtml(item.verdict)}</span></td>
        </tr>
      `;
    }).join("");
  }

  function renderAssociationExample(scenario) {
    const panel = $("associationPanel");
    if (!panel) return;
    panel.hidden = !scenario.associationExample;
    if (panel.hidden) return;

    const bssids = scenario.signature.fields.find(({ key }) => key === "bssid");
    $("associationFrames").innerHTML = scenario.associationExample
      .filter(({ phase }) => phase <= state.phaseIndex)
      .map(({ phase, ap, frame, response }) => {
        const apLabel = ap === "real" ? "정상 AP" : "가짜 AP";
        const direction = response ? `${apLabel} → 사용자 기기` : `사용자 기기 → ${apLabel}`;
        return `<tr>
          <td>${escapeHtml(scenario.phases[phase].label)}</td>
          <td>${escapeHtml(frame)}</td>
          <td>${escapeHtml(direction)}</td>
          <td class="mono">${escapeHtml(bssids[ap])}</td>
          <td>${response ? "수락 (0)" : "—"}</td>
        </tr>`;
      }).join("");
  }

  function setPhase(index, options = {}) {
    const scenario = getScenario();
    const previousIndex = state.phaseIndex;
    state.phaseIndex = Math.max(0, Math.min(index, scenario.phases.length - 1));
    render(options);
    if (state.phaseIndex === scenario.phases.length - 1 && previousIndex !== state.phaseIndex) {
      showToast(`${scenario.title}의 5단계를 완료했습니다. 이제 이해도를 확인해 보세요.`);
    }
  }

  function selectScenario(scenarioId) {
    if (!scenarios.some((scenario) => scenario.id === scenarioId)) return;
    const changed = state.scenarioId !== scenarioId;
    state.scenarioId = scenarioId;
    state.phaseIndex = 0;
    state.checkpointSelection = null;
    state.checkpointResult = null;
    render({ recordCompletion: false });
    if (changed) document.dispatchEvent(new Event("wfsat:scenariochange"));
    showToast(`${getScenario().title} 시나리오를 불러왔습니다.`);
  }

  function showToast(message) {
    clearTimeout(state.toastTimer);
    elements.toast.textContent = message;
    elements.toast.classList.add("visible");
    state.toastTimer = window.setTimeout(() => elements.toast.classList.remove("visible"), 2600);
  }

  elements.previousButton.addEventListener("click", () => {
    setPhase(state.phaseIndex - 1, { recordCompletion: false });
  });
  elements.nextButton.addEventListener("click", () => {
    setPhase(state.phaseIndex + 1);
  });
  elements.resetButton.addEventListener("click", () => {
    setPhase(0, { recordCompletion: false });
    showToast("처음 단계로 되돌렸습니다.");
  });
  elements.checkpointOptions.addEventListener("change", (event) => {
    const input = event.target.closest('input[name="checkpointAnswer"]');
    if (!input) return;
    state.checkpointSelection = input.value;
    elements.checkpointSubmit.disabled = false;
  });

  elements.checkpointForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const scenario = getScenario();
    const checkpoint = getLearningConfig(scenario).checkpoint;
    if (state.phaseIndex !== scenario.phases.length - 1 || !isCheckpointValid(checkpoint) || state.checkpointSelection === null) return;
    state.checkpointResult = state.checkpointSelection === checkpoint.correctOptionId;
    saveCheckpointResult(scenario, state.checkpointResult);
    renderScenarioNavigation();
    renderCheckpoint(scenario);
    showToast(state.checkpointResult ? "정답입니다. 이해도 확인을 완료했습니다." : "해설을 확인한 뒤 다시 도전해 보세요.");
  });

  elements.retryCheckpointButton.addEventListener("click", () => {
    state.checkpointSelection = null;
    state.checkpointResult = null;
    renderCheckpoint(getScenario());
    const firstOption = elements.checkpointOptions.querySelector('input[name="checkpointAnswer"]');
    if (firstOption) firstOption.focus();
  });

  elements.reviewPhaseButton.addEventListener("click", () => {
    const scenario = getScenario();
    const checkpoint = getLearningConfig(scenario).checkpoint;
    const reviewIndex = isCheckpointValid(checkpoint) && Number.isInteger(checkpoint.reviewPhaseIndex) ? checkpoint.reviewPhaseIndex : 2;
    setPhase(reviewIndex, { recordCompletion: false });
    document.querySelector(".primary-grid").scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  });

  window.addEventListener("keydown", (event) => {
    const target = event.target;
    // 입력 필드(체크포인트 라디오·텍스트 등)에서는 방향키 기본 동작을 방해하지 않음.
    // 버튼·링크에 포커스가 있어도 방향키로 단계 이동이 되도록 허용한다.
    const typingField = target.closest && target.closest("input, select, textarea, [contenteditable='true']");
    if (typingField) return;
    if (event.key === "ArrowRight") {
      setPhase(state.phaseIndex + 1);
    } else if (event.key === "ArrowLeft") {
      setPhase(state.phaseIndex - 1, { recordCompletion: false });
    } else if (event.key.toLowerCase() === "r") {
      setPhase(0, { recordCompletion: false });
    }
  });

  window.addEventListener("resize", () => {
    clearTimeout(state.resizeTimer);
    state.resizeTimer = window.setTimeout(() => {
      drawTopologyConnections(getPhase());
      drawTrafficChart(getScenario(), getPhase());
    }, 120);
  });

  render({ recordCompletion: false });

  /* =====================================================================
   * 실습(라이브) 모드 — bridge.py 의 /api/state 를 폴링해 실제 수집 데이터를 표시.
   * 학습 모드(시나리오 재생)와 완전히 분리되어 있으며, 데이터가 없어도
   * 오류 없이 "대기 상태" 로만 표시된다.
   * ===================================================================== */
  let practiceSession = null;
  let practiceEnabled = false;
  let practiceBusy = false;
  let lastLiveDetections = null;
  const evilPractice = window.WFSATEvilPractice;
  const arpPractice = window.WFSATArpPractice;
  const beaconPractice = window.WFSATBeaconPractice;
  const karmaPractice = window.WFSATKarmaPractice;
  const wpsPractice = window.WFSATWpsPractice;

  (function initLiveMode() {
    const LIVE_ENDPOINT = "/api/state";
    const POLL_MS = 3000;

    const live = {
      learnView: $("learnView"),
      liveView: $("liveView"),
      learnButton: $("modeLearnButton"),
      liveButton: $("modeLiveButton"),
      connBadge: $("liveConnBadge"),
      statusBadge: $("liveStatusBadge"),
      statusEmpty: $("liveStatusEmpty"),
      statusGrid: $("liveStatusGrid"),
      iface: $("liveInterface"),
      dos: $("liveDos"),
      elapsed: $("liveElapsed"),
      statusErrors: $("liveStatusErrors"),
      eventsEmpty: $("liveEventsEmpty"),
      eventList: $("liveEventList"),
      eventsCount: $("liveEventsCount"),
      detectEmpty: $("liveDetectEmpty"),
      detectWrap: $("liveDetectWrap"),
      detectBody: $("liveDetectBody"),
      detectMeta: $("liveDetectMeta"),
      updated: $("liveUpdated")
    };

    // 필수 요소가 없으면(구버전 HTML 등) 조용히 비활성화
    if (!live.liveView || !live.liveButton || !live.learnButton) return;

    let pollTimer = null;
    let pollController = null;

    function escapeHtml(value) {
      return String(value == null ? "" : value)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }

    function formatElapsed(sec) {
      const n = Number(sec);
      if (!Number.isFinite(n) || n < 0) return "—";
      const m = Math.floor(n / 60);
      const s = n % 60;
      return m > 0 ? `${m}분 ${s}초` : `${s}초`;
    }

    const EVENT_META = {
      attack_start: { label: "공격 시작", tone: "warning" },
      client_connected: { label: "클라이언트 접속", tone: "warning" },
      credential_captured: { label: "자격증명 탈취", tone: "attack" },
      attack_stop: { label: "공격 종료", tone: "neutral" }
    };

    function eventDetail(ev) {
      const d = ev && ev.data ? ev.data : {};
      switch (ev && ev.type) {
        case "packet_observation": {
          if (!d.ref) return escapeHtml(d.text);
          const attr = state.scenarioId === "arp-spoofing" ? "data-arp-packet-ref" : "data-packet-ref";
          return `${escapeHtml(d.text)} · <button type="button" class="exec-chip" ${attr}="${escapeHtml(d.ref)}">${escapeHtml(d.ref)}</button>`;
        }
        case "attack_start":
          return `대상 ${escapeHtml(d.essid || "?")} · CH ${escapeHtml(d.channel)} · ${escapeHtml(d.dos_method || "-")}`;
        case "client_connected":
          return `IP ${escapeHtml(d.ip || "?")} · MAC ${escapeHtml(d.mac || "?")}`;
        case "credential_captured":
          return `${escapeHtml(d.credential_type || "cred")}: ${escapeHtml(d.value || "")}`;
        case "attack_stop":
          return `경과 ${escapeHtml(d.elapsed_seconds)}s · 클라이언트 ${escapeHtml(d.connected_clients)} · 자격증명 ${escapeHtml(d.credentials_captured)}`;
        default:
          return "";
      }
    }

    const DETECT_TONE = { "정상": "normal", "관측": "normal", "격리됨 (방어)": "normal", "의심 후보": "warning", "의심": "warning", "비인가 의심": "warning", "공격중": "attack" };

    function setConn(stateName, text) {
      live.connBadge.dataset.state = stateName;
      live.connBadge.textContent = text;
    }

    function renderStatus(summary, session) {
      const errors = [...(session?.errors || []), ...(session?.warnings || [])];
      live.statusErrors.hidden = !errors.length;
      live.statusErrors.textContent = errors.length ? `오류·주의: ${errors.join(" / ")}` : "";
      // summary 가 null(공격 전) 이면 대기 상태만 표시
      if (!summary) {
        live.statusEmpty.hidden = false;
        live.statusGrid.hidden = true;
        live.statusBadge.dataset.state = "idle";
        live.statusBadge.textContent = "대기 중";
        return;
      }
      live.statusEmpty.hidden = true;
      live.statusGrid.hidden = false;
      const running = summary.status === "running";
      live.statusBadge.dataset.state = running ? "running" : "stopped";
      live.statusBadge.textContent = ({running: "공격 진행 중", starting: "공격 준비 중", idle: "공격 시작 전", stopped: "공격 중지", stopping: "세션 정리 중", failed: "세션 오류", finished: "세션 종료"})[summary.status] || "종료됨";
      live.iface.textContent = summary.interface || "—";
      live.dos.textContent = summary.dos_method || "—";
      live.elapsed.textContent = formatElapsed(summary.elapsed_seconds);
    }

    function renderEvents(events) {
      const list = Array.isArray(events) ? events : [];
      live.eventsCount.textContent = `${list.length}건`;
      if (!list.length) {
        live.eventsEmpty.hidden = false;
        live.eventList.hidden = true;
        live.eventList.innerHTML = "";
        return;
      }
      live.eventsEmpty.hidden = true;
      live.eventList.hidden = false;
      // 최신이 위로 오도록 역순 표시
      live.eventList.innerHTML = list.slice().reverse().map((ev) => {
        const text = String(ev?.data?.text || "");
        const isDefenseEv = ev?.type === "packet_observation" && /(방어|PMF|WPA3|로밍 차단)/.test(text);
        const isDisconnectEv = ev?.type === "packet_observation" && /(Deauthentication|Disassociation)/.test(text);
        const meta = ev?.type === "packet_observation"
          ? { label: isDefenseEv ? "방어 관측" : "패킷 관측", tone: isDefenseEv ? "defense" : isDisconnectEv ? "warning" : "neutral" }
          : EVENT_META[ev && ev.type] || { label: (ev && ev.type) || "event", tone: "neutral" };
        const rawTs = (ev && ev.timestamp ? String(ev.timestamp).replace("T", " ").replace("Z", "") : "");
        const shortTs = rawTs.replace(/\.\d+/, "").replace(/\+00:00$/, " UTC");
        return `<li class="live-event tone-${meta.tone}">
          <div class="live-event-meta">
            <span class="live-event-type">${escapeHtml(meta.label)}</span>
            <span class="live-event-time" title="${escapeHtml(rawTs)}">${escapeHtml(shortTs)}</span>
          </div>
          <div class="live-event-detail">${eventDetail(ev)}</div>
        </li>`;
      }).join("");
    }

    function renderDetections(detections) {
      const isBeaconFlood = state.scenarioId === "beacon-flood";
      const rows = detections && Array.isArray(detections.ap_table) ? detections.ap_table : [];
      const findings = detections && Array.isArray(detections.findings) ? detections.findings : [];
      $("liveDetectSource").textContent = detections?.source === "practice" ? "데이터 출처 · 현재 실습 세션의 radio PCAP. 동일 SSID의 다른 AP는 의심 후보이며 공격 확정 판정은 아닙니다." : "데이터 출처 · 센서 PCAP. 이 시나리오에 저장된 분석 결과의 AP 목록과 탐지 신호입니다.";
      if (!rows.length) {
        live.detectEmpty.hidden = false;
        live.detectWrap.hidden = true;
        live.detectBody.innerHTML = "";
        live.detectMeta.textContent = "—";
        return;
      }
      live.detectEmpty.hidden = true;
      live.detectWrap.hidden = false;
      live.detectMeta.textContent = isBeaconFlood ? `AP ${rows.length}` : `AP ${rows.length} · 탐지 ${findings.length}`;
      live.detectBody.innerHTML = rows.map((ap) => {
        const sig = ap.signals || {};
        const status = (isBeaconFlood && sig.S4_beacon_flood && !ap.quarantined && ap.status !== "격리됨 (방어)")
          ? "S4 패턴 관측"
          : ap.status;
        const tone = status === "S4 패턴 관측" ? "warning" : DETECT_TONE[status] || "normal";
        const flags = [
          sig.S1_zero_width ? "S1" : null,
          sig.S2_twin_bssid ? "S2" : null,
          sig.S3_downgrade ? "S3" : null,
          sig.S4_beacon_flood ? (isBeaconFlood ? "S4" : "BF") : null,
          sig.S5_karma ? "S5" : null,
          sig.S6_wps ? "S6" : null
        ].filter(Boolean).join(" ") || "—";
        const score = (typeof ap.score === "number") ? ap.score.toFixed(2) : (ap.score || "—");
        return `<tr class="detect-tone-${tone}">
          <td><span class="detect-verdict detect-tone-${tone}">${escapeHtml(status || "?")}</span></td>
          <td>${escapeHtml(ap.ssid || "&lt;hidden&gt;")}</td>
          <td class="mono">${escapeHtml(ap.bssid || "—")}</td>
          <td>${escapeHtml(ap.channel != null ? ap.channel : "—")}</td>
          <td>${escapeHtml(ap.enc || "—")}</td>
          <td>${escapeHtml(score)}</td>
          <td class="mono">${escapeHtml(flags)}</td>
        </tr>`;
      }).join("");
    }

    const associationFrameLabels = {
      association_request: "연결 요청",
      association_response: "연결 응답",
      reassociation_request: "재연결 요청",
      reassociation_response: "재연결 응답"
    };

    function renderEvilPractice() {
      const evilSession = state.scenarioId === "arp-spoofing" ? null : practiceSession;
      evilPractice.render(document, evilSession, practiceEnabled, practiceBusy);
      arpPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      beaconPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      karmaPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      wpsPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
    }
    let previousAssociationTimeline = "";

    function renderAssociationTimeline(timeline) {
      const signature = JSON.stringify(timeline ?? null);
      if (signature === previousAssociationTimeline) return;

      const frames = Array.isArray(timeline?.frames) ? timeline.frames : [];
      $("liveAssociationEmpty").hidden = frames.length > 0;
      $("liveAssociationWrap").hidden = frames.length === 0;
      const omitted = $("liveAssociationOmitted");
      omitted.hidden = !(timeline?.omitted > 0);
      omitted.textContent = omitted.hidden ? "" : `표시 범위 밖 연결 프레임 ${timeline.omitted}개`;
      $("liveAssociationFrames").innerHTML = frames.map((frame) => {
        const timestamp = new Date(frame.timestamp_ms);
        const time = Number.isFinite(frame.timestamp_ms) && Number.isFinite(timestamp.getTime()) ? timestamp.toISOString() : "—";
        return `<tr>
          <td>${escapeHtml(time)}</td>
          <td>${escapeHtml(associationFrameLabels[frame.event] ?? "—")}</td>
          <td class="mono">${escapeHtml(frame.client ?? "—")}${frame.ref ? ` · <button type="button" class="exec-chip" data-packet-ref="${escapeHtml(frame.ref)}">${escapeHtml(frame.ref)}</button>` : ""}</td>
          <td class="mono">${escapeHtml(frame.bssid ?? "—")}</td>
          <td>${escapeHtml(frame.status ?? "—")}</td>
        </tr>`;
      }).join("");
      previousAssociationTimeline = signature;
    }

    const beaconTimeline = $("beaconTimeline");
    const beaconBars = $("beaconBars");
    let previousBeaconTimeline = "";

    function renderBeaconAnalysis(detections, session) {
      const hasReport = !!detections && Object.hasOwn(detections, "beacon_timeline") && detections.beacon_timeline != null;
      const source = detections?.capture_source;
      const findings = Array.isArray(detections?.findings) ? detections.findings : [];
      const beaconFindings = findings.filter((finding) => finding?.type === "Beacon Flood");
      const patternCount = beaconFindings.length;
      const metrics = detections?.beacon_timeline?.metrics;

      $("beaconPatternStatus").textContent = !hasReport ? "분석 결과 없음"
        : patternCount ? `패턴 관측 · ${patternCount}개 그룹` : "패턴 미관측";
      let captureLabel = "분석 결과 없음";
      if (hasReport) {
        const filename = typeof source?.filename === "string" && source.filename ? source.filename : "파일명 미확인";
        const sessionId = source?.session_id;
        let sessionLabel = "세션 출처 미확인";
        if (sessionId && sessionId === session?.id) sessionLabel = "현재 표시 중인 세션";
        else if (sessionId) sessionLabel = `${session?.id ? "다른 세션" : "저장된 세션"} ${sessionId}`;
        captureLabel = `저장된 센서 PCAP · ${filename} · ${sessionLabel}`;
      }
      $("beaconCaptureSource").textContent = captureLabel;
      if ($("beaconPeakMetrics")) {
        $("beaconPeakMetrics").textContent = metrics
          ? `최대 ${metrics.peak_pps ?? 0} 개/초 (평균 ${metrics.avg_pps ?? 0}) · 신규 BSSID 최대 ${metrics.peak_new_bssids ?? 0}개/초`
          : "분석 결과 없음";
      }
      if ($("beaconIeRatio")) {
        $("beaconIeRatio").textContent = metrics && metrics.unique_bssids > 0
          ? `${Math.round((metrics.ie_dominant_ratio ?? 0) * 100)}% (${metrics.ie_dominant_count ?? 0} / ${metrics.unique_bssids} BSSID)`
          : "분석 결과 없음";
      }
      renderBeaconGuide(detections, session, hasReport, patternCount, metrics);
      renderBeaconTimeline(detections?.beacon_timeline, hasReport);
    }

    function renderBeaconGuide(detections, session, hasReport, patternCount, metrics) {
      if (!$("beaconGuideTitle")) return;
      const bfSession = session?.scenario === "beacon-flood" ? session : null;
      const active = !!bfSession?.active;
      const stopping = bfSession?.status === "stopping";
      const attackRunning = active && ["starting", "running"].includes(bfSession?.attack_status);
      const attackStopped = active && bfSession?.attack_status === "stopped";
      const finished = bfSession?.status === "finished";
      const hasErrors = !!(bfSession?.errors?.length);
      const radioCount = bfSession?.capture?.radio?.count || 0;
      const binCount = Array.isArray(detections?.beacon_timeline?.bins) ? detections.beacon_timeline.bins.length : 0;
      const ev = bfSession?.evidence?.kind === "beacon-flood" ? bfSession.evidence : null;
      const baseline = ev?.baseline || null;
      const def = ev?.defense || {};
      const anyDefense = !!(def.allowlist_enabled || def.ratelimit_enabled || def.channel_hop_enabled);
      const defenseVerified = !!(def.wips_mitigated || def.channel_hop_verified || (def.allowlist_enabled && (def.suppressed_beacons || 0) > 0));

      let guide = {
        title: "Beacon Flood 실습 세션 시작 (정상 AP · 센서 캡처)",
        command: "session start",
        description: "유휴 무선 어댑터 2개(없으면 mac80211_hwsim 가상 랩: 정상 AP + 가상 단말 + 센서)를 배정해 정상 기준선과 인가 BSSID/OUI 화이트리스트를 확보합니다.",
        condition: hasReport ? "이전 PCAP 분석 결과가 표시 중입니다. 새 실습을 시작해 실시간 탐지·방어를 검증할 수 있습니다." : "아래 콘솔에 session start (또는 beacon)을 입력하거나 상단 '1. 세션 시작' 버튼을 누르세요.",
        observe: "정상 AP Beacon 수신과 기준 PPS, 가상 단말 RTT 및 인가 BSSID/OUI 화이트리스트 등록을 확인하세요."
      };

      if (active) {
        const isCli = bfSession.source === "cli";
        if (stopping) {
          guide = {
            title: "세션 종료 · 최종 PCAP 자동 분석 중",
            command: "",
            description: "송출과 캡처 프로세스를 종료하고, radio.pcapng 자동 분석과 어댑터 복원을 진행하고 있습니다.",
            condition: "정리가 끝날 때까지 잠시 기다리세요.",
            observe: "종료 직후 Beacon Flood 패킷 분석 패널의 1초 막대 그래프와 S4 패턴·IE 일치율이 자동 갱신됩니다."
          };
        } else if (hasErrors) {
          guide = {
            title: "세션 오류 확인 및 전체 종료",
            command: isCli ? "" : "session stop",
            description: isCli ? "가상 랩을 실행한 터미널에서 Ctrl+C로 종료하고 상단 오류 메시지를 확인하세요." : "상단 오류 메시지를 확인한 뒤 세션을 종료해 배정 장치를 안전하게 복원하세요.",
            condition: bfSession.errors[bfSession.errors.length - 1] || "오류가 발생했습니다.",
            observe: "장치 복원 상태와 보존된 로그 파일을 확인하세요."
          };
        } else if (!baseline) {
          guide = {
            title: "정상 Beacon 기준선 및 인가 AP 화이트리스트 확보 중",
            command: "",
            description: "센서(radio)가 정상 AP의 Beacon을 수신해 기준 PPS와 인가 BSSID/OUI를 자동 등록하고 있습니다.",
            condition: radioCount > 0 ? `센서 캡처 수신 중 · 누적 ${radioCount}프레임` : "센서 캡처 패킷 수신 대기 중…",
            observe: "잠시 후 기준선이 확보되면 Beacon Flood 공격과 방어 단계로 넘어갑니다."
          };
        } else if (isCli) {
          guide = attackRunning
            ? {
                title: "Kali CLI Beacon Flood 진행 중 — 방어 옵션 비교 또는 중지",
                command: "sudo python3 -m practice.beacon_lab --defend-allowlist --defend-ratelimit",
                description: "실시간 S4 경보와 가상 단말 영향(RTT·스캔 오염)을 확인하세요. 공격 터미널에서 Ctrl+C를 누르면 송출만 중지되며, 첫 번째 터미널을 방어 옵션과 함께 실행해 효과를 비교할 수 있습니다.",
                condition: `CLI 가상 랩 연동 중 · 센서 누적 ${radioCount}프레임`,
                observe: "초당 Beacon 수(PPS), 비인가 OUI/LAA, 단말 스캔 목록 가짜 AP 수를 확인하세요."
              }
            : {
                title: "Kali CLI 가상 랩 연동됨 — Beacon Flood 송출 실행",
                command: "sudo python3 -m practice.beacon_lab --attack",
                description: "정상 AP 기준선과 인가 BSSID 화이트리스트가 확보되었습니다. 다른 터미널에서 위 명령을 실행해 가짜 SSID 송출을 시작하세요.",
                condition: `CLI 가상 랩 연동 중 · 기준선 확보 완료 (${radioCount}프레임)`,
                observe: "실행 직후 실시간 PPS 급증, S4 경보, 단말 Wi-Fi 스캔 목록 오염을 확인하세요."
              };
        } else if (!attackRunning && !attackStopped && !ev?.attack_at) {
          guide = {
            title: "Beacon Flood 공격 실행 (실시간 S4 · 단말 영향 관측)",
            command: "session attack",
            description: "정상 기준선 확보가 완료되었습니다. session attack (또는 beacon)으로 가짜 SSID 대량 송출을 시작해 실시간 WIDS 경보와 단말 영향을 확인하세요.",
            condition: `기준선 확보 완료 · 센서 누적 ${radioCount}프레임`,
            observe: "실시간 PPS 급증, 1초 내 신규 BSSID 집중, 비인가 OUI/LAA, 가상 단말 스캔 목록 오염을 확인하세요."
          };
        } else if (attackRunning && !anyDefense) {
          guide = {
            title: "실시간 방어 적용 · 허용 목록 / WIPS Rate-Limit / RRM 채널 전환",
            command: "session defend-ratelimit",
            description: "공격 송출 중입니다! session defend-allowlist(허용 목록·단말 고정), session defend-ratelimit(WIPS 자동 억제), session defend-channel(CH 11 대피)을 적용해 방어 효과를 검증하세요.",
            condition: `송출 진행 중 · 센서 누적 ${radioCount}프레임 · 실시간 S4 ${patternCount}건`,
            observe: "차단·격리된 가짜 Beacon 수, WIPS 자동 억제 동작, CH 11 대피 후 단말 RTT/스캔 복구를 확인하세요."
          };
        } else if (attackRunning) {
          guide = {
            title: "방어 효과 관측 후 공격 중지 또는 추가 방어 비교",
            command: "session defend-channel",
            description: "적용한 방어의 패킷 근거와 정상 단말 영향 변화를 확인하세요. 다른 방어 정책을 함께 비교하거나 session stop-attack 으로 송출만 중지할 수 있습니다.",
            condition: `방어 활성 · 차단 ${def.suppressed_beacons || 0}건 · 격리 ${def.quarantined_bssid_count || 0}개`,
            observe: "공격 전 기준선·공격 중·방어 적용 후의 PPS, 비인가 OUI 격리, 정상 AP 채널과 단말 RTT를 비교하세요."
          };
        } else {
          guide = {
            title: "방어 검증 완료 · 재공격 시험 또는 세션 전체 종료",
            command: "session stop",
            description: def.wips_mitigated
              ? "WIPS Rate-Limit 자동 억제로 송출이 차단되었습니다. 방어 상태에서 session attack으로 재검증하거나 session stop으로 장치를 복원하세요."
              : "송출이 중지되었습니다. 전체 구간 타임라인과 방어 결과를 확인한 뒤 session stop으로 장치를 복원하세요.",
            condition: defenseVerified ? "방어 효과 패킷 검증 완료" : "송출 중지됨 · 센서 캡처 유지 중",
            observe: "종료 시 radio.pcapng 최종 오프라인 분석(S4/S4-burst)이 자동으로 갱신됩니다."
          };
        }
      } else if (bfSession && bfSession.cleanup_complete === false) {
        guide = {
          title: "이전 세션의 정리 결과 확인",
          command: "session reset",
          description: "이전 세션의 장치 정리가 완료되지 않아 새 세션을 시작할 수 없습니다. '초기화' 버튼을 누르거나 session reset을 실행해 잔여 프로세스와 잠금을 정리하세요.",
          condition: "하단 세션 오류와 어댑터 상태를 먼저 확인하세요.",
          observe: "배정되었던 무선 인터페이스의 모드와 연결 상태를 확인하세요."
        };
      } else if (finished) {
        guide = {
          title: "실습 완료 · 최종 타임라인과 방어 결과 검토",
          command: "detect",
          description: "세션이 종료되고 어댑터가 복원되었습니다. 필요하면 detect로 최신 PCAP을 다시 분석하거나 새 세션을 시작할 수 있습니다.",
          condition: hasReport ? `최종 분석 완료 · ${binCount}초 구간 집계` : "보존된 radio.pcapng를 detect로 분석할 수 있습니다.",
          observe: "공격 구간과 방어/복구 구간의 PPS, 신규 BSSID 수, IE 지문 일치율 차이를 비교하세요."
        };
      }

      $("beaconGuideTitle").textContent = guide.title;
      $("beaconGuideDescription").textContent = guide.description;
      const cmdEl = $("beaconGuideCommand");
      if (cmdEl) {
        cmdEl.textContent = guide.command || "";
        cmdEl.hidden = !guide.command;
      }
      if ($("beaconGuideCondition")) $("beaconGuideCondition").textContent = guide.condition || "";
      if ($("beaconGuideObserve")) $("beaconGuideObserve").textContent = guide.observe || "";

      const setStep = (id, text) => { if ($(id)) $(id).textContent = text; };
      setStep("beaconStepSession", active ? (attackRunning ? `송출 중 (${radioCount}프레임)` : baseline ? "기준선 확보 · 캡처 유지" : "기준선 확보 중") : finished ? "종료됨" : "대기 중");
      setStep("beaconStepAnalyze", hasReport ? `완료 (${binCount}초 구간)` : "미분석");
      setStep("beaconStepPattern", !hasReport ? "대기 중"
        : patternCount > 0
          ? `S4 관측 (${patternCount}그룹 · 최대 ${metrics?.peak_pps ?? 0} PPS)`
          : `미관측 (최대 ${metrics?.peak_pps ?? 0} PPS)`);
      setStep("beaconStepCleanup", finished ? (bfSession?.cleanup_complete ? "복원 완료" : "확인 필요") : defenseVerified ? "방어 검증 완료" : attackStopped ? "송출 중지됨" : "대기 중");
    }

    function renderBeaconTimeline(timeline, hasReport) {
      if (!beaconTimeline) return;
      const hasTimeline = Array.isArray(timeline?.bins);
      const bins = hasTimeline ? timeline.bins : [];
      const empty = $("beaconEmpty");
      if (!bins.length) {
        empty.textContent = !hasReport ? "저장된 PCAP 분석 결과가 없습니다."
          : hasTimeline ? "분석한 캡처에 집계된 Beacon이 없습니다." : "저장된 분석 결과에 Beacon 타임라인이 없습니다.";
      }
      const signature = JSON.stringify(timeline ?? null);
      if (signature === previousBeaconTimeline) return;
      previousBeaconTimeline = signature;
      beaconTimeline.hidden = !bins.length;
      empty.hidden = !!bins.length;
      if (!bins.length) return;

      const peak = Math.max(...bins.map(({ count }) => count), 1);
      const outside = $("beaconOutside");
      outside.hidden = !timeline.outside_window;
      outside.textContent = `표시 범위 밖 Beacon ${timeline.outside_window}개`;
      beaconBars.innerHTML = bins.map(({ count, new_bssids, suppressed_count }, index) => {
        const newPart = typeof new_bssids === "number" ? ` · 신규 BSSID ${new_bssids}개` : "";
        const supPart = suppressed_count > 0 ? ` · 방어 차단 ${suppressed_count}건` : "";
        const label = `${index}–${index + 1}초 · Beacon ${count}개${newPart}${supPart}`;
        return `<button type="button" aria-pressed="false" aria-label="${escapeHtml(label)}" title="${escapeHtml(label)}">
          <span style="height: ${count / peak * 100}%"></span></button>`;
      }).join("");

      function selectBin(index) {
        const { count, new_bssids, suppressed_count, frames } = bins[index];
        const start = new Date(timeline.start_ms + index * 1000).toISOString();
        for (const [i, button] of Array.from(beaconBars.children).entries()) {
          button.setAttribute("aria-pressed", String(i === index));
        }
        const newPart = typeof new_bssids === "number" ? ` · 신규 BSSID ${new_bssids}개` : "";
        const supPart = suppressed_count > 0 ? ` · 방어 차단 ${suppressed_count}건` : "";
        const shown = count > frames.length ? ` · 처음 ${frames.length}개 표시` : "";
        $("beaconRange").textContent = `${index}–${index + 1}초 (${start}) · Beacon ${count}개${newPart}${supPart}${shown}`;
        $("beaconFrames").innerHTML = frames.map((frame) => `<tr>
          <td>${escapeHtml(new Date(frame.timestamp_ms).toISOString())}</td>
          <td>${escapeHtml(frame.ssid || "숨김")}</td>
          <td class="mono">${escapeHtml(frame.source ?? "—")}</td>
          <td class="mono">${escapeHtml(frame.bssid)}</td>
          <td>${escapeHtml(frame.channel ?? "—")}</td>
        </tr>`).join("") || '<tr><td colspan="5">이 구간에 캡처된 Beacon이 없습니다.</td></tr>';
      }

      for (const [index, button] of Array.from(beaconBars.children).entries()) {
        button.addEventListener("click", () => selectBin(index));
      }
      selectBin(0);
    }

    function renderLive(data) {
      window.__wfsatLive = data; // Console help shares the selected scenario's data.
      const rawPractice = data?.practice || null;
      const foreignSession = !!(rawPractice && rawPractice.scenario && rawPractice.scenario !== state.scenarioId);
      practiceSession = foreignSession ? null : rawPractice;
      lastLiveDetections = foreignSession ? null : (data?.detections || null);
      const sessionCards = !foreignSession && data?.detections?.source === "practice";
      $("liveEventsHeading").textContent = sessionCards ? "현재 세션 패킷 이벤트" : "실습 호스트 이벤트";
      $("liveElapsedLabel").textContent = sessionCards ? "세션 경과 시간" : "경과 시간";
      renderEvilPractice();
      document.dispatchEvent(new Event("wfsat:practicestate"));
      renderStatus(!foreignSession && data && data.summary ? data.summary : null, practiceSession);
      renderEvents(foreignSession ? [] : (data ? data.events : []));
      renderDetections(foreignSession ? null : (data ? data.detections : null));
      renderAssociationTimeline(foreignSession ? null : data?.detections?.association_timeline);
      if (state.scenarioId === "beacon-flood") renderBeaconAnalysis(foreignSession ? null : data?.detections, practiceSession);
      live.updated.textContent = data ? new Date().toLocaleTimeString() : "—";
    }

    function showLiveDisconnected(message) {
      setConn("error", message);
      // 연결이 끊겨도 마지막으로 그려진 값은 유지(화면이 비워지지 않도록)
    }

    async function pollLive(scenario, signal) {
      // 1) 통신 단계: 여기서 실패해야만 "연결 실패" 로 표시한다.
      let data;
      try {
        const res = await fetch(`${LIVE_ENDPOINT}?scenario=${encodeURIComponent(scenario)}`, { cache: "no-store", signal });
        if (signal.aborted) return;
        if (!res.ok) { showLiveDisconnected(`서버 응답 오류 (${res.status})`); return; }
        data = await res.json();
      } catch (err) {
        if (!signal.aborted) showLiveDisconnected("브리지 서버에 연결할 수 없습니다");
        return;
      }
      if (signal.aborted) return;
      if (data?.scenario !== scenario) {
        showLiveDisconnected("시나리오별 실습 데이터를 확인할 수 없습니다");
        return;
      }
      // 2) 렌더 단계: 연결은 성공했으므로 렌더 오류를 연결 실패로 표시하지 않는다.
      setConn("ok", "연결됨");
      try {
        renderLive(data);
      } catch (err) {
        console.error("renderLive 실패:", err);
      }
    }

    function startLivePolling() {
      stopLivePolling();
      setConn("connecting", "연결 확인 중…");
      pollController = new AbortController();
      const { signal } = pollController;
      const scenario = state.scenarioId;
      const poll = () => pollLive(scenario, signal);
      poll();
      pollTimer = window.setInterval(poll, POLL_MS);
    }

    function stopLivePolling() {
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      pollController?.abort();
      pollController = null;
    }

    function setMode(mode) {
      const liveOn = mode === "live";
      live.learnView.hidden = liveOn;
      live.liveView.hidden = !liveOn;
      live.learnButton.classList.toggle("active", !liveOn);
      live.liveButton.classList.toggle("active", liveOn);
      live.learnButton.setAttribute("aria-pressed", String(!liveOn));
      live.liveButton.setAttribute("aria-pressed", String(liveOn));
      if (liveOn) startLivePolling();
      else stopLivePolling();
    }

    live.learnButton.addEventListener("click", () => setMode("learn"));
    live.liveButton.addEventListener("click", () => setMode("live"));

    document.addEventListener("wfsat:scenariochange", () => {
      stopLivePolling();
      renderLive(null);
      if (!live.liveView.hidden && !document.hidden) startLivePolling();
    });

    document.addEventListener("wfsat:forcepoll", () => {
      if (!live.liveView.hidden && !document.hidden) startLivePolling();
    });

    // 탭이 백그라운드일 때는 폴링을 멈춰 불필요한 요청을 줄임
    document.addEventListener("visibilitychange", () => {
      if (live.liveView.hidden) return; // 실습 모드가 아닐 때는 무시
      if (document.hidden) stopLivePolling();
      else startLivePolling();
    });
  })();

  // ── 사이드바(공격 라이브러리) 접기/펼치기 ───────────────────
  (function () {
    const shell = document.querySelector(".app-shell");
    const toggleBtn = $("sidebarToggle");
    const expandBtn = $("sidebarExpand");
    if (!shell || !toggleBtn || !expandBtn) return;

    const STORAGE_KEY = "wfsat.sidebarCollapsed";

    function apply(collapsed) {
      shell.classList.toggle("sidebar-collapsed", collapsed);
      toggleBtn.setAttribute("aria-expanded", String(!collapsed));
      toggleBtn.setAttribute("aria-label", collapsed ? "공격 라이브러리 펼치기" : "공격 라이브러리 접기");
      toggleBtn.title = collapsed ? "펼치기" : "접기";
      expandBtn.setAttribute("aria-expanded", String(!collapsed));
      try { localStorage.setItem(STORAGE_KEY, collapsed ? "1" : "0"); } catch (e) {}
    }

    function isCollapsed() { return shell.classList.contains("sidebar-collapsed"); }

    // 레일에서도 토글 버튼이 보이므로 양방향 토글(접기 ↔ 펼치기)로 동작시킨다.
    toggleBtn.addEventListener("click", () => {
      apply(!isCollapsed());
      if (expandBtn.getClientRects().length) expandBtn.focus();
    });
    // 모바일 접힘 상태에서 사이드바가 숨겨졌을 때 다시 펼치는 플로팅 버튼.
    expandBtn.addEventListener("click", () => {
      apply(false);
      toggleBtn.focus();
    });

    // 저장된 상태 복원
    try {
      if (localStorage.getItem(STORAGE_KEY) === "1") apply(true);
    } catch (e) {}
  })();

  // ── 실습 탭: 서버 명령 콘솔(화이트리스트) ───────────────────
  (function () {
    const EXEC_ENDPOINT = "/api/exec";
    const COMMANDS_ENDPOINT = "/api/exec/commands";
    const LOG_ENDPOINT = "/api/exec/log";
    const badge = $("execStatusBadge");
    const chips = $("execChips");
    const logEl = $("execLog");
    const form = $("execForm");
    const input = $("execInput");
    const sendBtn = $("execSend");
    const normalApActionStatus = $("evilApActionStatus");
    if (!form || !input || !logEl) return; // 콘솔 마크업이 없으면 아무것도 안 함

    let running = false;
    let commandInfo = null; // /api/exec/commands 응답 보관 (help 목록에 사용)
    const HELP_WORDS = new Set(["help", "?", "h", "도움말", "도움", "명령", "명령어"]);

    // 단계별 진행 추적: 사용자가 실제로 실행한 단계 명령을 기억(신호가 없는 단계용).
    const STEP_KEYS = [
      "bash evil_twin/lab_victim_ap.sh", "bash evil_twin/et_scan.sh",
      "bash evil_twin/et_sniffing_attack.sh", "python3 detector/et_detector.py",
      "bash beacon_flood/et_beacon_flood.sh", "bash beacon_flood/et_capture.sh",
      "bash karma/et_karma_attack.sh", "bash wps/et_wps_attack.sh",
      "session start", "session attack", "session probe-test", "session defend-autojoin", "session defend-macrand",
      "session pin-test", "session lock-wps",
      "session defend-pmf", "session defend-wpa3", "session block-open",
      "session defend-allowlist", "session defend-ratelimit", "session defend-channel",
      "session defend-static", "session defend-dai",
      "session stop-attack", "session stop"
    ];
    const ranStepsByScenario = new Map();

    function markRan(cmd, scenario) {
      let core = (cmd || "").trim();
      while (core.toLowerCase().startsWith("sudo ")) core = core.slice(5).trimStart();
      // 별칭이면 실제 명령으로 바꿔 STEP_KEYS(실제 prefix)와 비교
      const first = core.split(/\s+/)[0];
      const c = findCmd(first);
      const resolved = c ? (c.prefix + core.slice(first.length)) : core;
      const step = STEP_KEYS.find((key) => resolved === key || resolved.startsWith(key + " "));
      if (!step) return;
      const ranSteps = ranStepsByScenario.get(scenario) || new Set();
      ranSteps.add(step);
      ranStepsByScenario.set(scenario, ranSteps);
    }

    function setBadge(startState, text) {
      if (!badge) return;
      badge.dataset.state = startState;
      badge.textContent = text;
    }

    const emptyLog = logEl.querySelector(".exec-log-empty");
    const logDetails = $("execLogDetails");

    function revealConsoleLog() {
      if (!logDetails) return;
      logDetails.open = true;
      logDetails.querySelector("summary").focus();
    }

    $("execLogOpen")?.addEventListener("click", revealConsoleLog);
    logDetails?.addEventListener("toggle", () => {
      if (logDetails.open) logEl.scrollTop = logEl.scrollHeight;
    });

    function updateConsoleVisibility() {
      let hasEntries = false;
      for (const entry of logEl.querySelectorAll("[data-console-scenario]")) {
        entry.hidden = entry.dataset.consoleScenario !== state.scenarioId;
        if (!entry.hidden) hasEntries = true;
      }
      if (emptyLog) emptyLog.hidden = hasEntries;
      logEl.scrollTop = logEl.scrollHeight;
    }

    function appendConsoleRecord(entry, scenario = state.scenarioId) {
      entry.dataset.consoleScenario = scenario;
      logEl.appendChild(entry);
      updateConsoleVisibility();
    }

    document.addEventListener("wfsat:scenariochange", () => {
      if (logDetails) logDetails.open = false;
      updateConsoleVisibility();
    });

    function appendEntry(cmd, scenario) {
      const entry = document.createElement("div");
      entry.className = "exec-entry is-pending";
      const cmdEl = document.createElement("code");
      cmdEl.className = "exec-cmd";
      cmdEl.textContent = cmd;
      const meta = document.createElement("p");
      meta.className = "exec-meta";
      meta.textContent = "실행 중…";
      entry.appendChild(cmdEl);
      entry.appendChild(meta);
      appendConsoleRecord(entry, scenario);
      return { entry, meta };
    }

    function addOut(entry, meta, text, isErr) {
      const pre = document.createElement("pre");
      pre.className = isErr ? "exec-out err" : "exec-out";
      pre.textContent = text;
      entry.insertBefore(pre, meta);
    }

    function fillEntry(ref, result) {
      const entry = ref.entry;
      const meta = ref.meta;
      entry.classList.remove("is-pending");
      const ok = !!result.ok;
      entry.classList.add(ok ? "is-ok" : "is-fail");
      const out = (result.stdout || "").replace(/\s+$/, "");
      const err = (result.stderr || result.error || "").replace(/\s+$/, "");
      if (out) addOut(entry, meta, out, false);
      if (err) addOut(entry, meta, err, true);
      if (!out && !err) addOut(entry, meta, ok ? "(출력 없음)" : "(실패)", !ok);
      let label;
      if (result.background) label = "백그라운드 실행 (PID " + result.pid + ")";
      else if (result.timeout) label = "시간 초과";
      else if (result.returncode !== null && result.returncode !== undefined) label = "종료 코드 " + result.returncode;
      else label = ok ? "완료" : "실패";
      meta.textContent = label;
      logEl.scrollTop = logEl.scrollHeight;
    }

    // 백그라운드 job 의 로그를 폴링해 해당 항목에 실시간으로 이어붙인다.
    function streamJob(ref, data) {
      const pre = document.createElement("pre");
      pre.className = "exec-out exec-stream";
      ref.entry.insertBefore(pre, ref.meta);
      let offset = 0;
      async function tick() {
        try {
          const response = await fetch(LOG_ENDPOINT + "?job=" + encodeURIComponent(data.job) + "&offset=" + offset, {cache: "no-store"});
          const result = await response.json();
          if (!result.ok) { ref.meta.textContent = result.error || "작업 조회 실패"; return; }
          pre.textContent += result.text || "";
          offset = result.offset;
          ref.meta.textContent = result.running ? "실행 중 · 원본 로그" : `종료 코드 ${result.returncode ?? "미확인"}`;
          if (!result.running) return;
        } catch (_) { ref.meta.textContent = "로그 연결 끊김 · 재시도 중"; }
        window.setTimeout(tick, 1000);
      }
      tick();
    }

    function updateNormalApControls() {
      practiceBusy = running;
      const evilSession = state.scenarioId === "arp-spoofing" ? null : practiceSession;
      evilPractice.render(document, evilSession, practiceEnabled, practiceBusy);
      arpPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      beaconPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      karmaPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      wpsPractice?.render(document, practiceSession, lastLiveDetections, practiceEnabled, practiceBusy);
      const arpAnalyzeBtn = $("arpAnalyzeBtn");
      if (arpAnalyzeBtn) {
        arpAnalyzeBtn.disabled = practiceBusy || !practiceEnabled || !!commandInfo?.report_only;
      }
      const beaconAnalyzeBtn = $("beaconAnalyzeBtn");
      if (beaconAnalyzeBtn) {
        beaconAnalyzeBtn.disabled = practiceBusy || !practiceEnabled || !!commandInfo?.report_only;
      }
      const karmaAnalyzeBtn = $("karmaAnalyzeBtn");
      if (karmaAnalyzeBtn) {
        karmaAnalyzeBtn.disabled = practiceBusy || !practiceEnabled || !!commandInfo?.report_only;
      }
      const wpsAnalyzeBtn = $("wpsAnalyzeBtn");
      if (wpsAnalyzeBtn) {
        wpsAnalyzeBtn.disabled = practiceBusy || !practiceEnabled || !!commandInfo?.report_only;
      }
      const resetDisabled = practiceBusy || !practiceEnabled || !!commandInfo?.report_only || practiceSession?.status === "stopping";
      for (const resetId of ["evilApReset", "evilResetBtn", "arpResetBtn", "beaconResetBtn", "karmaResetBtn", "wpsResetBtn"]) {
        const btn = $(resetId);
        if (btn) btn.disabled = resetDisabled;
      }
    }
    document.addEventListener("wfsat:practicestate", updateNormalApControls);
    $("arpAnalyzeBtn")?.addEventListener("click", () => {
      if ($("arpAnalyzeBtn").disabled) return;
      runCommand("detect");
    });
    $("beaconAnalyzeBtn")?.addEventListener("click", () => {
      if ($("beaconAnalyzeBtn").disabled) return;
      runCommand("detect");
    });
    $("karmaAnalyzeBtn")?.addEventListener("click", () => {
      if ($("karmaAnalyzeBtn").disabled) return;
      runCommand("detect");
    });
    $("wpsAnalyzeBtn")?.addEventListener("click", () => {
      if ($("wpsAnalyzeBtn").disabled) return;
      runCommand("detect");
    });
    for (const [id, action] of [
      ["evilApReset", "reset"], ["evilResetBtn", "reset"], ["arpResetBtn", "reset"], ["beaconResetBtn", "reset"], ["karmaResetBtn", "reset"], ["wpsResetBtn", "reset"],
      ["evilStartBtn", "start"], ["evilAttackBtn", "attack"], ["evilPmfBtn", "defend-pmf"], ["evilWpa3Btn", "defend-wpa3"], ["evilBlockOpenBtn", "block-open"], ["evilStopAttackBtn", "stop-attack"], ["evilStopBtn", "stop"],
      ["arpStartBtn", "start"], ["arpAttackBtn", "attack"], ["arpStaticBtn", "defend-static"], ["arpDaiBtn", "defend-dai"], ["arpStopAttackBtn", "stop-attack"], ["arpStopBtn", "stop"],
      ["beaconStartBtn", "start"], ["beaconAttackBtn", "attack"], ["beaconAllowlistBtn", "defend-allowlist"], ["beaconRatelimitBtn", "defend-ratelimit"], ["beaconChannelBtn", "defend-channel"], ["beaconStopAttackBtn", "stop-attack"], ["beaconStopBtn", "stop"],
      ["karmaStartBtn", "start"], ["karmaAttackBtn", "attack"], ["karmaProbeTestBtn", "probe-test"], ["karmaAutojoinBtn", "defend-autojoin"], ["karmaMacRandBtn", "defend-macrand"], ["karmaStopAttackBtn", "stop-attack"], ["karmaStopBtn", "stop"],
      ["wpsStartBtn", "start"], ["wpsAttackBtn", "attack"], ["wpsPinTestBtn", "pin-test"], ["wpsLockBtn", "lock-wps"], ["wpsStopAttackBtn", "stop-attack"], ["wpsStopBtn", "stop"],
      ["practiceStart", "start"], ["practiceStop", "stop"]
    ]) {
      $(id)?.addEventListener("click", () => {
        if ($(id).disabled) return;
        if (id === "practiceStart" && state.scenarioId === "evil-twin") fillCommand(`session ${action}`);
        else runCommand(`session ${action}`);
      });
    }

    function fillCommand(command) {
      if (running || input.disabled) return;
      input.value = command;
      input.focus();
      input.setSelectionRange(command.length, command.length);
    }

    async function runCommand(cmd) {
      if (running) return;
      running = true;
      input.disabled = true;
      sendBtn.disabled = true;
      updateNormalApControls();
      const ref = appendEntry(cmd);
      try {
        const response = await fetch(EXEC_ENDPOINT, { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({command: cmd, scenario: ref.entry.dataset.consoleScenario}) });
        const data = await response.json();
        if (data.session && !data.reset) data.stdout = `실습 세션 ${data.session} · ${data.queued || "시작 요청 접수"}${data.console ? ` · 새 콘솔 창(${data.console})` : ""} · 실제 상태는 패킷 관측에서 확인합니다.`;
        if (data.ok && data.job) streamJob(ref, data); else fillEntry(ref, data);
        if (data.ok && (data.reset || cmd === "session reset" || cmd === "reset")) {
          ranStepsByScenario.delete(ref.entry.dataset.consoleScenario);
          showToast("실습 환경 및 잔여 공격 프로세스를 모두 정리했습니다.");
          document.dispatchEvent(new Event("wfsat:forcepoll"));
        } else if (data.ok) {
          markRan(cmd, ref.entry.dataset.consoleScenario);
        }
        if (normalApActionStatus) normalApActionStatus.textContent = data.ok ? (data.stdout || "요청 접수") : (data.error || "실행 실패");
      } catch (_) {
        fillEntry(ref, {ok: false, error: "브리지 서버에 연결할 수 없습니다."});
      } finally {
        running = false;
        input.disabled = false;
        sendBtn.disabled = false;
        updateNormalApControls();
      }
    }

    // 별칭(scan) 또는 실제 명령(bash et_scan.sh)으로 명령 정보를 찾는다.
    function findCmd(token) {
      const list = (commandInfo && commandInfo.commands) || [];
      return list.find((x) => x.alias && x.alias === token)
        || list.find((x) => x.prefix === token)
        || null;
    }

    // 명령을 클릭했을 때: 사용자에게는 별칭을 쓰게 한다.
    // 인자가 필요하면 입력창에 채워두고, 아니면 바로 실행한다.
    function runOrFill(token) {
      const c = findCmd(token);
      const typed = (c && c.alias) ? c.alias : token; // 콘솔엔 별칭으로
      if (c && c.allow_args) {
        input.value = typed + " ";
        input.focus();
      } else {
        runCommand(typed);
      }
    }

    // token 은 별칭 우선. 큰 글씨=별칭, 작은 글씨=설명 + 실제 명령.
    function makeCmdButton(token, desc) {
      const c = findCmd(token);
      const alias = (c && c.alias) ? c.alias : token;
      const b = document.createElement("button");
      b.type = "button";
      b.className = "exec-help-cmd";
      const code = document.createElement("code");
      code.textContent = alias;
      b.appendChild(code);
      if (desc) {
        const s = document.createElement("small");
        s.textContent = desc;
        b.appendChild(s);
      }
      if (c && c.prefix && c.prefix !== alias) {
        const real = document.createElement("small");
        real.className = "exec-help-real";
        real.textContent = "실행 → " + c.prefix;
        b.appendChild(real);
      }
      b.addEventListener("click", () => state.scenarioId === "evil-twin" ? fillCommand(token) : runOrFill(token));
      return b;
    }

    // ── 순차 진행 단계 정의 ──────────────────────────────
    // 각 단계는 done(state) 가 true 가 되면 완료로 보고 다음 단계로 넘어간다.
    // 신호가 없는 단계(AP 띄우기 등)는 사용자가 그 명령을 실제로 실행했는지로 판단한다.
    // ── 트랙 1: Evil Twin (스니핑) ─────────────────────────
    const STEPS_EVIL = [
      {key: "ap", stage: "setup", name: "AP 광고", title: "① 정상 AP와 캡처 시작", desc: "오른쪽 안내의 session start를 실행해 정상 AP와 연속 캡처를 시작하세요. (유휴 어댑터가 3개 미만이면 mac80211_hwsim 가상 랩이 자동 구성됩니다.)", actions: [{cmd: "session start", desc: "정상 AP + 무선 연속 캡처 시작"}], status: () => "프로세스 상태가 아닌 실제 Beacon 패킷을 확인합니다.", done: () => !!evilPractice.view(practiceSession).normal},
      {key: "client", stage: "setup", name: "피해자 연결", title: "② 피해자 연결 관측", desc: "가상 랩에서는 격리 가상 단말이 자동 연결되며, 실기에서는 피해자 기기를 정상 AP에 연결하세요. Authentication·Association·EAPOL 프레임을 확인합니다.", status: () => "이용자 수동 입력 없이 캡처 패킷에서 추적합니다.", done: () => !!practiceSession?.evidence?.victim},
      {key: "baseline", stage: "setup", name: "정상 기준", title: "③ 패킷 기준 자동 확보", desc: "AP 광고와 연결 수락, 키 교환(EAPOL 1–4) 또는 데이터 관측이 모이면 정상 기준을 자동 확보합니다.", status: () => "DHCP/IP 통신은 AP 측 별도 캡처에서 확인합니다.", done: () => !!practiceSession?.evidence?.baseline},
      {key: "attack", stage: "attack", name: "공격 실행", title: "④ Evil Twin 공격 실행", desc: "기준 확보 후 session attack을 입력하거나 '2. Evil Twin 공격 실행' 버튼을 누르세요. 정상 AP와 무선 캡처는 유지됩니다.", status: () => "가짜 AP 등장과 실제 피해자 데이터 경로는 별도 증거로 구분합니다.", actions: [{cmd: "session attack", desc: "Evil Twin 세션 공격 시작"}], done: () => !!practiceSession?.evidence?.attack_at},
      {key: "defend", stage: "defense", name: "방어 검증", title: "⑤ PMF(802.11w) · WPA3 · Open 로밍 차단 방어 체험", desc: "정상 AP에 PMF 필수(ieee80211w=2)나 WPA3-SAE를 적용하고, 가상 단말의 Open 로밍 프로필을 차단해 위조 비보호 Deauth가 무시되고 정상 AP 연결이 유지되는지 검증하세요.", status: () => {
        const def = practiceSession?.evidence?.defense;
        if (def?.deauth_resisted) return "PMF(802.11w) 비보호 Deauth 차단 및 정상 연결 유지가 패킷으로 확인되었습니다.";
        if (def?.observed_pmf_required) return "정상 AP Beacon에서 MFPR=1이 확인되었습니다. 공격 상태에서 비보호 Deauth 차단을 확인하세요.";
        return "session defend-pmf / session defend-wpa3 / session block-open 으로 방어를 적용해 보세요.";
      }, actions: [
        {cmd: "session defend-pmf", desc: "PMF(802.11w) 필수 방어 토글 (WPA2-PSK-SHA256)"},
        {cmd: "session defend-wpa3", desc: "WPA3-SAE + PMF 필수 방어 토글"},
        {cmd: "session block-open", desc: "가상 단말 Open 로밍 차단 토글"},
        {cmd: "session stop-attack", desc: "공격만 중지 (복구 확인)"},
        {cmd: "session stop", desc: "전체 종료·장치 복원"}
      ], done: () => {
        const def = practiceSession?.evidence?.defense;
        return !!(def && (def.deauth_resisted || def.open_roam_resisted));
      }},
      {key: "cleanup", stage: "defense", name: "종료·복원", title: "⑥ 공격 중지 및 세션 전체 종료", desc: "방어 검증과 전후 비교를 마쳤다면 공격만 중지해 복구를 확인하거나 session stop으로 장치를 복원하세요.", status: () => practiceSession?.attack_status === "stopped" ? "공격이 중지되었습니다. session stop 으로 장치를 복원하세요." : "방어 검증이 확인되었습니다. session stop-attack 또는 session stop 으로 정리하세요.", actions: [
        {cmd: "session stop-attack", desc: "공격만 중지 (정상 AP·캡처 유지)"},
        {cmd: "session stop", desc: "전체 종료 · 장치/가상 랩 복원"}
      ], done: () => false}
    ];

    // ── 트랙 2: Beacon Flood ──────────────────────────────
    const STEPS_BEACON = [
      {
        key: "start", stage: "setup", name: "세션·기준선",
        title: "① Beacon Flood 세션 시작 (정상 AP · 캡처 · 기준선)",
        desc: "유휴 무선 어댑터 2개(없으면 mac80211_hwsim 4라디오 가상 랩: 정상 AP + 가상 단말 + 센서)를 배정해 기준 PPS와 인가 BSSID/OUI 화이트리스트를 자동 확보합니다.",
        actions: [{ cmd: "session start", desc: "Beacon Flood 실습 세션 + 정상 AP + 센서 캡처 시작" }],
        status: () => practiceSession?.scenario === "beacon-flood" && practiceSession?.active ? "무선 캡처 실행 중 · 정상 기준선 및 인가 AP 화이트리스트 확보 대기" : "아직 시작 전입니다.",
        done: (s) => !!(practiceSession?.scenario === "beacon-flood" && practiceSession?.evidence?.baseline) || s.hasBeaconTimeline || s.beaconFindings > 0
      },
      {
        key: "beacon", stage: "attack", name: "공격 송출",
        title: "② Beacon Flood 송출 실행 (실시간 S4 · 단말 영향 관측)",
        desc: "정상 기준선 확보 후 session attack (또는 beacon)으로 가짜 SSID 대량 송출을 시작합니다. 실시간 스트리밍 WIDS가 S4·S4-burst·비인가 OUI/LAA·단말 스캔 오염을 즉시 포착합니다.",
        actions: [{ cmd: "session attack", desc: "Beacon Flood 가짜 SSID 대량 송출 시작" }],
        status: (s) => s.beaconFindings > 0
          ? ("실시간 WIDS Beacon Flood " + s.beaconFindings + "건 탐지됨.")
          : "정상 기준선 확보 완료 · session attack 으로 송출을 시작하세요.",
        done: (s) => !!(practiceSession?.scenario === "beacon-flood" && (practiceSession?.evidence?.attack_at || s.beaconFindings > 0)) || s.ranBeacon || s.dosBeacon
      },
      {
        key: "defend", stage: "defense", name: "방어 검증",
        title: "③ WIDS/WIPS 방어 적용 (허용 목록 · Rate-Limit · RRM 채널 전환)",
        desc: "인가 BSSID/OUI 허용 목록(session defend-allowlist), WIDS/WIPS Beacon Rate-Limit 자동 억제(session defend-ratelimit), RRM 회피 채널 전환(session defend-channel)을 적용해 차단 건수와 정상 단말 복구를 검증합니다.",
        actions: [
          { cmd: "session defend-allowlist", desc: "인가 BSSID/OUI 허용 목록 & 단말 BSSID 고정 토글" },
          { cmd: "session defend-ratelimit", desc: "WIDS/WIPS Beacon Rate-Limit 자동 억제 토글" },
          { cmd: "session defend-channel", desc: "RRM 회피 채널 전환 (CH 6 ↔ CH 11) 토글" },
          { cmd: "detect", desc: "최신 세션 PCAP 오프라인 S4 스냅샷 분석" }
        ],
        status: () => {
          const def = practiceSession?.scenario === "beacon-flood" ? practiceSession?.evidence?.defense : null;
          if (def?.wips_mitigated) return "WIPS Rate-Limit 자동 억제 완료 · 송출 차단 및 격리 확인.";
          if (def?.channel_hop_verified) return `RRM 회피 채널 전환 확인 (CH ${def.clean_channel || 11} 대피).`;
          if (def?.allowlist_enabled) return `인가 BSSID/OUI 허용 목록 활성 · 차단 ${def.suppressed_beacons || 0}건.`;
          return "session defend-allowlist / session defend-ratelimit / session defend-channel 로 방어를 체험하세요.";
        },
        done: () => {
          const def = practiceSession?.scenario === "beacon-flood" ? practiceSession?.evidence?.defense : null;
          return !!(def && (def.wips_mitigated || def.channel_hop_verified || (def.allowlist_enabled && (def.suppressed_beacons || 0) > 0)));
        }
      },
      {
        key: "defense", stage: "defense", name: "종료·복원",
        title: "④ 세션 전체 종료 및 최종 자동 분석",
        desc: "방어 검증을 마쳤다면 session stop으로 모든 프로세스를 종료하고 장치를 복원합니다. 종료 시 최종 radio.pcapng 오프라인 S4 자동 분석이 수행됩니다.",
        actions: [
          { cmd: "session stop-attack", desc: "공격 송출만 중지 (캡처 유지)" },
          { cmd: "session stop", desc: "전체 종료 · 최종 자동 분석 · 장치 복원" }
        ],
        status: () => "전체 종료 후 최종 분석 타임라인과 보존된 PCAP을 확인하세요.",
        done: (s) => s.beaconSessionFinished
      }
    ];

    // ── 트랙 3: ARP Spoofing (격리 가상망 · 정적 ARP / DAI 방어) ──
    const STEPS_ARP = [
      {
        key: "start", stage: "setup", name: "가상망 준비",
        title: "① 격리 가상망과 실시간 캡처 시작",
        desc: "4개 네임스페이스(wfsat-client·attacker·gateway·server), 3곳의 tshark 캡처, 2초 주기 ping을 시작합니다. (Kali 터미널에서 sudo python3 -m practice.arp_network 실행도 동일하게 연동됩니다.)",
        actions: [{ cmd: "session start", desc: "ARP 가상망 + 캡처 + 자동 ping 시작" }],
        status: () => practiceSession?.scenario === "arp-spoofing" && practiceSession?.active ? "가상망 실행 중 · 정상 기준을 확인하세요." : "아직 시작 전입니다.",
        done: () => !!(practiceSession?.scenario === "arp-spoofing" && practiceSession?.evidence?.baseline)
      },
      {
        key: "attack", stage: "attack", name: "스푸핑 실행",
        title: "② 양방향 ARP 스푸핑 실행",
        desc: "정상 기준(게이트웨이 MAC · TTL 63)이 확보되면 공격자(wfsat-attacker)에서 et_arp_spoof.sh를 실행합니다.",
        actions: [{ cmd: "session attack", desc: "양방향 위조 ARP Reply 주입 시작" }],
        status: () => "정상 기준 확보 완료 · 이제 ARP 스푸핑을 시작해 보세요.",
        done: () => !!(practiceSession?.scenario === "arp-spoofing" && (practiceSession?.evidence?.attack_at || practiceSession?.evidence?.spoofed_arp_count > 0))
      },
      {
        key: "defend", stage: "defense", name: "방어 검증",
        title: "③ 정적 ARP(PERMANENT) 또는 브리지 DAI 방어 검증",
        desc: "단말·게이트웨이 정적 ARP(session defend-static)나 브리지 ARP 필터링(session defend-dai)을 적용해 위조 ARP 오염과 MITM(TTL 감소)을 실시간으로 차단하고, 오프라인 S7 PCAP 분석(detect)도 확인해 보세요.",
        actions: [
          { cmd: "session defend-static", desc: "정적 ARP (ip neigh PERMANENT) 적용/해제" },
          { cmd: "session defend-dai", desc: "브리지 DAI (br-lan ARP 필터) 적용/해제" },
          { cmd: "session stop-attack", desc: "공격만 중지 · 정상 ARP 복구 관측" },
          { cmd: "detect", desc: "최신 세션 PCAP S7 오프라인 탐지 분석" }
        ],
        status: () => {
          const def = practiceSession?.scenario === "arp-spoofing" ? practiceSession?.evidence?.defense : null;
          if (def?.static_arp_verified && def?.dai_verified) return "정적 ARP와 브리지 DAI 방어가 모두 패킷·커널 카운터로 검증되었습니다.";
          if (def?.static_arp_verified) return "정적 ARP(PERMANENT) 적용으로 위조 ARP 무시 및 TTL 63 유지가 검증되었습니다.";
          if (def?.dai_verified) return `브리지 DAI(${def.dai_backend || "bridge"}) 필터가 위조 ARP ${def.dai_dropped_packets || 0}건을 차단한 것이 확인되었습니다.`;
          return "session defend-static / session defend-dai 로 스푸핑 차단을 체험하거나 session stop-attack 으로 복구를 확인하세요.";
        },
        done: () => {
          const ev = practiceSession?.scenario === "arp-spoofing" ? practiceSession?.evidence : null;
          const def = ev?.defense;
          if (def && (def.static_arp_verified || def.dai_verified)) return true;
          return !!(ev && (ev.attack_at || ev.spoofed_arp_count > 0) && !ev.client_poisoned && !ev.gateway_poisoned && !ev.ttl_dropped);
        }
      },
      {
        key: "cleanup", stage: "defense", name: "전체 종료",
        title: "④ 가상망 전체 종료 및 S7 자동 분석",
        desc: "방어·복구 확인을 마치면 세션을 종료해 4개 네임스페이스를 정리합니다. 종료 시 gateway.pcapng S7 오프라인 분석이 자동 수행되고 원본 PCAP은 보존됩니다.",
        actions: [
          { cmd: "session stop-attack", desc: "공격만 중지 (캡처 유지)" },
          { cmd: "session stop", desc: "가상망·캡처 전체 종료 · S7 자동 분석" }
        ],
        status: () => "방어 또는 정상 매핑 복구가 확인되었습니다. session stop 으로 정리하세요.",
        done: () => false
      }
    ];

    // ── 트랙 4: KARMA (가상 랩 자동 지원) ─────────────────
    const STEPS_KARMA = [
      {
        key: "start", stage: "setup", name: "캡처·PNL 준비",
        title: "① KARMA 세션 시작 (캡처 + 가상 PNL 단말)",
        desc: "유휴 어댑터 2개(없으면 mac80211_hwsim 3라디오 + 격리 가상 단말 자동 생성)를 배정하고 Directed Probe Request 정상 기준을 확보합니다. (Kali CLI: sudo python3 -m practice.karma_lab)",
        actions: [{ cmd: "session start", desc: "KARMA 실습 세션 + 무선 캡처 시작" }],
        status: () => practiceSession?.scenario === "karma" && practiceSession?.active ? "무선 캡처 실행 중 · Directed Probe 정상 기준 확보 대기" : "아직 시작 전입니다.",
        done: () => !!(practiceSession?.scenario === "karma" && practiceSession?.evidence?.baseline)
      },
      {
        key: "attack", stage: "attack", name: "KARMA 실행",
        title: "② KARMA AP (airbase-ng -P) 시작",
        desc: "정상 기준이 확보되면 모든 Probe Request에 응답하는 KARMA AP와 DHCP(at0)를 실행합니다. 단일 BSSID가 여러 저장 SSID에 반복 응답하는지 확인하세요.",
        actions: [{ cmd: "session attack", desc: "KARMA AP (모든 Probe 응답) 실행" }],
        status: () => "정상 PNL 기준 확보 완료 · 이제 session attack으로 KARMA AP를 시작하세요.",
        done: () => !!(practiceSession?.scenario === "karma" && (practiceSession?.evidence?.attack_at || practiceSession?.evidence?.suspect_bssid_count > 0))
      },
      {
        key: "probe_test", stage: "detect", name: "통제 Probe 검증",
        title: "③ 통제 Probe(가짜 SSID 3건) 능동 검증",
        desc: "존재하지 않는 무작위 SSID(WFSAT_ProbeTest_*)를 송출해 의심 BSSID가 거짓 응답하는지 직접 증명합니다.",
        actions: [{ cmd: "session probe-test", desc: "통제 Probe 3건 송출 (KARMA 확정 검증)" }],
        status: () => {
          const ev = practiceSession?.scenario === "karma" ? practiceSession?.evidence : null;
          return ev?.controlled_sent ? `통제 Probe ${ev.controlled_responded || 0}/${ev.controlled_sent} 응답 관측됨.` : "session probe-test 로 무작위 SSID 응답 여부를 검증하세요.";
        },
        done: () => !!(practiceSession?.scenario === "karma" && practiceSession?.evidence?.controlled_responded > 0)
      },
      {
        key: "defend", stage: "defense", name: "단말 방어 검증",
        title: "④ Open 자동 연결 해제 · MAC 랜덤화 방어 검증",
        desc: "가상 단말의 Open Wi-Fi 자동 연결을 해제(session defend-autojoin)해 PNL Directed Probe와 KARMA 유인을 차단하고, MAC 랜덤화(session defend-macrand)로 고정 MAC 대신 임시 LAA 주소가 송출되는지 실제 패킷으로 검증하세요.",
        actions: [
          { cmd: "session defend-autojoin", desc: "Open Wi-Fi 자동 연결 해제 / PNL 중단 토글" },
          { cmd: "session defend-macrand", desc: "단말 MAC 랜덤화(preassoc_mac_addr=1) 토글" },
          { cmd: "session stop-attack", desc: "KARMA AP만 중지 (캡처 유지)" },
          { cmd: "detect", desc: "최신 세션 PCAP S5 오프라인 분석" }
        ],
        status: () => {
          const def = practiceSession?.scenario === "karma" ? practiceSession?.evidence?.defense : null;
          if (def?.auto_join_verified && def?.mac_rand_verified) return "Open 자동 연결 해제(PNL 미노출·유인 차단) 및 MAC 랜덤화(임시 LAA MAC) 모두 패킷으로 검증되었습니다.";
          if (def?.auto_join_verified) return "Open 자동 연결 해제(Wildcard 탐색·PNL 미노출)가 패킷으로 검증되었습니다. MAC 랜덤화도 함께 검증해 보세요.";
          if (def?.mac_rand_verified) return `단말 MAC 랜덤화가 패킷으로 검증되었습니다 (임시 LAA ${(def.post_defense_laa_macs || []).slice(-1)[0] || ""}).`;
          if (def?.auto_join_disabled || def?.mac_randomization) return "단말 방어가 적용되었습니다. 새 Probe Request 패킷으로 방어 효과를 검증 중입니다.";
          return "session defend-autojoin / session defend-macrand 로 단말 방어를 적용해 보세요.";
        },
        done: () => {
          const def = practiceSession?.scenario === "karma" ? practiceSession?.evidence?.defense : null;
          return !!(def && (def.auto_join_verified || def.mac_rand_verified));
        }
      },
      {
        key: "stop_attack", stage: "defense", name: "공격 중지·종료",
        title: "⑤ 공격 중지 및 세션 전체 종료 · S5 자동 분석",
        desc: "방어 검증을 마쳤다면 공격을 중지하고 session stop으로 모든 프로세스와 가상 랩/어댑터를 복원합니다. 종료 시 radio.pcapng에 대해 자동으로 S5 오프라인 분석을 완료합니다.",
        actions: [
          { cmd: "session stop-attack", desc: "KARMA AP만 중지 (캡처 유지)" },
          { cmd: "session stop", desc: "전체 종료 · 최종 S5 분석 · 장치 복원" }
        ],
        status: () => practiceSession?.attack_status === "stopped" ? "공격이 중지되었습니다. session stop 으로 장치를 복원하세요." : "session stop-attack 또는 session stop 으로 정리하세요.",
        done: () => false
      }
    ];

    // ── 트랙 5: WPS (가상 WPS AP 자동 지원) ──────────────
    const STEPS_WPS = [
      {
        key: "start", stage: "setup", name: "WPS AP·캡처 준비",
        title: "① WPS 세션 시작 (가상 WPS AP + 무선 캡처)",
        desc: "유휴 어댑터가 없으면 mac80211_hwsim 3라디오로 격리된 hostapd WPS 2.0 AP(WPS_Lab_AP)와 tshark 캡처를 자동 구성합니다. (Kali CLI: sudo python3 -m practice.wps_lab)",
        actions: [{ cmd: "session start", desc: "WPS 실습 세션 + 가상 WPS AP + 캡처 시작" }],
        status: () => practiceSession?.scenario === "wps" && practiceSession?.active ? "무선 캡처 실행 중 · WPS Beacon 정상 기준 확보 대기" : "아직 시작 전입니다.",
        done: () => !!(practiceSession?.scenario === "wps" && practiceSession?.evidence?.baseline)
      },
      {
        key: "attack", stage: "attack", name: "PIN 시도 실행",
        title: "② WPS PIN 반복 시도 실행 (S6 관측)",
        desc: "정상 WPS 기준(시도 0회 · Locked=0)이 확보되면 대상 WPS AP에 PIN 인증 시도를 시작해 M1~M4 및 WSC_NACK 반복 폭증을 관측합니다.",
        actions: [{ cmd: "session attack", desc: "WPS PIN 반복 시도 시작 (S6 관측)" }],
        status: () => "정상 WPS 기준 확보 완료 · session attack 으로 PIN 시도를 시작하세요.",
        done: () => !!(practiceSession?.scenario === "wps" && (practiceSession?.evidence?.attack_at || practiceSession?.evidence?.total_attempts > 0))
      },
      {
        key: "verify_or_lock", stage: "detect", name: "유효 PIN / 잠금",
        title: "③ 유효 PIN(M5~M8) 검증 또는 WPS 잠금 방어",
        desc: "session pin-test 로 M5~M8/WSC_DONE 자격증명 전달 흐름을 확인하거나, session lock-wps 로 가상 AP에 AP Setup Locked=1 방어를 적용해 추가 시도 차단을 확인합니다.",
        actions: [
          { cmd: "session pin-test", desc: "유효 PIN 등록 흐름(M1–M8 / WSC_DONE) 검증" },
          { cmd: "session lock-wps", desc: "가상 AP WPS 잠금(AP Setup Locked=1) 방어 적용" }
        ],
        status: () => {
          const ev = practiceSession?.scenario === "wps" ? practiceSession?.evidence : null;
          if (ev?.lockout_detected) return "AP Setup Locked=1 잠금 방어 적용이 관측되었습니다.";
          if (ev?.pin_cracked) return "M7/M8 · WSC_DONE 도달이 관측되었습니다. 이제 WPS 잠금 방어를 적용해 보세요.";
          return `누적 시도 ${ev?.total_attempts || 0}회 · WSC_NACK ${ev?.total_nacks || 0}회 (최고 ${ev?.max_stage || "미관측"}).`;
        },
        done: () => !!(practiceSession?.scenario === "wps" && (practiceSession?.evidence?.lockout_detected || practiceSession?.evidence?.pin_cracked))
      },
      {
        key: "stop_attack", stage: "defense", name: "공격 중지·복구",
        title: "④ 공격만 중지하고 S6 분석 확인",
        desc: "WPS 송신 프로세스만 중지하고 가상 AP와 캡처를 유지해 더 이상 실패 프레임이 발생하지 않는지 확인합니다.",
        actions: [
          { cmd: "session stop-attack", desc: "WPS 시도만 중지 (캡처 유지)" },
          { cmd: "detect", desc: "최신 세션 PCAP S6 오프라인 분석" }
        ],
        status: () => practiceSession?.attack_status === "stopped" ? "공격이 중지되었습니다. 전체 종료로 장치를 복원하세요." : "session stop-attack 으로 공격만 중지해 복구를 확인하세요.",
        done: () => !!(practiceSession?.scenario === "wps" && practiceSession?.evidence?.attack_at && practiceSession?.attack_status === "stopped")
      },
      {
        key: "cleanup", stage: "defense", name: "전체 종료",
        title: "⑤ 세션 전체 종료 및 S6 자동 분석",
        desc: "모든 프로세스와 가상 WPS AP/어댑터를 복원하고 radio.pcapng에 대해 자동으로 S6 오프라인 분석을 완료합니다.",
        actions: [{ cmd: "session stop", desc: "전체 종료 · 최종 S6 분석 · 장치 복원" }],
        status: () => "session stop 으로 정리한 뒤 보존된 PCAP과 S6 분석 결과를 확인하세요.",
        done: () => false
      }
    ];

    const TRACKS = {
      evil: { label: "Evil Twin (스니핑)", steps: STEPS_EVIL },
      beacon: { label: "Beacon Flood", steps: STEPS_BEACON },
      karma: { label: "KARMA (Probe 응답 위장)", steps: STEPS_KARMA },
      arp: { label: "ARP 스푸핑 (격리 가상망)", steps: STEPS_ARP },
      wps: { label: "WPS PIN (가상 AP · S6)", steps: STEPS_WPS }
    };

    // 현재 상태로부터 진행 중인 트랙을 추정. 아직 아무 것도 안 했으면 null.
    function chooseTrack(state) {
      if (window.__wfsatLive?.scenario === "evil-twin") return "evil";
      if (state.dosBeacon || state.ranBeacon || state.ranCapture
          || state.beaconFindings > 0) return "beacon";
      if (state.attackEver || state.ranAp || state.ranAttack
          || state.evilFindings > 0) return "evil";
      return null;
    }

    function readState(scenario) {
      const d = window.__wfsatLive?.scenario === scenario ? window.__wfsatLive : null;
      const ranSteps = ranStepsByScenario.get(scenario) || new Set();
      const summary = (d && d.summary) || null;
      const det = (d && d.detections) || {};
      const findings = Array.isArray(det.findings) ? det.findings : [];
      const apTable = Array.isArray(det.ap_table) ? det.ap_table : [];
      const events = Array.isArray(d && d.events) ? d.events : [];
      const attackEvent = events.some((e) => e && (
        e.type === "attack_start" || e.type === "client_connected" || e.type === "credential_captured"));
      const dosMethod = (summary && summary.dos_method) || "";
      const beaconFindings = findings.filter((f) => f && /beacon/i.test(f.type || "")).length;
      const beaconTimelineBins = Array.isArray(det.beacon_timeline?.bins) ? det.beacon_timeline.bins : [];
      const session = d && d.practice && d.practice.scenario === scenario ? d.practice : null;
      const beaconSessionStarted = scenario === "beacon-flood" && (!!session || ranSteps.has("session start"));
      const beaconSessionFinished = scenario === "beacon-flood" && (session?.status === "finished" || ranSteps.has("session stop"));
      const beaconAttackStopped = scenario === "beacon-flood" && (
        beaconSessionFinished || session?.attack_status === "stopped" || ranSteps.has("session stop-attack")
      );
      return {
        liveKnown: !!d,
        attackRunning: !!(summary && summary.status === "running"),
        attackEver: !!summary || attackEvent,
        detectRan: apTable.length > 0,
        hasFindings: findings.length > 0,
        findingCount: findings.length,
        beaconFindings: beaconFindings,
        hasBeaconTimeline: beaconTimelineBins.length > 0,
        beaconSessionStarted: beaconSessionStarted,
        beaconAttackStopped: beaconAttackStopped,
        beaconSessionFinished: beaconSessionFinished,
        evilFindings: findings.length - beaconFindings,
        dosBeacon: /beacon/i.test(dosMethod),
        creds: (summary && Number(summary.credentials_captured) > 0)
          || events.some((e) => e && e.type === "credential_captured"),
        essid: (summary && summary.essid) || (findings[0] && findings[0].ssid) || "",
        ranAp: ranSteps.has("bash evil_twin/lab_victim_ap.sh"),
        ranAttack: ranSteps.has("bash evil_twin/et_sniffing_attack.sh"),
        ranDetect: ranSteps.has("python3 detector/et_detector.py"),
        ranBeacon: ranSteps.has("bash beacon_flood/et_beacon_flood.sh"),
        ranCapture: ranSteps.has("bash beacon_flood/et_capture.sh")
      };
    }

    // 완료되지 않은 첫 단계 = 현재 단계
    function currentStepIndex(steps, state) {
      for (let i = 0; i < steps.length; i++) {
        if (!steps[i].done(state)) return i;
      }
      return steps.length - 1;
    }

    // 진행 표시용 점(dots) — 현재 단계까지의 위치만 알려주고 명령은 감춘다
    function makeStepper(steps, idx, state) {
      const bar = document.createElement("div");
      bar.className = "exec-steps";
      steps.forEach((st, i) => {
        const dot = document.createElement("span");
        const doneMark = st.done(state);
        dot.className = "exec-step-dot"
          + (i === idx ? " is-current" : "")
          + (doneMark ? " is-done" : "");
        dot.textContent = (i + 1) + ". " + st.name;
        bar.appendChild(dot);
      });
      return bar;
    }

    // 공격 선택 화면(아직 어떤 공격도 시작 안 했을 때)
    function renderChooser(wrap, state) {
      const now = document.createElement("div");
      now.className = "exec-help-now stage-setup";
      const title = document.createElement("p");
      title.className = "exec-help-now-title";
      title.textContent = "어떤 공격을 실습할까요?";
      now.appendChild(title);

      if (!state.liveKnown) {
        const warn = document.createElement("p");
        warn.className = "exec-help-note";
        warn.textContent = "※ 실습 데이터를 아직 못 불러왔습니다. 실습 모드에서 잠시 후 다시 help 를 입력하면 진행이 반영됩니다.";
        now.appendChild(warn);
      }

      const p = document.createElement("p");
      p.className = "exec-help-next";
      p.textContent = "아래에서 실습할 공격을 고르면 단계별 흐름으로 안내합니다. (또는 help evil / help beacon / help karma / help arp / help wps)";
      now.appendChild(p);

      const row = document.createElement("div");
      row.className = "exec-help-actions";
      row.appendChild(makeCmdButton("session start", "현재 선택한 시나리오 — ① 실습 세션 시작"));
      row.appendChild(makeCmdButton("ap", "Evil Twin — 정상 AP + 캡처 시작"));
      row.appendChild(makeCmdButton("beacon", "Beacon Flood — 세션 / 송출 시작"));
      row.appendChild(makeCmdButton("karma", "KARMA — 세션 / 공격 시작"));
      row.appendChild(makeCmdButton("arp", "ARP 스푸핑 — 격리 가상망 시작"));
      row.appendChild(makeCmdButton("wps", "WPS 공격 — 가상 WPS AP 세션 시작"));
      now.appendChild(row);

      wrap.appendChild(now);
    }

    function printHelp(forceTrack) {
      revealConsoleLog();
      if (commandInfo?.report_only) {
        const hint = document.createElement("p");
        hint.className = "exec-log-empty";
        hint.textContent = "report를 입력하면 저장된 탐지 결과를 조회합니다.";
        appendConsoleRecord(hint);
        return;
      }
      const defaultTrack = { "evil-twin": "evil", "beacon-flood": "beacon", "karma": "karma", "arp-spoofing": "arp", "wps": "wps" }[state.scenarioId];
      const selectedTrack = forceTrack || defaultTrack;
      const guideScenario = { evil: "evil-twin", beacon: "beacon-flood", karma: "karma", arp: "arp-spoofing", wps: "wps" }[selectedTrack] || state.scenarioId;
      const progress = readState(guideScenario);

      const wrap = document.createElement("div");
      wrap.className = "exec-entry is-help";
      const cmdEl = document.createElement("code");
      cmdEl.className = "exec-cmd";
      cmdEl.textContent = "help" + (forceTrack ? " " + forceTrack : "");
      wrap.appendChild(cmdEl);

      const track = selectedTrack || chooseTrack(progress);
      if (!track || !TRACKS[track]) {
        renderChooser(wrap, progress);
        appendConsoleRecord(wrap);
        return;
      }

      const steps = TRACKS[track].steps;
      const idx = currentStepIndex(steps, progress);
      const step = steps[idx];

      // 트랙 라벨 + 진행 위치
      const trackLine = document.createElement("p");
      trackLine.className = "exec-help-track";
      trackLine.textContent = "▷ " + TRACKS[track].label + " 흐름";
      wrap.appendChild(trackLine);
      wrap.appendChild(makeStepper(steps, idx, progress));

      // 현재 단계만 표시
      const now = document.createElement("div");
      now.className = "exec-help-now stage-" + step.stage;

      const title = document.createElement("p");
      title.className = "exec-help-now-title";
      title.textContent = "단계 " + (idx + 1) + "/" + steps.length + " · " + step.title;
      now.appendChild(title);

      if (!progress.liveKnown) {
        const warn = document.createElement("p");
        warn.className = "exec-help-note";
        warn.textContent = "※ 실습 데이터를 아직 못 불러왔습니다. 실습 모드에서 잠시 후 다시 help 를 입력하면 진행 상황이 반영됩니다.";
        now.appendChild(warn);
      }

      const statusP = document.createElement("p");
      statusP.className = "exec-help-status";
      statusP.textContent = "지금: " + (typeof step.status === "function" ? step.status(progress) : step.status);
      now.appendChild(statusP);

      const descP = document.createElement("p");
      descP.className = "exec-help-next";
      descP.textContent = step.desc;
      now.appendChild(descP);

      if (step.actions && step.actions.length) {
        const row = document.createElement("div");
        row.className = "exec-help-actions";
        step.actions.forEach((a) => row.appendChild(makeCmdButton(a.cmd, a.desc)));
        now.appendChild(row);
      }
      if (step.note) {
        const noteP = document.createElement("p");
        noteP.className = "exec-help-note";
        noteP.textContent = step.note;
        now.appendChild(noteP);
      }

      const hint = document.createElement("p");
      hint.className = "exec-help-hint";
      hint.textContent = idx < steps.length - 1
        ? "이 단계를 마치면 다음에 help 를 입력할 때 다음 단계를 안내합니다. (다른 공격: help evil / help beacon / help karma / help arp / help wps · 처음부터: reset)"
        : "마지막 단계입니다. 처음부터 다시 하려면 reset 을 입력하세요.";
      now.appendChild(hint);

      wrap.appendChild(now);
      appendConsoleRecord(wrap);
    }

    function resetProgress() {
      ranStepsByScenario.delete(state.scenarioId);
      const p = document.createElement("p");
      p.className = "exec-log-empty";
      p.textContent = "진행 상황을 처음으로 되돌렸습니다. help 를 입력해 1단계부터 시작하세요.";
      appendConsoleRecord(p);
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const cmd = input.value.trim();
      if (!cmd || running) return;
      const low = cmd.toLowerCase();
      if (HELP_WORDS.has(low)) {
        input.value = "";
        printHelp();
        return;
      }
      // help evil / help beacon / help karma / help arp / help wps → 특정 공격 트랙 강제
      const mHelp = low.match(/^(?:help|도움말|\?)\s+(evil|beacon|karma|arp|wps)$/);
      if (mHelp) {
        input.value = "";
        printHelp(mHelp[1]);
        return;
      }
      if (low === "reset" || low === "처음" || low === "초기화") {
        input.value = "";
        if (practiceEnabled && !commandInfo?.report_only) {
          runCommand("session reset");
        } else {
          resetProgress();
        }
        input.focus();
        return;
      }
      input.value = "";
      if (low === "report") revealConsoleLog();
      runCommand(cmd);
    });

    async function loadCommands() {
      let info;
      const modeNote = $("execModeNote");
      try {
        const res = await fetch(COMMANDS_ENDPOINT, { cache: "no-store" });
        if (!res.ok) throw new Error("콘솔 설정 조회 실패");
        info = await res.json();
        if (typeof info?.enabled !== "boolean") throw new Error("콘솔 설정 응답 형식 오류");
      } catch (err) {
        setBadge("error", "콘솔 설정 조회 실패");
        return;
      }
      if (!info.enabled) {
        setBadge("disabled", "명령 실행 꺼짐");
        modeNote.textContent = "브리지가 조회 전용으로 실행 중입니다. 저장된 관측 결과를 볼 수 있습니다.";
        input.placeholder = "조회 전용 · 명령 입력 꺼짐";
        return;
      }
      setBadge("ok", info.report_only ? "결과 조회 전용" : "명령 콘솔 연결됨");
      if (info.report_only) modeNote.textContent = "저장된 탐지 결과를 조회하는 report 명령을 사용할 수 있습니다.";
      input.disabled = false;
      sendBtn.disabled = false;
      commandInfo = info;
      practiceEnabled = !!info.practice_sessions && !info.report_only;
      if (info.normal_ap_job) normalApActionStatus.textContent = "이전 방식의 정상 AP 작업이 있습니다. 기존 작업을 종료한 뒤 세션을 시작하세요.";
      updateNormalApControls();
      input.placeholder = info.report_only ? "report (저장된 탐지 결과)" : "안내된 명령 입력 (예: session start · help)";
      renderHint();
    }

    // 명령어 목록을 늘어놓는 대신 help 안내만 남긴다.
    function renderHint() {
      if (!chips) return;
      chips.innerHTML = "";
      const helpBtn = document.createElement("button");
      helpBtn.type = "button";
      helpBtn.className = "exec-chip exec-chip-help";
      helpBtn.textContent = "help";
      helpBtn.title = "콘솔에서 사용할 수 있는 명령 보기";
      helpBtn.addEventListener("click", () => printHelp());
      chips.appendChild(helpBtn);
      const hint = document.createElement("span");
      hint.className = "exec-hint";
      hint.textContent = commandInfo?.report_only
        ? "report를 입력하면 저장된 탐지 결과를 조회합니다."
        : "help 를 입력하면 단계별 명령어와 다음 할 일을 알려줍니다.";
      chips.appendChild(hint);
    }

    loadCommands();
  })();
})();
