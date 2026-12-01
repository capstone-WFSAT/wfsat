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
    checkpointSection: $("checkpointSection"),
    checkpointBadge: $("checkpointBadge"),
    checkpointGate: $("checkpointGate"),
    checkpointForm: $("checkpointForm"),
    checkpointFieldset: $("checkpointFieldset"),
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

  const connectionLabels = {
    associated: "연결됨",
    dropping: "끊기는 중",
    disconnected: "끊김",
    protected: "PMF 보호"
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
    speed: 1,
    playing: false,
    timer: null,
    toastTimer: null,
    resizeTimer: null,
    checkpointSelection: null,
    checkpointResult: null,
    checkpointAttempts: 0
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
    elements.metricApsLabel.textContent = beaconLearning ? "관측된 BSSID" : arpLearning ? "관측된 LAN 호스트" : "관측된 AP";
    elements.metricAlertsLabel.textContent = beaconLearning ? "의심 그룹" : arpLearning ? "ARP 매핑 충돌" : "위협 이벤트";
    elements.metricRateLabel.textContent = beaconLearning ? "초당 Beacon 수" : arpLearning ? "ARP 프레임 수" : "패킷 처리량";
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
        stopPlayback();
        setPhase(Number(button.dataset.phase));
      });
    });
  }

  // 학습 화면의 토폴로지 무대(기본 컨텍스트). 실습 화면은 자체 무대를 넘겨 재사용한다.
  const LEARN_TOPO = {
    nodeLayer: elements.nodeLayer,
    linkLayer: elements.linkLayer,
    packetLayer: elements.packetLayer,
    networkStage: elements.networkStage,
    idPrefix: "topology-"
  };

  function renderTopology(scenario, phase, ctx = LEARN_TOPO) {
    // 무대 요소가 없는 화면(예: 토폴로지를 두지 않는 라이브 뷰)에서는 조용히 건너뛴다.
    if (!ctx || !ctx.nodeLayer) return;
    ctx.nodeLayer.innerHTML = scenario.nodes.map((node) => {
      const nodeState = phase.states[node.id] || "idle";
      return `
        <button
          type="button"
          id="${ctx.idPrefix}${escapeHtml(node.id)}"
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

    ctx.nodeLayer.querySelectorAll(".topology-node").forEach((node) => {
      node.addEventListener("click", () => showToast(node.getAttribute("aria-label")));
    });

    requestAnimationFrame(() => drawTopologyConnections(phase, ctx));
  }

  function getNodeCenter(nodeId, ctx = LEARN_TOPO) {
    const node = $(`${ctx.idPrefix}${nodeId}`);
    if (!node) return null;
    const stageRect = ctx.networkStage.getBoundingClientRect();
    const nodeRect = node.getBoundingClientRect();
    return {
      x: nodeRect.left - stageRect.left + nodeRect.width / 2,
      y: nodeRect.top - stageRect.top + nodeRect.height / 2
    };
  }

  function drawTopologyConnections(phase, ctx = LEARN_TOPO) {
    ctx.linkLayer.innerHTML = "";
    ctx.packetLayer.innerHTML = "";

    phase.links.forEach((connection) => {
      const start = getNodeCenter(connection.from, ctx);
      const end = getNodeCenter(connection.to, ctx);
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
      ctx.linkLayer.appendChild(lineElement);

      const labelElement = document.createElement("span");
      labelElement.className = "link-label";
      labelElement.textContent = connection.label;
      labelElement.style.left = `${start.x + deltaX * 0.5}px`;
      labelElement.style.top = `${start.y + deltaY * 0.5}px`;
      ctx.linkLayer.appendChild(labelElement);
    });

    animatePacket(phase.packet, ctx);
  }

  function animatePacket(packetData, ctx = LEARN_TOPO) {
    if (!packetData) return;
    const start = getNodeCenter(packetData.from, ctx);
    const end = getNodeCenter(packetData.to, ctx);
    if (!start || !end) return;

    const token = document.createElement("span");
    token.className = `packet-token ${packetData.tone || "normal"}`;
    token.textContent = packetData.label;
    token.style.left = "0";
    token.style.top = "0";
    ctx.packetLayer.appendChild(token);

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
        duration: 1800 / state.speed,
        iterations: state.playing ? Infinity : 2,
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
    elements.chartHeading.textContent = beaconLearning ? "초별 Beacon 수 변화" : scenario.arpLearning ? "ARP 프레임 변화" : "패킷 변화";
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

    const observedColor = !beaconLearning && state.phaseIndex === 4 ? "#3ed6a1" : state.phaseIndex >= 2 ? "#ff5d73" : "#34c8ff";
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

  function renderDeauthBurst(signature, data) {
    const level = Math.max(0, Math.min(Number(data.level) || 0, 4));
    const rejected = Boolean(data.pmf);
    const connection = connectionLabels[data.connection] ? data.connection : "associated";
    const connectionLabel = connectionLabels[connection];
    const framesLabel = data.framesLabel || "";
    const reasonChip = data.reason ? `<span class="burst-reason">Reason ${escapeHtml(data.reason)}</span>` : "";

    setSignatureBody(signature.title, `
      <div class="deauth-burst${rejected ? " rejected" : ""}">
        <div class="burst-row">
          <span class="burst-actor">공격자 ▶</span>
          <span class="burst-meter${rejected ? " burst-rejected" : ""}"><span class="burst-fill lv${level}"></span></span>
          <span class="burst-frames">${escapeHtml(framesLabel)}</span>
          ${reasonChip}
        </div>
        <div class="burst-row">
          <span class="burst-actor">클라이언트 연결</span>
          <span class="conn-lamp ${escapeHtml(connection)}"><i aria-hidden="true"></i>${escapeHtml(connectionLabel)}</span>
        </div>
      </div>
    `, rejected
      ? `위조 Deauth 프레임이 PMF에 의해 거부됨, 클라이언트 연결 ${connectionLabel}`
      : `위조 Deauth ${framesLabel}${data.reason ? `, Reason ${data.reason}` : ""}, 클라이언트 연결 ${connectionLabel}`);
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

  function renderSignature(scenario) {
    const signature = scenario.signature;
    const panel = elements.signaturePanel;
    const renderers = {
      "deauth-burst": renderDeauthBurst,
      "ap-compare": renderApCompare,
      "arp-cache": renderArpCache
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

  // 단계 이동 버튼 상태와 상단바의 현재 단계 표시 갱신(재생/속도 버튼은 제거됨)
  function updatePlaybackUi() {
    const scenario = getScenario();
    elements.previousButton.disabled = state.phaseIndex === 0;
    elements.nextButton.disabled = state.phaseIndex === scenario.phases.length - 1;
    elements.stepBarLabel.textContent = `${state.phaseIndex + 1}단계 · ${scenario.phases[state.phaseIndex].label}`;
    elements.topbarStatus.classList.toggle("running", state.playing);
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
    for (const panel of document.querySelectorAll("[data-live-scenarios]")) {
      panel.hidden = !panel.dataset.liveScenarios.split(" ").includes(scenario.id);
    }
    $("liveScenarioTitle").textContent = scenario.title;
    $("liveStatusNote").textContent = scenario.id === "evil-twin"
      ? "실행 여부·인터페이스·오류를 확인합니다. 피해자의 연결 변화는 정상 AP 상태와 패킷 근거에서 확인하세요."
      : "실습 호스트에 기록된 실행 여부·인터페이스·오류를 표시합니다.";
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
      if (state.playing) stopPlayback(false);
      showToast(`${scenario.title}의 5단계를 완료했습니다. 이제 이해도를 확인해 보세요.`);
    }
  }

  function selectScenario(scenarioId) {
    if (!scenarios.some((scenario) => scenario.id === scenarioId)) return;
    const changed = state.scenarioId !== scenarioId;
    stopPlayback(false);
    state.scenarioId = scenarioId;
    state.phaseIndex = 0;
    state.checkpointSelection = null;
    state.checkpointResult = null;
    state.checkpointAttempts = 0;
    render({ recordCompletion: false });
    if (changed) document.dispatchEvent(new Event("wfsat:scenariochange"));
    showToast(`${getScenario().title} 시나리오를 불러왔습니다.`);
  }

  function stopPlayback(update = true) {
    clearInterval(state.timer);
    state.timer = null;
    state.playing = false;
    if (update) updatePlaybackUi();
  }

  function showToast(message) {
    clearTimeout(state.toastTimer);
    elements.toast.textContent = message;
    elements.toast.classList.add("visible");
    state.toastTimer = window.setTimeout(() => elements.toast.classList.remove("visible"), 2600);
  }

  elements.previousButton.addEventListener("click", () => {
    stopPlayback();
    setPhase(state.phaseIndex - 1, { recordCompletion: false });
  });
  elements.nextButton.addEventListener("click", () => {
    stopPlayback();
    setPhase(state.phaseIndex + 1);
  });
  elements.resetButton.addEventListener("click", () => {
    stopPlayback();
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
    state.checkpointAttempts += 1;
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
      stopPlayback();
      setPhase(state.phaseIndex + 1);
    } else if (event.key === "ArrowLeft") {
      stopPlayback();
      setPhase(state.phaseIndex - 1, { recordCompletion: false });
    } else if (event.key.toLowerCase() === "r") {
      stopPlayback();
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
  const evilPractice = window.WFSATEvilPractice;
  const arpPractice = window.WFSATArpPractice;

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
      updated: $("liveUpdated"),
      flowBadge: $("liveFlowBadge"),
      flowFocus: $("liveFlowFocus"),
      flowIndex: $("liveFlowIndex"),
      flowKicker: $("liveFlowKicker"),
      flowTitle: $("liveFlowTitle"),
      flowDesc: $("liveFlowDesc")
    };

    // 실습 토폴로지 무대(학습과 동일한 렌더 함수를 자체 무대로 재사용)
    const LIVE_TOPO = {
      nodeLayer: $("liveNodeLayer"),
      linkLayer: $("liveLinkLayer"),
      packetLayer: $("livePacketLayer"),
      networkStage: $("liveNetworkStage"),
      idPrefix: "livetopology-"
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

    const DETECT_TONE = { "정상": "normal", "관측": "normal", "의심 후보": "warning", "의심": "warning", "공격중": "attack" };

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
        const meta = ev?.type === "packet_observation" ? {label: "패킷 관측", tone: "neutral"} : EVENT_META[ev && ev.type] || { label: (ev && ev.type) || "event", tone: "neutral" };
        const ts = (ev && ev.timestamp ? String(ev.timestamp).replace("T", " ").replace("Z", "") : "");
        return `<li class="live-event tone-${meta.tone}">
          <span class="live-event-time">${escapeHtml(ts)}</span>
          <span class="live-event-type">${escapeHtml(meta.label)}</span>
          <span class="live-event-detail">${eventDetail(ev)}</span>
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
        const status = isBeaconFlood && sig.S4_beacon_flood ? "S4 패턴 관측" : ap.status;
        const tone = status === "S4 패턴 관측" ? "warning" : DETECT_TONE[status] || "normal";
        const flags = [
          sig.S1_zero_width ? "S1" : null,
          sig.S2_twin_bssid ? "S2" : null,
          sig.S3_downgrade ? "S3" : null,
          sig.S4_beacon_flood ? (isBeaconFlood ? "S4" : "BF") : null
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
      arpPractice?.render(document, practiceSession, practiceEnabled, practiceBusy);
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
      const hasReport = !!detections && Object.hasOwn(detections, "beacon_timeline");
      const source = detections?.capture_source;
      const findings = Array.isArray(detections?.findings) ? detections.findings : [];
      const patternCount = findings.filter((finding) => finding?.type === "Beacon Flood").length;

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
      renderBeaconTimeline(detections?.beacon_timeline, hasReport);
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
      beaconBars.innerHTML = bins.map(({ count }, index) => {
        const label = `${index}–${index + 1}초 · Beacon ${count}개`;
        return `<button type="button" aria-pressed="false" aria-label="${escapeHtml(label)}" title="${escapeHtml(label)}">
          <span style="height: ${count / peak * 100}%"></span></button>`;
      }).join("");

      function selectBin(index) {
        const { count, frames } = bins[index];
        const start = new Date(timeline.start_ms + index * 1000).toISOString();
        for (const [i, button] of Array.from(beaconBars.children).entries()) {
          button.setAttribute("aria-pressed", String(i === index));
        }
        const shown = count > frames.length ? ` · 처음 ${frames.length}개 표시` : "";
        $("beaconRange").textContent = `${index}–${index + 1}초 (${start}) · Beacon ${count}개${shown}`;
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

    // 기본은 정상(클라이언트+진짜 AP)이며, Evil Twin 이 탐지되거나 공격이
    // 진행 중이면 학습 3단계처럼 공격자 노드와 공격 링크가 나타난다.
    function buildFlow(data) {
      const summary = data && data.summary ? data.summary : null;
      const detections = data && data.detections ? data.detections : { findings: [] };
      const events = Array.isArray(data && data.events) ? data.events : [];
      const findings = Array.isArray(detections.findings) ? detections.findings : [];

      const running = !!(summary && summary.status === "running");
      const hasFinding = findings.length > 0;
      const underAttack = hasFinding || running;
      const credsCaptured = (summary && Number(summary.credentials_captured) > 0)
        || events.some((e) => e && e.type === "credential_captured");

      const f0 = findings[0] || {};
      const essid = (summary && summary.essid) || f0.ssid || "대상 AP";
      const channel = (summary && summary.channel != null && summary.channel !== "")
        ? summary.channel : (f0.channel != null ? f0.channel : "?");
      const iface = (summary && summary.interface) || "wlan";
      const suspectBssid = f0.suspect_bssid || (summary && summary.bssid) || "위조 AP";
      const clientEvt = events.slice().reverse().find((e) => e && e.type === "client_connected");
      const clientMac = (clientEvt && clientEvt.data && clientEvt.data.mac) || "클라이언트";

      const client = { id: "client", role: "client", icon: "💻", label: "정상 클라이언트", detail: clientMac };
      const realAp = { id: "real-ap", role: "real-ap", icon: "📡", label: "진짜 AP", detail: `${essid} · CH ${channel}` };
      const attacker = { id: "attacker", role: "attacker", icon: "⚠️", label: "Evil Twin", detail: suspectBssid };
      const sensor = { id: "sensor", role: "sensor", icon: "🔎", label: "WFSAT 센서", detail: iface };

      if (!underAttack) {
        return {
          nodes: [client, realAp],
          phase: {
            states: { client: "normal", "real-ap": "normal" },
            links: [{ from: "real-ap", to: "client", type: "normal", label: "정상 연결" }],
            packet: { from: "real-ap", to: "client", label: "DATA", tone: "normal" }
          },
          badge: "정상 상태", index: "01", kicker: "NORMAL STATE",
          title: "정상 통신 중입니다",
          desc: "아직 Evil Twin 공격이 탐지되지 않았습니다. 공격이 시작되면 이 화면이 자동으로 바뀝니다.",
          focus: "정상 클라이언트와 진짜 AP만 통신하는 평상시 모습입니다."
        };
      }

      return {
        nodes: [client, realAp, attacker, sensor],
        phase: {
          states: {
            client: credsCaptured ? "offline" : "warning",
            "real-ap": "normal",
            attacker: "danger",
            sensor: "defense"
          },
          links: [
            { from: "real-ap", to: "client", type: "inactive", label: "연결 약화" },
            { from: "attacker", to: "client", type: "attack", label: credsCaptured ? "자격증명 탈취" : "위조 AP 유인" },
            { from: "sensor", to: "attacker", type: "warning", label: "공격 탐지" }
          ],
          packet: { from: "attacker", to: "client", label: credsCaptured ? "CRED" : "EVIL TWIN", tone: "attack" }
        },
        badge: credsCaptured ? "자격증명 탈취됨" : "공격 탐지됨",
        index: credsCaptured ? "04" : "03",
        kicker: "EVIL TWIN DETECTED",
        title: credsCaptured ? "가짜 AP가 자격증명을 가로챕니다" : "Evil Twin이 클라이언트를 유인합니다",
        desc: `진짜 AP(${essid})를 사칭한 위조 AP(${suspectBssid})가 탐지되었습니다. 클라이언트가 가짜 AP에 연결되면 트래픽이 공격자를 거쳐 흐릅니다.`,
        focus: credsCaptured
          ? "가짜 AP를 거친 트래픽에서 자격증명이 수집되고 있습니다."
          : "공격자가 진짜 AP인 척 클라이언트를 자기 쪽으로 끌어들이는 중입니다."
      };
    }

    let lastFlowPhase = null;

    function renderFlow(data) {
      const flow = buildFlow(data);
      // 라이브 뷰에는 flow 서술 블록이 없을 수 있으므로 요소가 있을 때만 채운다.
      if (live.flowBadge) live.flowBadge.textContent = flow.badge;
      if (live.flowFocus) live.flowFocus.textContent = flow.focus;
      if (live.flowIndex) live.flowIndex.textContent = flow.index;
      if (live.flowKicker) live.flowKicker.textContent = flow.kicker;
      if (live.flowTitle) live.flowTitle.textContent = flow.title;
      if (live.flowDesc) live.flowDesc.textContent = flow.desc;
      lastFlowPhase = flow.phase;
      renderTopology({ nodes: flow.nodes }, flow.phase, LIVE_TOPO);
    }

    function renderLive(data) {
      window.__wfsatLive = data; // Console help shares the selected scenario's data.
      practiceSession = data?.practice || null;
      const sessionCards = data?.detections?.source === "practice";
      $("liveEventsHeading").textContent = sessionCards ? "현재 세션 패킷 이벤트" : "실습 호스트 이벤트";
      $("liveElapsedLabel").textContent = sessionCards ? "세션 경과 시간" : "경과 시간";
      renderEvilPractice();
      document.dispatchEvent(new Event("wfsat:practicestate"));
      if (state.scenarioId === "evil-twin") {
        // Packet evidence is rendered above; process summaries do not move client links.
      }
      renderStatus(data && data.summary ? data.summary : null, practiceSession);
      renderEvents(data ? data.events : []);
      renderDetections(data ? data.detections : null);
      renderAssociationTimeline(data?.detections?.association_timeline);
      if (state.scenarioId === "beacon-flood") renderBeaconAnalysis(data?.detections, practiceSession);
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
      if (liveOn) stopPlayback(false); // 시나리오 자동재생이 돌고 있으면 멈춤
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

    // 탭이 백그라운드일 때는 폴링을 멈춰 불필요한 요청을 줄임
    document.addEventListener("visibilitychange", () => {
      if (live.liveView.hidden) return; // 실습 모드가 아닐 때는 무시
      if (document.hidden) stopLivePolling();
      else startLivePolling();
    });

    // 창 크기가 바뀌면 실습 토폴로지의 연결선을 다시 그린다
    let liveResizeTimer = null;
    window.addEventListener("resize", () => {
      if (live.liveView.hidden || !lastFlowPhase) return;
      clearTimeout(liveResizeTimer);
      liveResizeTimer = window.setTimeout(() => drawTopologyConnections(lastFlowPhase, LIVE_TOPO), 140);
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
    const normalApButton = $("evilApStart");
    const normalApReset = $("evilApReset");
    const normalApActionStatus = $("evilApActionStatus");
    if (!form || !input || !logEl) return; // 콘솔 마크업이 없으면 아무것도 안 함

    let running = false;
    let resettingNormalAp = false;
    let commandInfo = null; // /api/exec/commands 응답 보관 (help 목록에 사용)
    const HELP_WORDS = new Set(["help", "?", "h", "도움말", "도움", "명령", "명령어"]);

    // 단계별 진행 추적: 사용자가 실제로 실행한 단계 명령을 기억(신호가 없는 단계용).
    const STEP_KEYS = [
      "bash evil_twin/lab_victim_ap.sh", "bash evil_twin/et_scan.sh",
      "bash evil_twin/et_sniffing_attack.sh", "python3 detector/et_detector.py",
      "bash beacon_flood/et_beacon_flood.sh", "bash beacon_flood/et_capture.sh"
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
      arpPractice?.render(document, practiceSession, practiceEnabled, practiceBusy);
    }
    document.addEventListener("wfsat:practicestate", updateNormalApControls);
    for (const [id, action] of [
      ["evilApStart", "start"], ["evilApReset", "stop"], ["evilAttackStart", "attack"], ["evilAttackStop", "stop-attack"],
      ["arpStartBtn", "start"], ["arpAttackBtn", "attack"], ["arpStopAttackBtn", "stop-attack"], ["arpStopBtn", "stop"],
      ["practiceStart", "start"], ["practiceStop", "stop"]
    ]) {
      $(id)?.addEventListener("click", () => {
        if ($(id).disabled) return;
        if (state.scenarioId === "evil-twin" && ["start", "attack"].includes(action)) fillCommand(`session ${action}`);
        else runCommand(`session ${action}`);
      });
    }

    function fillCommand(command) {
      if (running || input.disabled) return;
      input.value = command;
      input.focus();
      input.setSelectionRange(command.length, command.length);
    }
    document.addEventListener("click", (event) => {
      const button = event.target.closest?.("[data-command-value]");
      if (button && !button.disabled) fillCommand(button.dataset.commandValue);
    });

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
        if (data.session) data.stdout = `실습 세션 ${data.session} · ${data.queued || "시작 요청 접수"} · 실제 상태는 패킷 관측에서 확인합니다.`;
        if (data.ok && data.job) streamJob(ref, data); else fillEntry(ref, data);
        if (data.ok) markRan(cmd, ref.entry.dataset.consoleScenario);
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

    function fmtElapsed(sec) {
      const n = Number(sec);
      if (!isFinite(n) || n <= 0) return "";
      const m = Math.floor(n / 60), s = Math.floor(n % 60);
      return m > 0 ? m + "분 " + s + "초" : s + "초";
    }

    // ── 순차 진행 단계 정의 ──────────────────────────────
    // 각 단계는 done(state) 가 true 가 되면 완료로 보고 다음 단계로 넘어간다.
    // 신호가 없는 단계(AP 띄우기 등)는 사용자가 그 명령을 실제로 실행했는지로 판단한다.
    // ── 트랙 1: Evil Twin (스니핑) ─────────────────────────
    const STEPS_EVIL = [
      {key: "ap", stage: "setup", name: "AP 광고", title: "① 정상 AP와 캡처 시작", desc: "오른쪽 안내의 session start를 입력하고 실행해 정상 AP와 연속 캡처를 시작하세요.", status: () => "프로세스 상태가 아닌 Beacon 패킷을 확인합니다.", done: () => !!evilPractice.view(practiceSession).normal},
      {key: "client", stage: "setup", name: "피해자 연결", title: "② 피해자 연결 관측", desc: "피해자를 정상 AP에 연결하세요. Authentication·Association·EAPOL 프레임을 확인합니다.", status: () => "이용자 입력 없이 캡처에서 추적합니다.", done: () => !!practiceSession?.evidence?.victim},
      {key: "baseline", stage: "setup", name: "정상 기준", title: "③ 패킷 기준 자동 확보", desc: "AP 광고와 연결 수락, 키 교환 또는 데이터 관측이 모이면 정상 기준을 자동 확보합니다.", status: () => "DHCP/IP 통신은 AP 측 별도 캡처에서 확인합니다.", done: () => !!practiceSession?.evidence?.baseline},
      {key: "attack", stage: "attack", name: "공격", title: "④ 직접 공격 시작", desc: "기준 확보 후 session attack을 입력하고 실행하세요. 정상 AP와 무선 캡처는 유지됩니다.", status: () => "가짜 AP 등장과 실제 피해자 데이터 경로는 별도 증거입니다.", actions: [{cmd: "attack", desc: "Evil Twin 세션 공격 시작"}], done: () => !!practiceSession?.evidence?.attack_at},
      {key: "compare", stage: "detect", name: "프레임 비교", title: "⑤ 근거 프레임과 전후 필드 비교", desc: "SSID 원본·BSSID·RSN·Sequence·Retry·Reason/Status Code와 EAPOL을 확인하고, 정상 로밍 등 다른 원인을 검토하세요.", status: () => "프레임 번호를 선택하면 원본 필드를 볼 수 있습니다.", actions: [{cmd: "session stop-attack", desc: "공격만 중지"}, {cmd: "session stop", desc: "전체 종료·장치 복원"}], done: () => false}
    ];

    // ── 트랙 2: Beacon Flood ──────────────────────────────
    const STEPS_BEACON = [
      {
        key: "beacon", stage: "attack", name: "Flood 실행",
        title: "① Beacon Flood 실행",
        desc: "고정 이름+숫자(예: Free_WiFi_1 … Free_WiFi_30)의 가짜 SSID를 대량 송출합니다. 옵션은 env로: BF_BASE, BF_COUNT, BF_PPS, BF_CHANNEL.",
        actions: [{ cmd: "beacon", desc: "가짜 SSID 대량 송출 시작" }],
        status: () => "아직 시작 전입니다. beacon 으로 가짜 SSID 송출을 시작하세요.",
        done: (s) => s.ranBeacon || s.dosBeacon || s.ranCapture || s.beaconFindings > 0
      },
      {
        key: "capture", stage: "detect", name: "캡처",
        title: "② 비콘 캡처",
        desc: "탐지를 위해 관리 프레임(beacon)을 몇 초간 캡처해 pcap으로 저장합니다. flood 중인 어댑터와 겹치지 않게 다른 어댑터를 쓰는 게 좋습니다(어댑터가 2개뿐이면 잠깐 stop 후 캡처).",
        actions: [{ cmd: "capture", desc: "관리 프레임 캡처 → pcap" }],
        status: (s) => s.dosBeacon ? "Beacon Flood 진행 중. 이제 비콘을 캡처하세요." : "송출한 비콘을 캡처하세요.",
        done: (s) => s.ranCapture || s.beaconFindings > 0
      },
      {
        key: "detect", stage: "detect", name: "탐지",
        title: "③ Beacon Flood 탐지",
        desc: "캡처한 pcap을 분석합니다. 같은 base 이름의 숫자형 SSID가 서로 다른 BSSID로 다수(기본 8개+) 잡히면 Beacon Flood로 탐지됩니다(신호 S4).",
        actions: [
          { cmd: "detect", desc: "해당 실습의 PCAP 분석 (예: detect capture.pcap --scenario beacon-flood)" }
        ],
        status: (s) => s.beaconFindings > 0
          ? ("Beacon Flood " + s.beaconFindings + "건 탐지됨.")
          : "캡처한 pcap으로 탐지를 실행하세요.",
        done: (s) => s.beaconFindings > 0
      },
      {
        key: "defense", stage: "defense", name: "정리",
        title: "④ 방어 / 정리",
        desc: "Beacon Flood는 DoS라 자격증명 탈취는 없습니다. 공격을 중지하고 주변 AP 목록·채널이 정상으로 돌아오는지 확인하세요. 실무 완화책: beacon rate-limit, OUI 필터, WIDS/WIPS.",
        actions: [{ cmd: "stop", desc: "Beacon Flood 중지" }],
        status: () => "탐지까지 마쳤습니다. stop 으로 정리하세요.",
        done: () => false
      }
    ];

    // ── 트랙 3: ARP Spoofing (격리 가상망) ────────────────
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
        key: "observe", stage: "detect", name: "MITM 관측·복구",
        title: "③ 오염·TTL 감소 확인 후 공격 중지",
        desc: "단말/게이트웨이 ARP 테이블이 atk0 MAC으로 바뀌고 TTL이 63 → 62로 줄어드는 것을 확인한 뒤, 공격만 중지해 정상 ARP 복구 과정을 관찰하세요.",
        actions: [{ cmd: "session stop-attack", desc: "공격만 중지 · 정상 ARP 복구 관측" }],
        status: () => "실시간 표와 프레임 목록에서 ARP 오염과 atk0 가로채기를 확인하세요.",
        done: () => {
          const ev = practiceSession?.scenario === "arp-spoofing" ? practiceSession?.evidence : null;
          return !!(ev && (ev.attack_at || ev.spoofed_arp_count > 0) && !ev.client_poisoned && !ev.gateway_poisoned && !ev.ttl_dropped);
        }
      },
      {
        key: "cleanup", stage: "defense", name: "전체 종료",
        title: "④ 가상망 전체 종료 및 정리",
        desc: "복구 확인을 마치면 세션을 종료해 4개 네임스페이스를 정리합니다. 원본 PCAP 파일은 세션 폴더에 보존됩니다.",
        actions: [{ cmd: "session stop", desc: "가상망·캡처 전체 종료" }],
        status: () => "정상 매핑 복구가 확인되었습니다. session stop 으로 정리하세요.",
        done: () => false
      }
    ];

    const TRACKS = {
      evil: { label: "Evil Twin (스니핑)", steps: STEPS_EVIL },
      beacon: { label: "Beacon Flood", steps: STEPS_BEACON },
      arp: { label: "ARP 스푸핑 (격리 가상망)", steps: STEPS_ARP }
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
      return {
        liveKnown: !!d,
        attackRunning: !!(summary && summary.status === "running"),
        attackEver: !!summary || attackEvent,
        detectRan: apTable.length > 0,
        hasFindings: findings.length > 0,
        findingCount: findings.length,
        beaconFindings: beaconFindings,
        evilFindings: findings.length - beaconFindings,
        dosBeacon: /beacon/i.test(dosMethod),
        creds: (summary && Number(summary.credentials_captured) > 0)
          || events.some((e) => e && e.type === "credential_captured"),
        essid: (summary && summary.essid) || (findings[0] && findings[0].ssid) || "",
        elapsedText: summary ? fmtElapsed(summary.elapsed_seconds) : "",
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
      p.textContent = "아래에서 첫 명령을 고르면 그 공격 흐름으로 안내합니다. (또는 help evil / help beacon)";
      now.appendChild(p);

      const row = document.createElement("div");
      row.className = "exec-help-actions";
      row.appendChild(makeCmdButton("ap", "Evil Twin — ① 피해 AP 띄우기"));
      row.appendChild(makeCmdButton("beacon", "Beacon Flood — ① 가짜 SSID 대량 송출"));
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
      const defaultTrack = { "evil-twin": "evil", "beacon-flood": "beacon", "arp-spoofing": "arp" }[state.scenarioId];
      const selectedTrack = forceTrack || defaultTrack;
      const guideScenario = { evil: "evil-twin", beacon: "beacon-flood", arp: "arp-spoofing" }[selectedTrack] || state.scenarioId;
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
      wrap.appendChild(makeStepper(steps, idx, state));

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
        ? "이 단계를 마치면 다음에 help 를 입력할 때 다음 단계를 안내합니다. (다른 공격: help evil / help beacon · 처음부터: reset)"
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
      // help evil / help beacon → 특정 공격 트랙 강제
      const mHelp = low.match(/^(?:help|도움말|\?)\s+(evil|beacon|arp)$/);
      if (mHelp) {
        input.value = "";
        printHelp(mHelp[1]);
        return;
      }
      if (low === "reset" || low === "처음" || low === "초기화") {
        input.value = "";
        resetProgress();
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
