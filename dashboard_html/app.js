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
    metricAps: $("metricAps"),
    metricApsDelta: $("metricApsDelta"),
    metricAlerts: $("metricAlerts"),
    metricAlertsDelta: $("metricAlertsDelta"),
    metricRate: $("metricRate"),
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
    defenseName: $("defenseName"),
    defenseDescription: $("defenseDescription"),
    defenseBefore: $("defenseBefore"),
    defenseAfter: $("defenseAfter"),
    progressFill: $("progressFill"),
    phaseTimeline: $("phaseTimeline"),
    nodeLayer: $("nodeLayer"),
    linkLayer: $("linkLayer"),
    packetLayer: $("packetLayer"),
    networkStage: $("networkStage"),
    trafficChart: $("trafficChart"),
    chartSummary: $("chartSummary"),
    eventLog: $("eventLog"),
    identityList: $("identityList"),
    glossaryList: $("glossaryList"),
    signaturePanel: $("signaturePanel"),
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
    trap: "같아서 위험",
    differ: "다름",
    downgrade: "보안 하향",
    "fake-stronger": "더 강함"
  };

  const verdictSymbols = {
    trap: "=",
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
    $("beaconLearningPanel").hidden = scenario.id !== "beacon-flood";
    $("karmaLearningPanel").hidden = scenario.id !== "karma";
    $("arpLearningPanel").hidden = scenario.id !== "arp-spoofing";
    $("wpsLearningPanel").hidden = scenario.id !== "wps";
    elements.learningDuration.textContent = `약 ${learning.estimatedMinutes}분`;
    elements.learningObjectiveList.innerHTML = learning.objectives.map((objective) => `<li>${escapeHtml(objective)}</li>`).join("");
  }

  function renderMetrics(phase) {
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
    elements.phaseFocus.textContent = phaseFocusLabels[state.phaseIndex] || phaseFocusLabels[0];
    elements.plainExplanation.textContent = phase.plain;
    elements.severityBadge.textContent = severityLabels[phase.severity];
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

    elements.defenseName.textContent = scenario.defense.name;
    elements.defenseDescription.textContent = scenario.defense.description;
    elements.defenseBefore.textContent = scenario.defense.before;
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
    elements.chartSummary.textContent = `${scenario.title} ${phase.label}: 정상 기준선 ${scenario.phases[0].rate} 패킷/초, 현재 ${phase.rate} 패킷/초입니다.`;
    if (rect.width < 10) return;
    const width = Math.max(320, rect.width);
    const height = Math.max(190, rect.height);
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);

    const { baselineSeries, observedSeries } = createTrafficSeries(scenario, state.phaseIndex);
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

    function point(index, value, length) {
      return {
        x: padding.left + chartWidth * index / (length - 1),
        y: padding.top + chartHeight * (1 - value / maximum)
      };
    }

    function drawLine(series, color, lineWidth, dashed) {
      context.save();
      context.beginPath();
      series.forEach((value, index) => {
        const coordinate = point(index, value, series.length);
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

    if (state.phaseIndex >= 2) {
      const gradient = context.createLinearGradient(0, padding.top, 0, height - padding.bottom);
      gradient.addColorStop(0, "rgba(255, 93, 115, 0.22)");
      gradient.addColorStop(1, "rgba(255, 93, 115, 0.005)");
      context.beginPath();
      observedSeries.forEach((value, index) => {
        const coordinate = point(index, value, observedSeries.length);
        if (index === 0) context.moveTo(coordinate.x, coordinate.y);
        else context.lineTo(coordinate.x, coordinate.y);
      });
      context.lineTo(width - padding.right, height - padding.bottom);
      context.lineTo(padding.left, height - padding.bottom);
      context.closePath();
      context.fillStyle = gradient;
      context.fill();
    }

    drawLine(baselineSeries, "rgba(145, 168, 188, 0.62)", 1.5, true);
    drawLine(observedSeries, state.phaseIndex === 4 ? "#3ed6a1" : state.phaseIndex >= 2 ? "#ff5d73" : "#34c8ff", 2.3, false);

    context.textAlign = "center";
    context.textBaseline = "top";
    context.fillStyle = "#6e879c";
    [0, 10, 20, 29].forEach((index) => {
      const coordinate = point(index, 0, observedSeries.length);
      context.fillText(`${index - 29}s`, coordinate.x, height - padding.bottom + 8);
    });

    const lastPoint = point(observedSeries.length - 1, observedSeries[observedSeries.length - 1], observedSeries.length);
    context.beginPath();
    context.arc(lastPoint.x, lastPoint.y, 3.5, 0, Math.PI * 2);
    context.fillStyle = state.phaseIndex === 4 ? "#3ed6a1" : state.phaseIndex >= 2 ? "#ff5d73" : "#34c8ff";
    context.fill();

  }

  function renderEventLog(scenario) {
    const visiblePhases = scenario.phases.slice(0, state.phaseIndex + 1).map((phase, index) => ({ ...phase, originalIndex: index })).reverse();
    elements.eventLog.innerHTML = visiblePhases.map((phase) => {
      const currentEvent = phase.event;
      return `
        <tr>
          <td>T+${phaseTime[phase.originalIndex]}</td>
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

  function renderSignature(scenario) {
    const signature = scenario.signature;
    const panel = elements.signaturePanel;
    const renderers = {
      "deauth-burst": renderDeauthBurst,
      "ap-compare": renderApCompare
    };
    const data = signature && Array.isArray(signature.phases) ? signature.phases[state.phaseIndex] : null;
    const renderer = signature ? renderers[signature.type] : null;

    if (!data || !renderer) {
      panel.hidden = true;
      return;
    }

    panel.hidden = false;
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
    renderMetrics(phase);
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
    for (const panel of document.querySelectorAll("[data-live-scenarios]")) {
      panel.hidden = !panel.dataset.liveScenarios.split(" ").includes(scenario.id);
    }
    $("liveScenarioTitle").textContent = scenario.title;
    updatePlaybackUi();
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

  function initObservationForm(id, storageKey, getHint) {
    const form = $(`${id}Form`);
    if (!form) return;
    const hint = $(`${id}Hint`);
    const status = $(`${id}Status`);

    function updateHint() {
      hint.textContent = getHint(new FormData(form));
    }

    try {
      const stored = JSON.parse(localStorage.getItem(storageKey) || "{}");
      for (const field of form.elements) {
        if (!field.name) continue;
        if (field.type === "checkbox") field.checked = stored?.[field.name] === "on";
        else if (typeof stored?.[field.name] === "string") field.value = stored[field.name];
      }
    } catch (error) {
      status.textContent = "저장된 관찰 기록을 읽을 수 없습니다.";
    }

    updateHint();
    form.addEventListener("input", () => {
      status.textContent = "";
      updateHint();
    });
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      try {
        localStorage.setItem(storageKey, JSON.stringify(Object.fromEntries(new FormData(form))));
        status.textContent = "관찰 기록을 이 브라우저에 저장했습니다.";
      } catch (error) {
        status.textContent = "브라우저에 기록을 저장할 수 없습니다.";
      }
    });
  }

  initObservationForm("beaconObservation", "wfsat.beaconFloodObservation", (data) => {
    if (data.has("newNetworks") && data.has("similarNames")) {
      return "비슷한 이름이 여러 개 갑자기 보였다면 공통 이름이나 숫자 패턴을 의심 근거로 기록하세요.";
    }
    if (data.has("newNetworks") || data.has("similarNames") || data.has("hardToFind")) {
      return "Wi‑Fi 목록의 변화만으로 원인을 특정하기 어렵습니다. 평소 목록과 비교해 관찰한 내용을 기록하세요.";
    }
    return "실습 전과 실습 중의 Wi‑Fi 목록을 비교하고 직접 확인한 항목을 표시하세요.";
  });

  initObservationForm("karmaReconnectObservation", "wfsat.karmaReconnectObservation", (data) => {
    if (data.get("connectionResult") === "automatic") {
      return "자동 재연결은 정상 환경에서도 일어납니다. 관찰 시각과 센서에서 확인한 응답 및 연결 내역을 대조하세요.";
    }
    return "Wi‑Fi 이름만으로는 어느 AP에 연결됐는지 구분하기 어려울 수 있습니다. 센서 자료가 있다면 연결 프레임의 BSSID를 함께 확인하세요.";
  });

  initObservationForm("arpObservation", "wfsat.arpObservation", () => {
    return "확인할 수 없는 항목은 비워 두세요. 연결 이상에는 여러 원인이 있을 수 있으므로 기기에서 확인한 게이트웨이 정보와 센서의 ARP Reply를 관찰 시각에 맞춰 비교하세요.";
  });

  initObservationForm("wpsObservation", "wfsat.wpsObservation", () => {
    return "등록 실패에는 여러 원인이 있을 수 있습니다. 알림이 반복됐는지 확인하고, 같은 시각의 관리 기록이나 센서 메시지가 있다면 함께 검토하세요.";
  });

  /* =====================================================================
   * 실습(라이브) 모드 — bridge.py 의 /api/state 를 폴링해 실제 수집 데이터를 표시.
   * 학습 모드(시나리오 재생)와 완전히 분리되어 있으며, 데이터가 없어도
   * 오류 없이 "대기 상태" 로만 표시된다.
   * ===================================================================== */
  let normalApRun = null;
  const evilPractice = window.WFSATEvilPractice;
  function saveEvilSession() {
    if (!normalApRun?.job) return;
    const { job, baseline, phone, attackAt, attackJob, attackRunning, history } = normalApRun;
    try { sessionStorage.setItem("wfsat.evilPractice", JSON.stringify({ job, baseline, phone, attackAt, attackJob, attackRunning, history })); }
    catch (_) { /* The live exercise also works when browser storage is unavailable. */ }
  }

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
      essid: $("liveEssid"),
      bssid: $("liveBssid"),
      channel: $("liveChannel"),
      iface: $("liveInterface"),
      dos: $("liveDos"),
      elapsed: $("liveElapsed"),
      clients: $("liveClients"),
      creds: $("liveCreds"),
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

    const DETECT_TONE = { "정상": "normal", "의심": "warning", "공격중": "attack" };

    function setConn(stateName, text) {
      live.connBadge.dataset.state = stateName;
      live.connBadge.textContent = text;
    }

    function renderStatus(summary) {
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
      live.statusBadge.textContent = running ? "공격 진행 중" : "종료됨";
      live.essid.textContent = summary.essid || "—";
      live.bssid.textContent = summary.bssid || "—";
      live.channel.textContent = (summary.channel != null && summary.channel !== "") ? summary.channel : "—";
      live.iface.textContent = summary.interface || "—";
      live.dos.textContent = summary.dos_method || "—";
      live.elapsed.textContent = formatElapsed(summary.elapsed_seconds);
      live.clients.textContent = summary.connected_clients != null ? summary.connected_clients : "0";
      live.creds.textContent = summary.credentials_captured != null ? summary.credentials_captured : "0";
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
        const meta = EVENT_META[ev && ev.type] || { label: (ev && ev.type) || "event", tone: "neutral" };
        const ts = (ev && ev.timestamp ? String(ev.timestamp).replace("T", " ").replace("Z", "") : "");
        return `<li class="live-event tone-${meta.tone}">
          <span class="live-event-time">${escapeHtml(ts)}</span>
          <span class="live-event-type">${escapeHtml(meta.label)}</span>
          <span class="live-event-detail">${eventDetail(ev)}</span>
        </li>`;
      }).join("");
    }

    function renderDetections(detections) {
      const rows = detections && Array.isArray(detections.ap_table) ? detections.ap_table : [];
      const findings = detections && Array.isArray(detections.findings) ? detections.findings : [];
      if (!rows.length) {
        live.detectEmpty.hidden = false;
        live.detectWrap.hidden = true;
        live.detectBody.innerHTML = "";
        live.detectMeta.textContent = "—";
        return;
      }
      live.detectEmpty.hidden = true;
      live.detectWrap.hidden = false;
      live.detectMeta.textContent = `AP ${rows.length} · 탐지 ${findings.length}`;
      live.detectBody.innerHTML = rows.map((ap) => {
        const tone = DETECT_TONE[ap.status] || "normal";
        const sig = ap.signals || {};
        const flags = [
          sig.S1_zero_width ? "S1" : null,
          sig.S2_twin_bssid ? "S2" : null,
          sig.S3_downgrade ? "S3" : null,
          sig.S4_beacon_flood ? "BF" : null
        ].filter(Boolean).join(" ") || "—";
        const score = (typeof ap.score === "number") ? ap.score.toFixed(2) : (ap.score || "—");
        return `<tr class="detect-tone-${tone}">
          <td><span class="detect-verdict detect-tone-${tone}">${escapeHtml(ap.status || "?")}</span></td>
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

    function renderEvilPractice(detections) {
      const run = normalApRun;
      const ap = run?.ap;
      const client = run?.client;
      const frames = Array.isArray(detections?.association_timeline?.frames)
        ? detections.association_timeline.frames : [];
      const alternateFrames = client ? frames.filter((frame) =>
        frame.client?.toLowerCase() === client.mac &&
        frame.bssid && frame.bssid.toLowerCase() !== ap.bssid &&
        frame.timestamp_ms >= client.firstSeen
      ) : [];
      const latest = alternateFrames.at(-1);
      const accepted = latest?.event?.endsWith("_response") && latest.status === 0;
      const evidence = evilPractice.derive(run, detections);
      const sameName = evidence.others.map((row) => row.bssid);
      const time = (timestamp) => {
        const date = new Date(timestamp);
        return Number.isFinite(date.getTime()) ? date.toISOString() : "—";
      };
      const clientState = !client ? "미확인" : !run.active ? "AP 관측 종료" :
        client.connected ? "접속 관측" : "접속 해제 관측";
      const result = accepted ? "다른 AP의 연결 수락 관측 · 실제 접속 미확인" :
        latest ? "다른 AP와의 연결 프레임 관측 · 실제 접속 미확인" :
        client ? "정상 AP 접속 확인 · 이후 연결 증거 대기 중" : "증거 대기 중";
      const values = {
        evilStepAp: run?.stopping ? "종료 중" :
          run?.logUnavailable ? "AP 로그 연결 끊김" : run?.active ? (ap ? "동작 확인" : "준비 중") :
          run ? (ap ? "종료됨" : "준비 실패 · 실행 로그 확인") : "대기 중",
        evilStepClient: client ? clientState : "대기 중",
        evilStepSensor: latest ? "다른 BSSID 프레임 관측" :
          sameName.length ? "동일 SSID의 다른 AP 관측" : "대기 중",
        evilStepResult: result,
        evilApSsid: ap?.ssid ?? "—",
        evilApBssid: ap?.bssid ?? "—",
        evilApChannel: ap?.channel ?? "—",
        evilClientMac: client?.mac ?? "—",
        evilClientFirstSeen: client ? time(client.firstSeen) : "—",
        evilClientLastSeen: client ? time(client.lastSeen) : "—",
        evilClientState: clientState,
        evilApNames: sameName.length
          ? `저장된 센서 PCAP · 동일 SSID의 다른 BSSID ${sameName.join(", ")}`
          : "동일 SSID의 다른 BSSID 관측 대기 중",
        evilSensorEvidence: latest
          ? `센서 PCAP · ${time(latest.timestamp_ms)} · ${latest.bssid} · ${associationFrameLabels[latest.event]}${latest.status == null ? "" : ` · 응답 상태 ${latest.status}`}`
          : "센서 PCAP에서 실습 기기의 다른 BSSID 연결 프레임을 기다리는 중"
      };
      for (const [id, value] of Object.entries(values)) {
        const element = $(id);
        if (element && element.textContent !== value) element.textContent = value;
      }
      const put = (id, text) => { if ($(id)) $(id).textContent = text; };
      const baseline = run?.baseline;
      const guides = [
        "정상 AP를 생성하세요. 인터넷 공유 설정 실패 시 실행 로그를 확인하세요.",
        "휴대폰을 정상 AP에 연결하고 IP가 할당되는 모습을 확인하세요.",
        "모바일 데이터를 끄고 Wi-Fi로 웹페이지를 열어 보세요. 확인 결과를 기록하고 정상 상태를 저장하세요.",
        "정상 기준이 저장됐습니다. 공격 전 센서 캡처도 남긴 뒤 직접 공격을 시작하세요.",
        "공격 명령 이후의 관측을 정상 기준과 비교하세요. 휴대폰 인터넷 상태도 다시 기록하세요."
      ];
      put("evilCurrentGuide", run?.logUnavailable ? "AP 로그 연결이 끊겼습니다. 화면의 값은 마지막 관측이며 현재 상태는 미확인입니다." :
        run && !run.active ? "정상 AP 관측이 종료됐습니다. 마지막 기록을 비교하거나 초기화 후 다시 시작하세요." : guides[evidence.stage]);
      $("evilPhaseSteps")?.querySelectorAll("li").forEach((item, index) => {
        item.classList.toggle("is-done", index < evidence.stage);
        if (index === evidence.stage) item.setAttribute("aria-current", "step");
        else item.removeAttribute("aria-current");
      });
      put("evilNetworkUplink", run?.network ? `${run.network.uplink}\nNAT ${run.network.nat ? "설정됨" : "꺼짐"}\n휴대폰: ${evidence.internet}` : "공유 설정 대기");
      put("evilNetworkReal", ap ? `${ap.ssid}\n${ap.bssid}\n채널 ${ap.channel} · ${run.active ? "준비 로그 확인" : "관측 종료"}` : run?.active ? "생성 중 · 준비 로그 대기" : "생성 대기");
      put("evilNetworkClient", client ? `${client.mac}\nIP 임대: ${evidence.ip || "대기 중"}` : "접속 대기");
      put("evilNetworkConnection", evidence.connection);
      const certainNormal = run?.active && !run.logUnavailable && client?.connected && (!evidence.latest || evidence.latest.timestamp_ms <= client.lastSeen);
      put("evilNetworkLink", certainNormal ? "↔ 접속 관측" : "연결 미확인");
      put("evilNetworkOther", evidence.others.length ? evidence.others.map((row) => `${row.bssid} · ${row.enc} · CH ${row.channel}\n마지막 캡처 ${time(row.last_seen_ms)}`).join("\n") : "이번 실습에서 확인된 동일 이름의 다른 AP 없음 · 센서 범위 내");
      if (!evidence.rows.length) put("evilNetworkOther", "이번 실습의 센서 관측 대기 · 현재 AP 수 미확인");
      const current = {
        ssid: ap?.ssid || "—", bssid: ap?.bssid || "—", channel: ap?.channel || "—",
        aps: evidence.rows.length ? `${evidence.rows.length}개 (캡처 범위)` : "센서 미수집",
        connection: evidence.connection, ip: evidence.ip || "임대 미확인",
        gateway: run?.network?.gateway || "—", internet: run?.phone ? `${evidence.internet} · ${time(run.phone.at)}` : evidence.internet,
        phoneBssid: run?.phone?.bssid || "미확인"
      };
      const comparisons = [
        ["ssid", "정상 AP SSID · hostapd"], ["bssid", "정상 AP BSSID · hostapd"], ["channel", "정상 AP 채널 · hostapd"],
        ["aps", "동일 이름 AP 수 · 센서 PCAP"], ["connection", "기기 연결 증거 · hostapd / 센서 PCAP"],
        ["ip", "정상 AP의 IP 임대 · dnsmasq (현재 접속과 별도)"], ["gateway", "정상 AP 게이트웨이 · 호스트 설정"],
        ["phoneBssid", "휴대폰 연결 BSSID · 직접 확인"], ["internet", "휴대폰 인터넷 · 직접 확인"]
      ];
      const body = $("evilCompareBody");
      const markup = comparisons.map(([key, label]) => `<tr><th scope="row">${escapeHtml(label)}</th><td>${escapeHtml(String(baseline?.values[key] ?? "저장 전"))}</td><td class="${baseline && baseline.values[key] !== current[key] ? "is-changed" : ""}">${escapeHtml(String(current[key]))}</td></tr>`).join("");
      if (body && body.innerHTML !== markup) body.innerHTML = markup;
      if (run) run.currentValues = current;
      put("evilBaselineInfo", baseline ? `정상 기준 저장: ${time(baseline.at)} · 기기 ${baseline.mac}` : "휴대폰 접속·IP 할당·인터넷 이용을 확인한 뒤 정상 상태를 저장하세요.");
      put("evilBaselineHint", baseline ? "정상 기준 저장 완료. 공격은 직접 시작할 때만 실행됩니다." : evidence.canSave ? "정상 기준을 저장할 수 있습니다." : "정상 AP 접속·IP 임대·최근 인터넷 성공 확인이 필요합니다. 동일 이름의 다른 AP가 관측되면 먼저 환경을 확인하세요.");
      if ($("evilBaselineSave")) $("evilBaselineSave").disabled = !evidence.canSave || !!baseline;
      for (const row of evidence.others) evilPractice.addEvent(run, row.last_seen_ms, `동일 이름의 다른 AP 관측 · ${row.bssid}`, `센서 PCAP · ${row.enc} · CH ${row.channel}`);
      for (const frame of evidence.alternate) evilPractice.addEvent(run, frame.timestamp_ms, `다른 AP와 ${associationFrameLabels[frame.event] || frame.event} · ${frame.bssid}`, `센서 PCAP · 기기 ${frame.client} · 응답 상태 ${frame.status ?? "없음"} · 실제 접속은 별도 확인`);
      const history = $("evilHistory");
      const historySignature = JSON.stringify(run?.history ?? []);
      if (history && history.dataset.signature !== historySignature) {
        history.dataset.signature = historySignature;
        history.innerHTML = (run?.history ?? []).map((item) => `<details><summary>${escapeHtml(item.label)}</summary><p>${escapeHtml(time(item.time))} · ${escapeHtml(item.source)}</p></details>`).join("") || '<p class="live-empty">아직 관측된 변화가 없습니다.</p>';
      }
      saveEvilSession();
    }
    document.addEventListener("wfsat:normalapchange", () => {
      if (state.scenarioId === "evil-twin") renderEvilPractice(window.__wfsatLive?.scenario === "evil-twin" ? window.__wfsatLive.detections : null);
    });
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
          <td class="mono">${escapeHtml(frame.client ?? "—")}</td>
          <td class="mono">${escapeHtml(frame.bssid ?? "—")}</td>
          <td>${escapeHtml(frame.status ?? "—")}</td>
        </tr>`;
      }).join("");
      previousAssociationTimeline = signature;
    }

    const beaconTimeline = $("beaconTimeline");
    const beaconBars = $("beaconBars");
    let previousBeaconTimeline = "";

    function renderBeaconTimeline(timeline) {
      if (!beaconTimeline) return;
      const bins = Array.isArray(timeline?.bins) ? timeline.bins : [];
      const signature = JSON.stringify(timeline ?? null);
      if (signature === previousBeaconTimeline) return;
      previousBeaconTimeline = signature;
      beaconTimeline.hidden = !bins.length;
      $("beaconEmpty").hidden = !!bins.length;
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
      window.__wfsatLive = data; // 콘솔 help 가 현재 상황을 읽을 수 있도록 공유
      if (state.scenarioId === "evil-twin") {
        renderFlow(data);
        renderEvilPractice(data?.detections);
      }
      renderStatus(data && data.summary ? data.summary : null);
      renderEvents(data ? data.events : []);
      renderDetections(data ? data.detections : null);
      renderAssociationTimeline(data?.detections?.association_timeline);
      renderBeaconTimeline(data?.detections?.beacon_timeline);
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
    function streamJob(ref, data, observedRun) {
      const entry = ref.entry, meta = ref.meta;
      entry.classList.remove("is-pending");
      const intro = (data.stdout || "").replace(/\s+$/, "");
      if (intro) addOut(entry, meta, intro, false);
      const pre = document.createElement("pre");
      pre.className = "exec-out exec-stream";
      entry.insertBefore(pre, meta);
      entry.classList.add("is-running");
      meta.textContent = "실행 중… (실시간 로그)";

      let offset = 0;
      let stopped = false;
      let pendingLine = "";

      function finishObservation(terminated, succeeded = true) {
        if (!observedRun) return;
        if (observedRun.stopping) {
          if (terminated && succeeded) {
            clearNormalApProgress("정상 AP를 종료하고 진행 상황을 초기화했습니다.");
            return;
          }
          normalApActionStatus.textContent = terminated
            ? "정상 AP 정리 중 오류가 발생했습니다. 실행 로그에서 랜카드 복원 결과를 확인하세요."
            : "정상 AP 종료 여부를 확인할 수 없습니다.";
        }
        observedRun.stopping = false;
        observedRun.active = false;
        updateNormalApControls();
      }

      async function tick() {
        if (stopped) return;
        let d;
        try {
          const res = await fetch(
            LOG_ENDPOINT + "?job=" + encodeURIComponent(data.job) + "&offset=" + offset,
            { cache: "no-store" });
          d = await res.json();
        } catch (e) {
          meta.textContent = "로그 연결 끊김";
          entry.classList.remove("is-running");
          if (observedRun) {
            observedRun.logUnavailable = true;
            updateNormalApControls();
            window.setTimeout(tick, 2000);
          } else {
            window.setTimeout(tick, 2000);
          }
          return;
        }
        if (d && d.ok) {
          if (observedRun?.logUnavailable) {
            observedRun.logUnavailable = false;
            entry.classList.toggle("is-running", d.running);
            meta.textContent = "실행 중… (실시간 로그)";
          }
          if (d.text) {
            pre.textContent += d.text;
            logEl.scrollTop = logEl.scrollHeight;
            if (observedRun) {
              const lines = (pendingLine + d.text).split("\n");
              pendingLine = lines.pop();
              for (const line of lines) recordNormalApLine(observedRun, line);
            }
          }
          if (observedRun) updateNormalApControls();
          if (typeof d.offset === "number") offset = d.offset;
          if (!d.running) {
            if (normalApRun?.attackJob === data.job) {
              normalApRun.attackRunning = false;
              evilPractice.addEvent(normalApRun, Date.now(), "공격 작업 종료", `브리지 종료 코드 ${d.returncode ?? "미확인"}`);
              updateNormalApControls();
            }
            stopped = true;
            entry.classList.remove("is-running");
            const rc = d.returncode;
            const ok = (rc === 0 || rc === null || rc === undefined);
            entry.classList.add(ok ? "is-ok" : "is-fail");
            meta.textContent = (rc === null || rc === undefined)
              ? "종료됨" : ("종료 코드 " + rc);
            if (!pre.textContent) pre.textContent = "(출력 없음)";
            finishObservation(true, ok);
            return;
          }
        } else if (observedRun) {
          entry.classList.remove("is-running");
          meta.textContent = "AP 작업 로그를 찾을 수 없습니다";
          finishObservation(false);
          return;
        }
        window.setTimeout(tick, 1000);
      }
      tick();
    }

    function recordNormalApLine(run, line) {
      evilPractice.recordLine(run, line);
    }

    function updateNormalApControls() {
      if (normalApButton) {
        normalApButton.disabled = running || resettingNormalAp || !findCmd("ap") || !!normalApRun?.active;
      }
      if (normalApReset) {
        normalApReset.disabled = running || resettingNormalAp || !findCmd("ap") || !!normalApRun?.stopping || !!normalApRun?.attackRunning;
      }
      $("evilAttackStart").disabled = running || !findCmd("attack") || !normalApRun?.active ||
        !normalApRun?.baseline || normalApRun?.attackRunning || normalApRun?.logUnavailable;
      $("evilAttackStop").disabled = running || !findCmd("stop") || !normalApRun?.attackAt;
      document.dispatchEvent(new Event("wfsat:normalapchange"));
    }

    function clearNormalApProgress(message) {
      normalApRun = null;
      try { sessionStorage.removeItem("wfsat.evilPractice"); } catch (_) { /* optional */ }
      ranStepsByScenario.delete("evil-twin");
      normalApActionStatus.textContent = message;
      updateNormalApControls();
    }

    function restoreNormalApJob(job) {
      let saved = {};
      try {
        const stored = JSON.parse(sessionStorage.getItem("wfsat.evilPractice") || "{}");
        if (stored.job === job) saved = stored;
      } catch (_) { /* Ignore unavailable or invalid saved observations. */ }
      normalApRun = { ...saved, active: true, job };
      streamJob(appendEntry("정상 AP 실행 기록 복원", "evil-twin"), { job }, normalApRun);
      if (saved.attackJob) streamJob(appendEntry("공격 작업 기록 복원", "evil-twin"), { job: saved.attackJob });
    }

    normalApButton?.addEventListener("click", () => {
      if (normalApButton.disabled || state.scenarioId !== "evil-twin") return;
      normalApActionStatus.textContent = "";
      normalApRun = { active: true };
      runCommand("ap --dashboard wlan1", normalApRun);
    });

    $("evilPhoneForm")?.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!normalApRun?.active || !normalApRun.client) {
        normalApActionStatus.textContent = "정상 AP에서 실습 기기 접속이 관측된 뒤 기록하세요.";
        return;
      }
      const bssid = $("evilPhoneBssid").value.trim().toLowerCase();
      if (bssid && !evilPractice.macPattern.test(bssid)) {
        normalApActionStatus.textContent = "BSSID는 aa:bb:cc:dd:ee:ff 형식으로 입력하세요.";
        return;
      }
      normalApRun.phone = { internet: $("evilPhoneInternet").value, bssid, at: Date.now() };
      evilPractice.addEvent(normalApRun, normalApRun.phone.at, `휴대폰 인터넷 ${$("evilPhoneInternet").selectedOptions[0].textContent}`, `실행자 직접 확인${bssid ? ` · 연결 BSSID ${bssid}` : " · 연결 BSSID 미확인"}`);
      normalApActionStatus.textContent = "휴대폰 확인 결과를 기록했습니다.";
      updateNormalApControls();
    });
    $("evilBaselineSave")?.addEventListener("click", () => {
      const evidence = evilPractice.derive(normalApRun, window.__wfsatLive?.scenario === "evil-twin" ? window.__wfsatLive.detections : null);
      if (!evidence.canSave || normalApRun.baseline) return;
      normalApRun.baseline = { at: Date.now(), mac: normalApRun.client.mac, values: { ...normalApRun.currentValues } };
      evilPractice.addEvent(normalApRun, normalApRun.baseline.at, "정상 기준 저장", "정상 AP 로그 · DHCP 임대 · 휴대폰 인터넷 직접 확인");
      updateNormalApControls();
    });
    $("evilAttackStart")?.addEventListener("click", () => {
      if (!$("evilAttackStart").disabled) runCommand("attack");
    });
    $("evilAttackStop")?.addEventListener("click", () => {
      if (!$("evilAttackStop").disabled) runCommand("stop");
    });

    normalApReset?.addEventListener("click", async () => {
      if (normalApReset.disabled || state.scenarioId !== "evil-twin") return;
      resettingNormalAp = true;
      normalApActionStatus.textContent = "";
      updateNormalApControls();
      let run = normalApRun;
      try {
        if (!run?.active || !run.job) {
          const status = await fetch(COMMANDS_ENDPOINT, { cache: "no-store" });
          if (!status.ok) throw new Error("정상 AP 상태를 조회할 수 없습니다.");
          const info = await status.json();
          if (!info.enabled || !Object.hasOwn(info, "normal_ap_job")) {
            throw new Error("브리지에서 정상 AP 작업을 확인할 수 없습니다.");
          }
          if (!info.normal_ap_job) {
            clearNormalApProgress("추적 중인 정상 AP가 없어 진행 표시를 초기화했습니다.");
            return;
          }
          restoreNormalApJob(info.normal_ap_job);
          run = normalApRun;
        }
        run.stopping = true;
        updateNormalApControls();
        const res = await fetch(`/api/normal-ap/stop?job=${encodeURIComponent(run.job)}`, { method: "POST" });
        const result = await res.json();
        if (!res.ok || !result.ok) throw new Error(result.error || "정상 AP 종료 요청에 실패했습니다.");
      } catch (error) {
        if (run && run !== normalApRun) return;
        if (run) run.stopping = false;
        normalApActionStatus.textContent = error.message;
      } finally {
        resettingNormalAp = false;
        updateNormalApControls();
      }
    });

    async function runCommand(cmd, observedRun) {
      if (running) return;
      if (state.scenarioId === "evil-twin" && /^(ap|bash evil_twin\/lab_victim_ap\.sh)$/.test(cmd.trim())) {
        if (normalApRun?.active) {
          normalApActionStatus.textContent = "정상 AP가 이미 실행 중입니다.";
          return;
        }
        normalApRun = { active: true };
        observedRun = normalApRun;
        cmd = "ap --dashboard wlan1";
      }
      const core = cmd.trim().replace(/^sudo\s+/, "");
      const isEvilAttack = state.scenarioId === "evil-twin" && /^(attack|bash evil_twin\/et_sniffing_attack\.sh)(\s|$)/.test(core);
      if (isEvilAttack && (!normalApRun?.baseline || !normalApRun.active || normalApRun.logUnavailable)) {
        normalApActionStatus.textContent = "정상 AP와 휴대폰의 인터넷 연결을 확인하고 정상 기준을 저장한 뒤 공격을 시작하세요.";
        return;
      }
      running = true;
      input.disabled = true;
      sendBtn.disabled = true;
      updateNormalApControls();
      const ref = appendEntry(cmd);
      try {
        const res = await fetch(EXEC_ENDPOINT, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ command: cmd, scenario: ref.entry.dataset.consoleScenario }),
        });
        let data;
        try {
          data = await res.json();
        } catch (e) {
          data = { ok: false, error: "서버 응답을 해석할 수 없습니다 (" + res.status + ")" };
        }
        if (data && data.ok && data.job) {
          if (isEvilAttack) {
            normalApRun.attackAt = Date.now();
            normalApRun.attackJob = data.job;
            normalApRun.attackRunning = true;
            // Pre-attack device observations cannot establish post-attack connectivity.
            normalApRun.phone = null;
            evilPractice.addEvent(normalApRun, normalApRun.attackAt, "공격 실행 명령 접수", "브리지 작업 등록 · 가짜 AP 동작 여부는 관측 증거로 확인");
          }
          if (observedRun) observedRun.job = data.job;
          streamJob(ref, data, observedRun);
        } else {
          fillEntry(ref, data);
          if (observedRun) observedRun.active = false;
        }
        if (data && data.ok && !observedRun) markRan(cmd, ref.entry.dataset.consoleScenario);
      } catch (err) {
        fillEntry(ref, { ok: false, error: "브리지 서버에 연결할 수 없습니다." });
        if (observedRun) observedRun.active = false;
      } finally {
        running = false;
        input.disabled = false;
        sendBtn.disabled = false;
        updateNormalApControls();
        if (!observedRun) input.focus();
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
      b.addEventListener("click", () => runOrFill(token));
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
      { key: "ap", stage: "setup", name: "정상 AP", title: "① 인터넷을 공유하는 정상 AP 생성",
        desc: "오른쪽 정상 AP 생성 버튼을 누르고 실제 준비 로그를 확인하세요. 접속 정보는 칼리의 AP 정보 창에서 확인합니다.",
        status: () => normalApRun?.ap ? "정상 AP 준비 로그 확인" : "정상 AP 준비 대기", done: () => !!normalApRun?.ap },
      { key: "phone", stage: "setup", name: "휴대폰 접속", title: "② 정상 AP에 휴대폰 연결",
        desc: "휴대폰 연결과 DHCP IP 임대를 확인하세요. 모바일 데이터를 끄고 Wi-Fi로 웹페이지가 열리는지 직접 확인합니다.",
        status: () => normalApRun?.client?.connected ? "접속 관측 · IP와 인터넷 확인" : "휴대폰 접속 대기",
        done: () => !!(normalApRun?.client?.connected && normalApRun.leases?.[normalApRun.client.mac]) },
      { key: "baseline", stage: "setup", name: "정상 기준", title: "③ 정상 상태 저장",
        desc: "휴대폰 인터넷 확인 결과를 기록하고 정상 상태 저장 버튼을 누르세요. 공격 전 캡처도 별도 센서로 남길 수 있습니다.",
        status: () => normalApRun?.baseline ? "기준 저장 완료" : "기준 저장 대기", done: () => !!normalApRun?.baseline },
      { key: "attack", stage: "attack", name: "공격 실행", title: "④ 직접 공격 시작",
        desc: "오른쪽 공격 시작 버튼을 누르세요. 명령 접수와 가짜 AP의 실제 관측은 각각 표시됩니다.",
        actions: [{ cmd: "attack", desc: "Evil Twin 실행" }],
        status: () => normalApRun?.attackAt ? "공격 명령 접수 · 관측 결과 확인" : "실행 대기", done: () => !!normalApRun?.attackAt },
      { key: "compare", stage: "detect", name: "변화 비교", title: "⑤ 정상 기준과 공격 이후 비교",
        desc: "별도 센서로 capture --interface wlan2 실행 후 detect <pcap 경로> --scenario evil-twin 으로 분석하세요. 휴대폰 상태도 다시 기록합니다. 다른 AP 발견과 실제 연결 여부를 구분하세요.",
        actions: [{ cmd: "detect", desc: "센서 PCAP 분석" }, { cmd: "stop", desc: "공격 중지 · 정상 AP 유지" }],
        status: () => "전후 비교표와 근거 타임라인에서 변화를 확인하세요.", done: () => false }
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

    const TRACKS = {
      evil: { label: "Evil Twin (스니핑)", steps: STEPS_EVIL },
      beacon: { label: "Beacon Flood", steps: STEPS_BEACON }
    };

    // 현재 상태로부터 진행 중인 트랙을 추정. 아직 아무 것도 안 했으면 null.
    function chooseTrack(state) {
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
      const defaultTrack = { "evil-twin": "evil", "beacon-flood": "beacon" }[state.scenarioId];
      const selectedTrack = forceTrack || defaultTrack;
      const guideScenario = { evil: "evil-twin", beacon: "beacon-flood" }[selectedTrack] || state.scenarioId;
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
      const mHelp = low.match(/^(?:help|도움말|\?)\s+(evil|beacon)$/);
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
      if (info.normal_ap_job && !normalApRun) {
        restoreNormalApJob(info.normal_ap_job);
      }
      updateNormalApControls();
      input.placeholder = info.report_only ? "report (저장된 탐지 결과)" : "명령 입력 (예: help)";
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
