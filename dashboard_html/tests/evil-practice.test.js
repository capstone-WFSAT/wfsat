const {test} = require("node:test");
const assert = require("node:assert/strict");
const {view, render, visibleFrames} = require("../evil-practice.js");
const real = "02:00:00:00:00:01", other = "02:00:00:00:00:03";
function session() { return {active: true, evidence: {normal_bssid: real, aps: [{bssid: real, ssid: "test_lab", ssid_raw: "74657374", security: "RSN"}], client: {aps: {[real]: {association_status: 0, data_at: 1000, data: 4, data_ref: "radio:8"}}}}}; }
test("host ready alone never establishes a packet normal AP", () => {assert.equal(view({host_ready: {normal_ap: real}}).normal, undefined);});
test("same-name alternate AP is a candidate and does not move victim", () => {
  const s = session(); s.evidence.aps.push({bssid: other, ssid: "test_\u200blab", ssid_raw: "74657374e2808b", security: "OPEN"});
  const result = view(s); assert.equal(result.actual, real); assert.equal(result.others.length, 1);
  assert.match(result.findings[0].text, /SSID 원본/); assert.match(result.findings[0].interpretation, /정상 다중 AP/);
});
test("association response alone remains unconfirmed data path", () => {const s = session(); delete s.evidence.client.aps[real].data_at; const v = view(s); assert.equal(v.actual, undefined); assert.match(v.connection, /데이터 미확인/);});
test("disconnect invalidates earlier normal data observation", () => {const s = session(); s.evidence.client.aps[real].disconnect_at = 1100; assert.equal(view(s).actual, undefined); assert.match(view(s).connection, /연결 해제/);});
test("newer victim data can identify the alternate radio path", () => {const s = session(); s.evidence.client.aps[other] = {data_at: 2000, data: 1, data_ref: "radio:20"}; assert.equal(view(s).actual, other); assert.equal(view(s).findings[0].ref, "radio:20");});
test("no packets means unknown, not a success flag", () => {const v = view(null); assert.equal(v.baseline, undefined); assert.equal(v.external, undefined); assert.equal(v.stage, 0);});

test("automatic view caps disconnects at ten while retaining other frames and raw access", () => {
  const e = {frames: Array.from({length: 30}, (_, n) => ({id: `radio:${n}`, type: 0, subtype: 12}))};
  const association = {id: "radio:assoc", type: 0, subtype: 1};
  e.frames.splice(2, 0, association);
  const shown = visibleFrames(e, "all");
  assert.equal(shown.length, 11);
  assert.ok(shown.includes(association));
  assert.deepEqual(shown.slice(1).map((f) => f.id), e.frames.slice(-10).map((f) => f.id));
  assert.equal(visibleFrames(e, "raw").length, 31);
  assert.equal(visibleFrames(e, "disconnect").length, 10);
  assert.equal(e.frames.length, 31);
});

function documentStub() {
  const nodes = new Map(), listeners = {};
  return {listeners, addEventListener: (event, callback) => {listeners[event] = callback;},
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, {textContent: "", innerHTML: "", classList: {toggle() {}}, querySelectorAll: () => [], scrollIntoView() {}});
      return nodes.get(id);
    }
  };
}
test("inspector pins the selected fields through rollover and clears them for a new session", () => {
  const doc = documentStub();
  const p = {id: "radio:100", source: "radio", file: "radio.pcapng", frame: 100, time: 1000, label: "Deauthentication", type: 0, subtype: 12, fields: {"frame.number": "100", "wlan.fixed.reason_code": "7"}};
  const s = {id: "pin-test", evidence: {frames: [p]}};
  render(doc, s, true);
  doc.getElementById("evilPacketInspector").open = false;
  doc.listeners.click({target: {closest: (selector) => selector === "[data-packet-ref]" ? {dataset: {packetRef: p.id}} : null}});
  const detail = doc.getElementById("evilPacketDetail").innerHTML;
  assert.match(detail, /wlan.fixed.reason_code/);
  assert.equal(doc.getElementById("evilPacketInspector").open, true);
  render(doc, {...s, evidence: {frames: []}}, true);
  assert.equal(doc.getElementById("evilPacketDetail").innerHTML, detail);
  assert.match(doc.getElementById("evilPacketDetailTitle").textContent, /#100/);
  render(doc, {...s, id: "next-session", evidence: {frames: []}}, true);
  assert.equal(doc.getElementById("evilPacketDetail").innerHTML, "");
});

test("historical association evidence can be inspected outside the recent window", () => {
  const doc = documentStub();
  render(doc, {id: "association-test", evidence: {frames: [], association_frames: [{id: "radio:3", frame: 3, fields: {"wlan.fixed.status_code": "0"}}]}}, true);
  doc.listeners.click({target: {closest: (selector) => selector === "[data-packet-ref]" ? {dataset: {packetRef: "radio:3"}} : null}});
  assert.match(doc.getElementById("evilPacketDetail").innerHTML, /wlan.fixed.status_code/);
});
