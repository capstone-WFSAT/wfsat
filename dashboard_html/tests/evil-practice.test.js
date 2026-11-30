const {test} = require("node:test");
const assert = require("node:assert/strict");
const {view} = require("../evil-practice.js");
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
