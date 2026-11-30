const { test } = require("node:test");
const assert = require("node:assert/strict");
const model = require("../evil-practice.js");
const real = "02:00:00:00:00:01", phone = "02:00:00:00:00:02", other = "02:00:00:00:00:03";
function normal() {
  const run = { active: true };
  model.recordLine(run, `WFSAT-NET\t1000\t192.168.50.1\teth0\t1`);
  model.recordLine(run, `WFSAT-AP\tready\t1100\t${real}\t6\ttest_lab`);
  model.recordLine(run, `WFSAT-AP\tCONNECTED\t1200\t${phone}`);
  model.recordLine(run, `WFSAT-LEASE\t1300\t${phone}\t192.168.50.50`);
  return run;
}
test("NAT configuration alone cannot establish phone internet or save a baseline", () => {
  const run = normal();
  assert.equal(model.derive(run).canSave, false);
  run.phone = { at: 1400, internet: "online" };
  assert.equal(model.derive(run).canSave, true);
  run.logUnavailable = true;
  assert.equal(model.derive(run).canSave, false);
});
test("DHCP leases are associated with the tracked phone, even if read before CONNECTED", () => {
  const run = normal();
  assert.equal(model.derive(run).ip, "192.168.50.50");
  model.recordLine(run, `WFSAT-LEASE\t1400\t${other}\t192.168.50.60`);
  assert.equal(model.derive(run).ip, "192.168.50.50");
});
test("old captures and unrelated clients do not become current attack evidence", () => {
  const run = normal();
  const data = { ap_table: [{ ssid: "test_lab", bssid: other, last_seen_ms: 500 }], association_timeline: { frames: [
    { client: phone, bssid: other, timestamp_ms: 500, event: "association_response", status: 0 },
    { client: other, bssid: other, timestamp_ms: 1500, event: "association_response", status: 0 }
  ] } };
  assert.equal(model.derive(run, data).others.length, 0);
  assert.equal(model.derive(run, data).alternate.length, 0);
});
test("matching zero-width SSIDs are compared, without assuming phone migration", () => {
  const run = normal();
  const data = { ap_table: [{ ssid: "test_\u200blab", bssid: other, last_seen_ms: 1500 }] };
  assert.equal(model.derive(run, data).others.length, 1);
  assert.equal(model.derive(run, data).connection, "정상 AP 연결 관측");
});
test("AP acceptance is not proof of a completed phone connection", () => {
  const run = normal();
  model.recordLine(run, `WFSAT-AP\tDISCONNECTED\t1400\t${phone}`);
  const frame = { client: phone, bssid: other, timestamp_ms: 1600, event: "association_response", status: 0 };
  const result = model.derive(run, { association_timeline: { frames: [frame] } });
  assert.equal(result.accepted, true);
  assert.match(result.connection, /실제 연결 미확인/);
  assert.equal(result.canSave, false);
});
test("reconnection needs a new internet confirmation before saving", () => {
  const run = normal();
  run.phone = { at: 1400, internet: "online" };
  model.recordLine(run, `WFSAT-AP\tDISCONNECTED\t1500\t${phone}`);
  model.recordLine(run, `WFSAT-AP\tCONNECTED\t1600\t${phone}`);
  assert.equal(model.derive(run).canSave, false);
});
test("replayed logs deduplicate history and preserve the newest connection state", () => {
  const run = normal();
  const count = run.history.length;
  model.recordLine(run, `WFSAT-AP\tCONNECTED\t1200\t${phone}`);
  assert.equal(run.history.length, count);
  model.recordLine(run, `WFSAT-AP\tDISCONNECTED\t2000\t${phone}`);
  model.recordLine(run, `WFSAT-AP\tCONNECTED\t1500\t${phone}`);
  assert.equal(run.client.connected, false);
});
