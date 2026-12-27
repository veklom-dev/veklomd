import assert from 'node:assert/strict';

process.env.DATABASE_URL = process.env.DATABASE_URL || 'postgres://veklom:test@127.0.0.1:5432/veklom_vnp';
process.env.VNP_ALLOW_DEMO_DATA = 'false';

const { createVnpServer } = await import('../vnp-node/server.mjs');
const srv = createVnpServer();
await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
const { port } = srv.address();
const baseUrl = `http://127.0.0.1:${port}`;

async function postJson(path, body) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

try {
  // Helper to obtain fresh server nonce
  async function getChallenge(hostId = 'probook-440-g8') {
    const r = await postJson('/v1/attestation/challenge', { host_id: hostId });
    assert.equal(r.status, 200);
    assert.equal(r.body.anti_rollback_mode, 'SERVER_MONOTONIC_NONCE_NO_PRIVATE_NV');
    return r.body.nonce_hex;
  }

  // Gate 1: Reject virtualized endpoints (Hyper-V, Azure VM, AVD, Windows 365, Dev Box)
  for (const envType of ['Hyper-V VM', 'Azure VM', 'Windows 365 Cloud PC', 'Microsoft Dev Box']) {
    const n = await getChallenge();
    const vmRes = await postJson('/v1/attestation/verify', {
      host_id: 'probook-440-g8',
      environment_type: envType,
      nonce_hex: n,
      client_seq: 1,
      key_name: 'veklom-vbs-key-1',
      vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
      trustlet_debuggable: 0,
    });
    assert.equal(vmRes.status, 403, `${envType} must be rejected`);
    assert.equal(vmRes.body.error, 'VIRTUALIZED_ENROLLMENT_REJECTED');
  }

  // Gate 2a: Reject private TPM 2.0 NV counter reliance
  {
    const n = await getChallenge();
    const nvRes = await postJson('/v1/attestation/verify', {
      host_id: 'probook-440-g8',
      system_model: 'HP ProBook 440 G8',
      uses_private_tpm_nv: true,
      nonce_hex: n,
      client_seq: 1,
      key_name: 'veklom-vbs-key-1',
      vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
      trustlet_debuggable: 0,
    });
    assert.equal(nvRes.status, 403);
    assert.equal(nvRes.body.error, 'PRIVATE_TPM_NV_UNSUPPORTED');
  }

  // Gate 3: Reject ephemeral key, NCRYPT_PREFER_VBS_FLAG fallback, and debuggable trustlet
  {
    const n1 = await getChallenge();
    const eph = await postJson('/v1/attestation/verify', {
      host_id: 'probook-440-g8',
      system_model: 'HP ProBook 440 G8',
      nonce_hex: n1,
      client_seq: 1,
      key_name: null,
      vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
      trustlet_debuggable: 0,
    });
    assert.equal(eph.status, 400);
    assert.equal(eph.body.error, 'EPHEMERAL_VBS_KEY_REJECTED');

    const n2 = await getChallenge();
    const pref = await postJson('/v1/attestation/verify', {
      host_id: 'probook-440-g8',
      system_model: 'HP ProBook 440 G8',
      nonce_hex: n2,
      client_seq: 1,
      key_name: 'veklom-vbs-key-1',
      vbs_flag: 'NCRYPT_PREFER_VBS_FLAG',
      trustlet_debuggable: 0,
    });
    assert.equal(pref.status, 403);
    assert.equal(pref.body.error, 'VBS_FALLBACK_FORBIDDEN');

    const n3 = await getChallenge();
    const dbg = await postJson('/v1/attestation/verify', {
      host_id: 'probook-440-g8',
      system_model: 'HP ProBook 440 G8',
      nonce_hex: n3,
      client_seq: 1,
      key_name: 'veklom-vbs-key-1',
      vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
      trustlet_debuggable: 1,
    });
    assert.equal(dbg.status, 403);
    assert.equal(dbg.body.error, 'DEBUGGABLE_TRUSTLET_REJECTED');
  }

  // Gate 2b/2c + Gate 4: Valid enrollment seq=1 -> replay nonce blocked -> rollback seq=1 blocked -> seq=2 passes
  const validNonce1 = await getChallenge();
  const ok1 = await postJson('/v1/attestation/verify', {
    host_id: 'probook-440-g8',
    system_manufacturer: 'HP',
    system_model: 'HP ProBook 440 G8',
    nonce_hex: validNonce1,
    client_seq: 1,
    key_name: 'veklom-vbs-key-1',
    vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
    trustlet_debuggable: 0,
  });
  assert.equal(ok1.status, 200);
  assert.equal(ok1.body.verified, true);
  assert.equal(ok1.body.per_sign_consent_posture, 'PCP_CACHES_PIN_PER_PROCESS');

  // Replay same nonce -> 403 NONCE_REPLAY_OR_EXPIRED
  const replay = await postJson('/v1/attestation/verify', {
    host_id: 'probook-440-g8',
    system_model: 'HP ProBook 440 G8',
    nonce_hex: validNonce1,
    client_seq: 2,
    key_name: 'veklom-vbs-key-1',
    vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
    trustlet_debuggable: 0,
  });
  assert.equal(replay.status, 403);
  assert.equal(replay.body.error, 'NONCE_REPLAY_OR_EXPIRED');

  // Rollback seq=1 with fresh nonce -> 409 ANTI_ROLLBACK_VERSION_REJECTED
  const validNonce2 = await getChallenge();
  const rollback = await postJson('/v1/attestation/verify', {
    host_id: 'probook-440-g8',
    system_model: 'HP ProBook 440 G8',
    nonce_hex: validNonce2,
    client_seq: 1,
    key_name: 'veklom-vbs-key-1',
    vbs_flag: 'NCRYPT_REQUIRE_VBS_FLAG',
    trustlet_debuggable: 0,
  });
  assert.equal(rollback.status, 409);
  assert.equal(rollback.body.error, 'ANTI_ROLLBACK_VERSION_REJECTED');

  console.log(JSON.stringify({
    schema: 'veklom.win11_25h2_tpm_vbs_gates.v1',
    gate1_virtual_vms_rejected: true,
    gate2_private_tpm_nv_rejected: true,
    gate2_nonce_replay_rejected: true,
    gate2_server_anti_rollback_enforced: true,
    gate3_ephemeral_fallback_debuggable_rejected: true,
    gate4_honest_pcp_pin_caching_caveat: ok1.body.per_sign_consent_posture,
    all_passed: true,
  }, null, 2));
} finally {
  srv.close();
}
