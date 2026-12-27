// RCPT-1410 Double-Buffered SharedArrayBuffer + Atomics SPSC Producer Worker
// Layout (Int32 control header + 2 alternating Float32 telemetry banks):
//   ctrl[0] = activeBank (0 or 1)
//   ctrl[1] = seqCounter (even = stable, odd = writer active)
//   ctrl[2] = totalSwaps
//   ctrl[3] = lastSwapNs (rounded integer nanoseconds)
//   bank0 / bank1 = Float32Array(256) ring of live host telemetry samples

let ctrl = null;
let banks = [null, null];
let writeCursor = 0;
let lastRamPct = 0;
let lastRssMb = 0;
let lastFreeGb = 0;
let timer = null;

function pushSample(ramPct, rssMb, freeGb) {
  if (!ctrl) return;
  const t0 = performance.now();
  const curBank = Atomics.load(ctrl, 0);
  const nextBank = curBank ^ 1;
  const target = banks[nextBank];

  // Copy previous bank state into inactive bank + append latest real host sample
  target.set(banks[curBank]);
  target[writeCursor % 256] = ramPct;
  target[128 + (writeCursor % 128)] = rssMb;
  target[254] = freeGb;
  target[255] = writeCursor;
  writeCursor += 1;

  // Seqlock-style atomic swap: odd -> write -> even -> flip activeBank
  const seq = Atomics.load(ctrl, 1);
  Atomics.store(ctrl, 1, seq + 1);
  Atomics.store(ctrl, 0, nextBank);
  Atomics.store(ctrl, 1, seq + 2);
  Atomics.add(ctrl, 2, 1);
  const elapsedNs = Math.max(100, Math.round((performance.now() - t0) * 1_000_000));
  Atomics.store(ctrl, 3, elapsedNs);
}

self.onmessage = (e) => {
  const msg = e.data || {};
  if (msg.type === 'init' && msg.sab) {
    ctrl = new Int32Array(msg.sab, 0, 8);
    banks = [
      new Float32Array(msg.sab, 32, 256),
      new Float32Array(msg.sab, 32 + 256 * 4, 256)
    ];
    Atomics.store(ctrl, 0, 0);
    Atomics.store(ctrl, 1, 0);
    Atomics.store(ctrl, 2, 0);
    Atomics.store(ctrl, 3, 0);
    self.postMessage({ type: 'ready', sabBytes: msg.sab.byteLength });
  } else if (msg.type === 'telemetry') {
    lastRamPct = Number(msg.ramPct) || 0;
    lastRssMb = Number(msg.rssMb) || 0;
    lastFreeGb = Number(msg.freeGb) || 0;
    pushSample(lastRamPct, lastRssMb, lastFreeGb);
    if (!timer) {
      // Keep zero-copy heartbeat ticking cleanly with the latest real host measurement
      timer = setInterval(() => {
        if (lastRamPct > 0 || lastRssMb > 0) {
          pushSample(lastRamPct, lastRssMb, lastFreeGb);
        }
      }, 250);
    }
  } else if (msg.type === 'burst_bench') {
    const count = Math.min(20000, Number(msg.count) || 10000);
    const t0 = performance.now();
    for (let i = 0; i < count; i++) {
      pushSample(lastRamPct || 85, lastRssMb || 12, lastFreeGb || 2.1);
    }
    const elapsedMs = performance.now() - t0;
    self.postMessage({
      type: 'burst_result',
      count,
      elapsedMs: Number(elapsedMs.toFixed(2)),
      opsPerSec: Math.round(count / (elapsedMs / 1000))
    });
  }
};
