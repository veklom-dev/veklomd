import {
  EDGE_API_BASE,
  VeklomActivityCue,
  getLocale,
  mountVeklomKit,
} from "./kit/veklom-ecosystem-kit.js";

const COPY = {
  "en-CA": {
    eyebrow: "VEKLOM INC. · CBCA #1846466-9 · APACHE-2.0 RUST DAEMON",
    title: 'Local capability enforcement in Rust — <span class="vk-accent">CAPPO leases &amp; shadow-RCU policy cache.</span>',
    lead: "veklomd is Veklom Inc.’s open-source Rust capability daemon enforcing fail-closed admission control, Win32/TPM qualification, CBOR/RFC 8785 JCS Merkle logs, and zero-copy SHM ring telemetry before agents touch local OS resources.",
    ctaDemo: "Test CAPPO Lease Gate ↓",
    ctaDl: "Cargo Build & Download",
    ctaJoin: "Sign Up & Join",
    demoKicker: "CAPPO LEASE & ADMISSION SIMULATOR",
    demoSub: "Simulate Rust shadow-RCU admission, JCS receipt hashing & Edge verification",
    lblCap: "Requested Capability",
    lblTtl: "Jittered Lease TTL (sec)",
    btnAdmit: "Evaluate Admission + Seal Edge",
    btnDeny: "Test Restricted Escalation (423)",
    outLabel: "Daemon Admission & CBOR/JCS Digest",
  },
  "fr-CA": {
    eyebrow: "VEKLOM INC. · LCSA #1846466-9 · DÉMON RUST APACHE-2.0",
    title: 'Application locale des capacités en Rust — <span class="vk-accent">baux CAPPO et cache RCU fantôme.</span>',
    lead: "veklomd est le démon Rust ouvert de Veklom Inc. imposant le contrôle d’admission à sécurité intégrée, la qualification TPM/Win32, les journaux Merkle CBOR/RFC 8785 et la télémétrie en mémoire partagée avant tout accès système.",
    ctaDemo: "Tester le portail CAPPO ↓",
    ctaDl: "Compiler avec Cargo",
    ctaJoin: "S’inscrire et adhérer",
    demoKicker: "SIMULATEUR DE BAIL CAPPO ET D’ADMISSION",
    demoSub: "Simulez l’admission RCU en Rust, le hachage JCS et la vérification Edge",
    lblCap: "Capacité demandée",
    lblTtl: "Durée du bail avec gigue (s)",
    btnAdmit: "Évaluer l’admission et sceller sur Edge",
    btnDeny: "Tester une escalade interdite (423)",
    outLabel: "Décision d’admission et empreinte CBOR/JCS",
  },
};

mountVeklomKit({
  header: "#vk-header",
  telemetry: "#vk-telemetry",
  downloads: "#vk-downloads",
  metering: "#vk-metering",
  monetization: "#vk-monetization",
  footer: "#vk-footer",
  activeProduct: "daemon",
  productLabel: "Veklomd Daemon",
  repo: "veklomd",
  packageName: "veklomd (Rust / Apache-2.0) · daemon.veklom.com",
  cliCommand: "git clone https://github.com/veklom-dev/veklomd.git",
  quickstartCmd: "cargo test --release && cargo run --bin veklomd -- --doctor",
});

function syncCopy() {
  const c = COPY[getLocale()];
  const setText = (id, v) => { const n = document.getElementById(id); if (n) n.textContent = v; };
  const setHtml = (id, v) => { const n = document.getElementById(id); if (n) n.innerHTML = v; };
  setText("p-eyebrow", c.eyebrow);
  setHtml("p-title", c.title);
  setText("p-lead", c.lead);
  setText("p-cta-demo", c.ctaDemo);
  setText("p-cta-dl", c.ctaDl);
  setText("p-cta-join", c.ctaJoin);
  setText("p-demo-kicker", c.demoKicker);
  setText("p-demo-sub", c.demoSub);
  setText("lbl-cap", c.lblCap);
  setText("lbl-ttl", c.lblTtl);
  setText("btn-admit", c.btnAdmit);
  setText("btn-deny", c.btnDeny);
  setText("p-out-label", c.outLabel);
}

const cue = new VeklomActivityCue({
  kind: "authority",
  condition: "present",
  liveness: "healthy",
  showToken: true,
  container: document.getElementById("p-demo-cue"),
});
const outEl = document.getElementById("p-demo-out");

async function runAdmission(forceDeny = false) {
  const cap = forceDeny ? "win32.raw_memory" : (document.getElementById("dm-cap")?.value || "fs.read.workspace");
  const ttl = Number(document.getElementById("dm-ttl")?.value || 60);
  const restricted = cap === "win32.raw_memory";
  const jitter = Math.round((Math.random() - 0.5) * 4);
  const lease = {
    daemon: "veklomd-cappo-v0.7",
    capability: cap,
    effectiveTtlSec: Math.max(5, ttl + jitter),
    shadowRcuHit: true,
    decision: restricted ? "DENY_HTTP_423_ESTOP" : "ALLOW_JIT_LEASE",
    costOnDenial: "$0.00",
  };
  cue.setState({ condition: "active", liveness: "healthy" });
  outEl.textContent = "Evaluating CAPPO admission and sealing JCS receipt on Edge...";
  try {
    const res = await fetch(`${EDGE_API_BASE}/api/v1/fabric/offload`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ items: [{ id: "veklomd-cappo", payloadText: JSON.stringify(lease), windowSize: 64 }] }),
    });
    const edgeData = await res.json();
    cue.setState({ condition: restricted ? "failed" : res.ok ? "verified" : "degraded", liveness: "healthy" });
    outEl.textContent = JSON.stringify({
      httpStatus: restricted ? 423 : res.status,
      lease,
      edgeReceipt: edgeData?.items?.[0] ?? edgeData,
    }, null, 2);
  } catch (err) {
    cue.setState({ condition: "degraded", liveness: "waiting" });
    outEl.textContent = JSON.stringify({ lease, edgeError: String(err) }, null, 2);
  }
}

document.getElementById("btn-admit")?.addEventListener("click", () => runAdmission(false));
document.getElementById("btn-deny")?.addEventListener("click", () => runAdmission(true));
syncCopy();
window.addEventListener("veklom:langchange", syncCopy);
