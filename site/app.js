(function () {
  "use strict";

  const FLOW_META = {
    video: {
      panelTabId: "flow-tab-video",
      steps: [
        {
          pill: "00:00 Intro",
          time: 0,
          caption: "40-second walkthrough captured from the real compiled k-mosaic-cli and k-mosaic-tui (first-party kTerminalUI) v3.0.1 binaries with synthesized stereo SFX."
        },
        {
          pill: "00:05 Hardened CLI",
          time: 4.6,
          caption: "Category 5 ML-KEM-1024 + HQC-256 keygen (0600 atomic SK), KMOS3-Envelope seal with AAD, and 32 B Wire v5 header inspection."
        },
        {
          pill: "00:18 TUI Vault & Open",
          time: 17.8,
          caption: "k-mosaic-tui inspects vault.sk reading 16 B only (never the master seed), context-jumps with [o] to auto-pair vault.sk + ledger.kmos, and decrypts in-place."
        },
        {
          pill: "00:26 FIPS Verify & Policy",
          time: 26.0,
          caption: "Explicit-key streaming FIPS 204+205 verification showing the trusted key SHA-256 fingerprint, followed by live suite.Policy enforcement toggling NIST L5 and Finalized FIPS Only."
        }
      ]
    },
    kem: {
      panelTabId: "flow-tab-kem",
      steps: [
        {
          pill: "1. Wire v5 Gate",
          caption: "Wire Format v5 validates magic bytes, SuiteID against suite.Policy, exact payload length, FIPS 203 < 3329 canonicality, and zero HQC padding bits before touching any secret key."
        },
        {
          pill: "2. Orthogonal Legs",
          caption: "Encapsulate and Decapsulate execute strictly orthogonal hard-problem families in parallel: Leg 1 Lattice (ML-KEM-1024 k=4 or plain-LWE FrodoKEM-1344-AES) + Leg 2 Quasi-Cyclic Code (HQC-256)."
        },
        {
          pill: "3. D-SKEM DualPRF",
          caption: "Dual-Hash Split-Key PRF combines ss1 and ss2 via stack-pad HMAC-SHA-512 XOR keyed SHAKE256, binding the 16 B header, 128 B DualHash(pk), and 128 B DualHash(ct) into K64."
        },
        {
          pill: "4. CMT-4 Envelope",
          caption: "KMOS3-Envelope encrypts with AES-256-GCM and appends a Chan-Rogaway Dual-Hash CTX key-commitment tag (48 B L3 / 64 B L5). Open executes both GCM and CTX checks unconditionally."
        }
      ]
    },
    sig: {
      panelTabId: "flow-tab-sig",
      steps: [
        {
          pill: "1. Streaming DualHash",
          caption: "SignStream and VerifyStreamErr hash salt[48|64] || context || message in a single pass through SHA-512 || SHA3-512, producing 128 B mu0 and a full 128 B BUFF commitment tag."
        },
        {
          pill: "2. ML-DSA (SHAKE)",
          caption: "Inner Leg 1 signs mu0 with finalized NIST FIPS 204 ML-DSA-65/87 (Module-LWE/SIS over SHAKE) using hedged randomness derived from prfKey || CSPRNG || pkHash || salt || mu0."
        },
        {
          pill: "3. SLH-DSA (SHA-2)",
          caption: "Outer Leg 2 chains mu1 = DualHash(hdr, pkHash, mu0, DualHash(sig1)) and signs with finalized NIST FIPS 205 SLH-DSA-SHA2 using bounded parallel SHA-256/SHA-512 trees (up to 3.87x on 4 cores)."
        },
        {
          pill: "4. Verify-After-Sign",
          caption: "Mandatory Verify-After-Sign runs full verification (BUFF -> ML-DSA -> SLH-DSA-SHA2) before releasing the signature—wiping the output and returning ErrFaultDetected on any fault."
        }
      ]
    }
  };

  const SUITES = [
    {
      id: "0x0101",
      name: "KMOS3-KEM-L3-FAST",
      kind: "kem",
      cat: 3,
      status: "pre-fips-pinned",
      finalized: false,
      nostruct: false,
      isDefault: false,
      legs: "ML-KEM-768 (FIPS 203) + HQC-192 (v2024-02-23)",
      pk: "5,722 B",
      ctOrSig: "10,082 B",
      sk: "208 B",
      latency4c: "3.71 / 5.95 ms",
      wireLayout: "Header[16] || ML-KEM-768 CT[1,088] || HQC-192 CT[8,978]  (Envelope wraps with EnvHeader[16] + c_gcm + GCM Tag[16] + CTX Tag[48])",
      summary: "Low-latency Category 3 orthogonal KEM pairing Go 1.24 stdlib Module-LWE with constant-time quasi-cyclic binary codes.",
      policyCode: "ek, dk, err := kem.GenerateKey(suite.KEM_L3_FAST)"
    },
    {
      id: "0x0102",
      name: "KMOS3-KEM-L5-STD",
      kind: "kem",
      cat: 5,
      status: "pre-fips-pinned",
      finalized: false,
      nostruct: false,
      isDefault: true,
      legs: "ML-KEM-1024 (FIPS 203, k=4) + HQC-256 (v2024-02-23)",
      pk: "8,829 B",
      ctOrSig: "16,005 B",
      sk: "208 B",
      latency4c: "7.07 / 10.31 ms",
      wireLayout: "Header[16] || ML-KEM-1024 CT[1,568] || HQC-256 CT[14,421]  (Envelope wraps with EnvHeader[16] + c_gcm + GCM Tag[16] + CTX Tag[64])",
      summary: "Recommended default Category 5 KEM. Module rank k=4 raises cyclotomic attack scaling while HQC-256 provides independent code-based IND-CCA2 fallback.",
      policyCode: "ek, dk, err := kem.GenerateKey(suite.KEM_L5_STD)"
    },
    {
      id: "0x0103",
      name: "KMOS3-KEM-L5-NOSTRUCT",
      kind: "kem",
      cat: 5,
      status: "pre-fips-pinned",
      finalized: false,
      nostruct: true,
      isDefault: false,
      legs: "FrodoKEM-1344-AES (ISO 2026) + HQC-256 (v2024-02-23)",
      pk: "28,781 B",
      ctOrSig: "36,133 B",
      sk: "208 B",
      latency4c: "24.47 / 28.09 ms",
      wireLayout: "Header[16] || FrodoKEM-1344-AES CT[21,696] || HQC-256 CT[14,421]  (Envelope wraps with EnvHeader[16] + c_gcm + GCM Tag[16] + CTX Tag[64])",
      summary: "Archival Category 5 suite with zero structured cyclotomic lattices. Pairs ISO/IEC 18033-2:2006/Amd 2:2026 plain LWE (AES-NI row-streamed) with HQC-256.",
      policyCode: "ek, dk, err := kem.GenerateKey(suite.KEM_L5_NOSTRUCT)"
    },
    {
      id: "0x0201",
      name: "KMOS3-SIG-L3-FIPS",
      kind: "sig",
      cat: 3,
      status: "finalized",
      finalized: true,
      nostruct: false,
      isDefault: false,
      legs: "ML-DSA-65 (SHAKE) -> SLH-DSA-SHA2-192f (SHA-2)",
      pk: "2,016 B",
      ctOrSig: "39,165 B",
      sk: "208 B",
      latency4c: "33.95 / 5.90 ms",
      wireLayout: "Header[16] || Salt[48] || BUFF DualHash[128] || ML-DSA-65 Sig[3,309] || SLH-DSA-SHA2-192f Sig[35,664]",
      summary: "100% finalized NIST FIPS 204 + FIPS 205 entangled signature with independent hash families (SHAKE vs. SHA-2), streaming support, and Verify-After-Sign.",
      policyCode: "vk, sk, err := sign.GenerateKeyWithPolicy(suite.SIG_L3_FIPS, suite.Policy{FinalizedOnly: true})"
    },
    {
      id: "0x0202",
      name: "KMOS3-SIG-L5-FIPS",
      kind: "sig",
      cat: 5,
      status: "finalized",
      finalized: true,
      nostruct: false,
      isDefault: true,
      legs: "ML-DSA-87 (SHAKE) -> SLH-DSA-SHA2-256f (SHA-2)",
      pk: "2,672 B",
      ctOrSig: "54,691 B",
      sk: "208 B",
      latency4c: "60.85 / 6.33 ms",
      wireLayout: "Header[16] || Salt[64] || BUFF DualHash[128] || ML-DSA-87 Sig[4,627] || SLH-DSA-SHA2-256f Sig[49,856]",
      summary: "Recommended default Category 5 signature suite. 100% finalized NIST FIPS standards, dual hash families, full 128 B BUFF non-repudiation tag.",
      policyCode: "vk, sk, err := sign.GenerateKeyWithPolicy(suite.SIG_L5_FIPS, suite.Policy{MinCategory: 5, FinalizedOnly: true})"
    },
    {
      id: "0x0203",
      name: "KMOS3-SIG-L3-SMALL",
      kind: "sig",
      cat: 3,
      status: "finalized",
      finalized: true,
      nostruct: false,
      isDefault: false,
      legs: "ML-DSA-65 (SHAKE) -> SLH-DSA-SHA2-192s (SHA-2)",
      pk: "2,016 B",
      ctOrSig: "19,725 B",
      sk: "208 B",
      latency4c: "571.93 / 2.31 ms",
      wireLayout: "Header[16] || Salt[48] || BUFF DualHash[128] || ML-DSA-65 Sig[3,309] || SLH-DSA-SHA2-192s Sig[16,224]",
      summary: "Compact 19.3 KiB finalized NIST FIPS signature optimized for ultra-fast 2.31 ms verification in firmware, package release, and CA root signing.",
      policyCode: "vk, sk, err := sign.GenerateKeyWithPolicy(suite.SIG_L3_SMALL, suite.Policy{FinalizedOnly: true})"
    }
  ];

  // Real measured Intel Xeon @ 2.00 GHz (Go 1.24.3, -cpu=1,4) benchmark data
  const BENCH_KEM = [
    {
      name: "KMOS3-KEM-L3-FAST",
      mem: "121–240 KB/op",
      c4: { KeyGen: 1.97, Encaps: 3.71, Decaps: 5.95 },
      c1: { KeyGen: 2.42, Encaps: 4.16, Decaps: 6.04 }
    },
    {
      name: "KMOS3-KEM-L5-STD",
      mem: "196–395 KB/op",
      c4: { KeyGen: 3.57, Encaps: 7.07, Decaps: 10.31 },
      c1: { KeyGen: 3.80, Encaps: 6.77, Decaps: 10.45 }
    },
    {
      name: "KMOS3-KEM-L5-NOSTRUCT",
      mem: "328–438 KB/op",
      c4: { KeyGen: 18.13, Encaps: 24.47, Decaps: 28.09 },
      c1: { KeyGen: 18.60, Encaps: 25.01, Decaps: 27.20 }
    }
  ];

  const BENCH_SIG = [
    {
      name: "KMOS3-SIG-L3-FIPS",
      mem: "26–630 KB/op",
      c4: { KeyGen: 8.85, Sign: 33.95, Verify: 5.90 },
      c1: { KeyGen: 10.49, Sign: 107.13, Verify: 5.91 }
    },
    {
      name: "KMOS3-SIG-L5-FIPS",
      mem: "35–857 KB/op",
      c4: { KeyGen: 8.82, Sign: 60.85, Verify: 6.33 },
      c1: { KeyGen: 14.58, Sign: 205.03, Verify: 6.57 }
    },
    {
      name: "KMOS3-SIG-L3-SMALL",
      mem: "29–368 KB/op",
      c4: { KeyGen: 72.60, Sign: 571.93, Verify: 2.31 },
      c1: { KeyGen: 245.55, Sign: 2214.20, Verify: 2.23 }
    }
  ];

  let activeFilter = "all";
  let expandedSuiteId = "0x0102";
  let activeCores = "c4";
  const copyTimers = new WeakMap();

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, v);
      }
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function announce(msg) {
    const live = document.getElementById("sr-status");
    if (live) {
      live.textContent = msg;
    }
  }

  function setupHeroFlowAnimation() {
    const stage = document.querySelector(".flow-stage");
    if (!stage) return;

    const videoWrap = document.getElementById("hero-video-wrap");
    const promoVideo = document.getElementById("hero-promo-video");
    const svgKem = document.getElementById("flow-svg-kem");
    const svgSig = document.getElementById("flow-svg-sig");
    const canvas = document.getElementById("flow-canvas");
    const modeTabs = Array.from(document.querySelectorAll("[data-flow-mode]"));
    const stepPills = Array.from(document.querySelectorAll("[data-flow-step]"));
    const counter = document.getElementById("flow-step-counter");
    const caption = document.getElementById("flow-caption");
    const playBtn = document.getElementById("flow-toggle-play");

    const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let flowMode = "video";
    let stepIdx = 0;
    let paused = reduceMotion;
    let timerId = null;

    function fmtSec(sec) {
      const s = Math.max(0, Math.floor(sec || 0));
      const m = Math.floor(s / 60);
      const r = s % 60;
      return String(m).padStart(2, "0") + ":" + String(r).padStart(2, "0");
    }

    function applyFlowState() {
      const meta = FLOW_META[flowMode];
      const isVideo = flowMode === "video";
      stage.setAttribute("data-active-step", String(stepIdx));
      stage.classList.toggle("is-paused", !isVideo && paused);

      if (videoWrap) {
        videoWrap.hidden = !isVideo;
      }
      if (canvas) {
        canvas.classList.toggle("is-video", isVideo);
        canvas.setAttribute("aria-labelledby", meta.panelTabId);
      }
      if (!isVideo && promoVideo && !promoVideo.paused) {
        promoVideo.pause();
      }
      if (svgKem && svgSig) {
        svgKem.toggleAttribute("hidden", flowMode !== "kem");
        svgSig.toggleAttribute("hidden", flowMode !== "sig");
      }
      for (const svg of [svgKem, svgSig]) {
        if (!svg) continue;
        if ((isVideo || paused) && typeof svg.pauseAnimations === "function") {
          svg.pauseAnimations();
        } else if (!isVideo && !paused && typeof svg.unpauseAnimations === "function") {
          svg.unpauseAnimations();
        }
      }
      modeTabs.forEach((btn) => {
        const selected = btn.getAttribute("data-flow-mode") === flowMode;
        btn.setAttribute("aria-selected", String(selected));
        btn.setAttribute("tabindex", selected ? "0" : "-1");
      });
      stepPills.forEach((pill, i) => {
        pill.textContent = meta.steps[i].pill;
        pill.setAttribute("aria-pressed", String(i === stepIdx));
      });
      if (counter) {
        if (isVideo) {
          const cur = promoVideo ? promoVideo.currentTime : 0;
          const dur = promoVideo && Number.isFinite(promoVideo.duration) && promoVideo.duration > 0 ? promoVideo.duration : 40;
          counter.textContent = fmtSec(cur) + " / " + fmtSec(dur);
        } else {
          counter.textContent = "Step " + (stepIdx + 1) + " / 4";
        }
      }
      if (caption) {
        caption.textContent = meta.steps[stepIdx].caption;
      }
      if (playBtn) {
        if (isVideo) {
          const playing = Boolean(promoVideo && !promoVideo.paused && !promoVideo.ended);
          playBtn.textContent = playing ? "Pause" : "Play";
          playBtn.setAttribute("aria-pressed", String(playing));
          playBtn.setAttribute("aria-label", playing ? "Pause promo video" : "Play promo video");
        } else {
          playBtn.textContent = paused ? "Play" : "Pause";
          playBtn.setAttribute("aria-pressed", String(paused));
          playBtn.setAttribute("aria-label", paused ? "Play flow animation" : "Pause flow animation");
        }
      }
    }

    function restartTimer() {
      if (timerId) {
        window.clearInterval(timerId);
        timerId = null;
      }
      if (flowMode !== "video" && !paused) {
        timerId = window.setInterval(() => {
          stepIdx = (stepIdx + 1) % 4;
          applyFlowState();
        }, 3200);
      }
    }

    function setMode(mode, moveFocus) {
      if (!FLOW_META[mode]) return;
      flowMode = mode;
      stepIdx = 0;
      applyFlowState();
      restartTimer();
      if (moveFocus) {
        const activeBtn = modeTabs.find((b) => b.getAttribute("data-flow-mode") === mode);
        if (activeBtn) activeBtn.focus();
      }
    }

    modeTabs.forEach((btn) => {
      btn.addEventListener("click", () => setMode(btn.getAttribute("data-flow-mode"), false));
      btn.addEventListener("keydown", (ev) => {
        const idx = modeTabs.indexOf(btn);
        let nextIdx = -1;
        if (ev.key === "ArrowRight") nextIdx = (idx + 1) % modeTabs.length;
        else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + modeTabs.length) % modeTabs.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = modeTabs.length - 1;
        if (nextIdx >= 0) {
          ev.preventDefault();
          setMode(modeTabs[nextIdx].getAttribute("data-flow-mode"), true);
        }
      });
    });

    stepPills.forEach((pill) => {
      pill.addEventListener("click", () => {
        const target = Number(pill.getAttribute("data-flow-step")) || 0;
        stepIdx = target;
        if (flowMode === "video" && promoVideo) {
          const t = FLOW_META.video.steps[target].time || 0;
          promoVideo.currentTime = t;
          promoVideo.play().catch(() => {});
        }
        applyFlowState();
        restartTimer();
      });
    });

    if (playBtn) {
      playBtn.addEventListener("click", () => {
        if (flowMode === "video" && promoVideo) {
          if (promoVideo.paused || promoVideo.ended) {
            promoVideo.play().catch(() => {});
          } else {
            promoVideo.pause();
          }
          applyFlowState();
          return;
        }
        paused = !paused;
        applyFlowState();
        restartTimer();
      });
    }

    if (promoVideo) {
      const syncVideo = () => {
        if (flowMode !== "video") return;
        const t = promoVideo.currentTime || 0;
        const steps = FLOW_META.video.steps;
        let idx = 0;
        for (let i = 0; i < steps.length; i++) {
          if (t >= steps[i].time - 0.15) idx = i;
        }
        stepIdx = idx;
        applyFlowState();
      };
      promoVideo.addEventListener("timeupdate", syncVideo);
      promoVideo.addEventListener("play", syncVideo);
      promoVideo.addEventListener("pause", syncVideo);
      promoVideo.addEventListener("ended", syncVideo);
      promoVideo.addEventListener("loadedmetadata", syncVideo);
    }

    applyFlowState();
    restartTimer();
  }

  function renderSuites(focusSuiteId) {
    const tbody = document.getElementById("suite-table-body");
    if (!tbody) return 0;
    tbody.replaceChildren();

    const filtered = SUITES.filter((s) => {
      if (activeFilter === "kem") return s.kind === "kem";
      if (activeFilter === "sig") return s.kind === "sig";
      if (activeFilter === "finalized") return s.finalized;
      if (activeFilter === "nostruct") return s.nostruct;
      return true;
    });

    for (const s of filtered) {
      const isOpen = expandedSuiteId === s.id;
      const detailId = "suite-detail-" + s.id;

      const tr = el("tr", {
        class: "suite-row" + (isOpen ? " is-open" : "")
      });

      tr.appendChild(el("td", { class: "mono" }, s.id));

      const nameTd = el("td");
      const toggleBtn = el("button", {
        type: "button",
        class: "suite-toggle",
        "aria-expanded": String(isOpen),
        "aria-controls": detailId,
        "data-suite-id": s.id
      });
      toggleBtn.appendChild(el("span", { class: "suite-chevron", "aria-hidden": "true" }, isOpen ? "\u25BE" : "\u25B8"));
      toggleBtn.appendChild(el("span", null, s.name));
      toggleBtn.addEventListener("click", () => {
        expandedSuiteId = expandedSuiteId === s.id ? null : s.id;
        renderSuites(s.id);
      });
      nameTd.appendChild(toggleBtn);
      if (s.isDefault) {
        nameTd.appendChild(el("span", { class: "suite-default" }, "default"));
      }
      tr.appendChild(nameTd);

      tr.appendChild(el("td", { class: "mono" }, "L" + s.cat));

      const statusTd = el("td");
      statusTd.appendChild(
        el(
          "span",
          { class: "status-tag " + (s.finalized ? "status-finalized" : "status-prefips") },
          s.status
        )
      );
      tr.appendChild(statusTd);

      tr.appendChild(el("td", null, s.legs));
      tr.appendChild(el("td", { class: "mono num" }, s.pk));
      tr.appendChild(el("td", { class: "mono num" }, s.ctOrSig));
      tr.appendChild(el("td", { class: "mono num" }, s.latency4c));
      tbody.appendChild(tr);

      const dtr = el("tr", { class: "detail-row", id: detailId });
      dtr.hidden = !isOpen;
      const dtd = el("td", { colspan: "8" });
      const panel = el("div", { class: "detail-panel" });

      const left = el("div");
      left.appendChild(el("h4", null, "Architecture & Wire Format v5 (" + s.sk + " SK)"));
      left.appendChild(el("p", null, s.summary));
      left.appendChild(el("div", { class: "detail-wire" }, s.wireLayout));

      const right = el("div");
      right.appendChild(el("h4", null, "Go Usage"));
      right.appendChild(el("div", { class: "detail-wire" }, s.policyCode));

      panel.appendChild(left);
      panel.appendChild(right);
      dtd.appendChild(panel);
      dtr.appendChild(dtd);
      tbody.appendChild(dtr);
    }

    if (focusSuiteId) {
      const btn = tbody.querySelector('button[data-suite-id="' + focusSuiteId + '"]');
      if (btn) btn.focus();
    }
    return filtered.length;
  }

  function formatMs(val) {
    if (val >= 1000) return (val / 1000).toFixed(2) + " s";
    return val.toFixed(2) + " ms";
  }

  function renderBenchGroup(containerId, items, ops, maxVal) {
    const container = document.getElementById(containerId);
    if (!container) return;
    container.replaceChildren();

    const fillClasses = ["", "op-secondary", "op-tertiary"];
    for (const item of items) {
      const data = item[activeCores];
      const row = el("div", { class: "bench-row" });
      const head = el("div", { class: "bench-row-head" });
      head.appendChild(el("span", { class: "bench-suite-label" }, item.name));
      head.appendChild(el("span", { class: "bench-mem" }, item.mem));
      row.appendChild(head);

      ops.forEach((op, idx) => {
        const val = data[op];
        const pct = Math.max(2, Math.min(100, (val / maxVal) * 100));
        const line = el("div", { class: "bar-line" });
        line.appendChild(el("span", { class: "bar-op" }, op));
        const track = el("div", { class: "bar-track" });
        const fill = el("div", { class: ("bar-fill " + fillClasses[idx]).trim() });
        fill.style.width = pct.toFixed(1) + "%";
        track.appendChild(fill);
        line.appendChild(track);
        line.appendChild(el("span", { class: "bar-val" }, formatMs(val)));
        row.appendChild(line);
      });
      container.appendChild(row);
    }
  }

  function renderBenchmarks() {
    const kemMax = 30;
    const sigMax = activeCores === "c4" ? 600 : 2250;
    renderBenchGroup("bench-kem-bars", BENCH_KEM, ["KeyGen", "Encaps", "Decaps"], kemMax);
    renderBenchGroup("bench-sig-bars", BENCH_SIG, ["KeyGen", "Sign", "Verify"], sigMax);
  }

  function setupFilters() {
    const buttons = document.querySelectorAll("[data-suite-filter]");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeFilter = btn.getAttribute("data-suite-filter");
        buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
        const count = renderSuites(null);
        announce("Showing " + count + " cipher " + (count === 1 ? "suite" : "suites") + ".");
      });
    });
  }

  function setupBenchToggle() {
    const buttons = document.querySelectorAll("[data-bench-cores]");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCores = btn.getAttribute("data-bench-cores");
        buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
        renderBenchmarks();
      });
    });
  }

  function flashButton(btn, msg, defaultLabel) {
    const prevTimer = copyTimers.get(btn);
    if (prevTimer) window.clearTimeout(prevTimer);
    btn.textContent = msg;
    announce(msg);
    const id = window.setTimeout(() => {
      btn.textContent = defaultLabel;
    }, 1600);
    copyTimers.set(btn, id);
  }

  function copyText(btn, text, defaultLabel) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      flashButton(btn, "Copy unavailable", defaultLabel);
      return;
    }
    navigator.clipboard.writeText(text).then(
      () => flashButton(btn, "Copied", defaultLabel),
      () => flashButton(btn, "Copy failed", defaultLabel)
    );
  }

  function setupCodeTabs() {
    const tablist = document.querySelector('.code-tabs[role="tablist"]');
    const tabs = Array.from(document.querySelectorAll("[data-code-tab]"));
    const panels = Array.from(document.querySelectorAll("[data-code-panel]"));

    function activateTab(tab, moveFocus) {
      const target = tab.getAttribute("data-code-tab");
      tabs.forEach((t) => {
        const selected = t === tab;
        t.setAttribute("aria-selected", String(selected));
        t.setAttribute("tabindex", selected ? "0" : "-1");
      });
      panels.forEach((p) => {
        p.hidden = p.getAttribute("data-code-panel") !== target;
      });
      if (moveFocus) tab.focus();
    }

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activateTab(tab, false));
    });

    if (tablist) {
      tablist.addEventListener("keydown", (ev) => {
        const idx = tabs.indexOf(document.activeElement);
        if (idx === -1) return;
        let next = -1;
        if (ev.key === "ArrowRight") next = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") next = 0;
        else if (ev.key === "End") next = tabs.length - 1;
        if (next !== -1) {
          ev.preventDefault();
          activateTab(tabs[next], true);
        }
      });
    }

    const copyBtn = document.getElementById("copy-active-code");
    if (copyBtn) {
      const defaultLabel = copyBtn.textContent;
      copyBtn.addEventListener("click", () => {
        const activePanel = document.querySelector("[data-code-panel]:not([hidden])");
        if (!activePanel) return;
        copyText(copyBtn, activePanel.textContent.trim(), defaultLabel);
      });
    }

    const copyInstall = document.getElementById("copy-install-cmd");
    const installCmdEl = document.getElementById("install-cmd-text");
    const installMetaEl = document.getElementById("install-meta");
    const installTabs = Array.from(document.querySelectorAll("[data-install-mode]"));
    const installModes = {
      all: {
        cmd: "curl -fsSL https://k-mosaic.21no.de/install.sh | sh -s -- --all",
        meta: "Linux \u00B7 macOS (CLI + kTerminalUI TUI \u00B7 SHA-256 integrity-checked \u00B7 SLSA attested)",
        tabId: "install-tab-all"
      },
      cli: {
        cmd: "curl -fsSL https://k-mosaic.21no.de/install.sh | sh",
        meta: "Linux \u00B7 macOS \u00B7 FreeBSD \u00B7 Windows (14 targets \u00B7 SHA-256 integrity-checked \u00B7 SLSA attested)",
        tabId: "install-tab-cli"
      },
      go: {
        cmd: "go get github.com/BackendStack21/k-mosaic-go/v3",
        meta: "Pure Go 1.24+ stdlib \u00B7 Zero external dependencies",
        tabId: "install-tab-go"
      }
    };
    let activeInstallMode = "all";

    function setInstallMode(mode, moveFocus) {
      const cfg = installModes[mode];
      if (!cfg) return;
      activeInstallMode = mode;
      installTabs.forEach((t) => {
        const selected = t.getAttribute("data-install-mode") === mode;
        t.setAttribute("aria-selected", String(selected));
        t.setAttribute("tabindex", selected ? "0" : "-1");
      });
      if (installCmdEl) {
        installCmdEl.textContent = cfg.cmd;
        installCmdEl.setAttribute("aria-labelledby", cfg.tabId);
      }
      if (installMetaEl) {
        installMetaEl.textContent = cfg.meta;
      }
      if (moveFocus) {
        const activeBtn = installTabs.find((t) => t.getAttribute("data-install-mode") === mode);
        if (activeBtn) activeBtn.focus();
      }
    }

    installTabs.forEach((tab) => {
      tab.addEventListener("click", () => setInstallMode(tab.getAttribute("data-install-mode"), false));
      tab.addEventListener("keydown", (ev) => {
        const idx = installTabs.indexOf(tab);
        let nextIdx = -1;
        if (ev.key === "ArrowRight") nextIdx = (idx + 1) % installTabs.length;
        else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + installTabs.length) % installTabs.length;
        else if (ev.key === "Home") nextIdx = 0;
        else if (ev.key === "End") nextIdx = installTabs.length - 1;
        if (nextIdx >= 0) {
          ev.preventDefault();
          setInstallMode(installTabs[nextIdx].getAttribute("data-install-mode"), true);
        }
      });
    });

    if (copyInstall) {
      const defaultLabel = copyInstall.textContent;
      copyInstall.addEventListener("click", () => {
        copyText(copyInstall, installModes[activeInstallMode].cmd, defaultLabel);
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    setupHeroFlowAnimation();
    setupFilters();
    setupBenchToggle();
    setupCodeTabs();
    renderSuites(null);
    renderBenchmarks();
  });
})();
