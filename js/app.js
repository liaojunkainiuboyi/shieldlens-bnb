/* ============================================================================
 * ShieldLens BNB — Interactive Web Studio Controller
 * Zero external CDN dependencies · Pure Vanilla JS + Custom Inline SVG Charts
 * ============================================================================ */

(function () {
  'use strict';

  const C = window.ShieldCrypto;
  const B = window.ShieldBscLive;

  // ---------------------------------------------------------------------------
  // Built-in Judge Demo Presets
  // ---------------------------------------------------------------------------
  const PRESETS = {
    payroll: {
      key: 'payroll',
      title: 'DAO Monthly Payroll (5 Recipients)',
      asset: 'cUSDC (ERC-7984)',
      senderLabel: 'BNB Core DAO Treasury Multisig',
      treasuryBalance: '40000',
      memo: 'December 2026 Core Engineering & Security Payroll — Confidential',
      recipients: [
        { label: 'Elena Vance', role: 'Lead ZK Cryptographer', address: '0x71C7a8E24B19f03cD1a0983b129F44e9A1', amount: '9500' },
        { label: 'Marcus Chen', role: 'Solidity Protocol Eng', address: '0x94aF32E91C08bA5129D174f0E2b7a6C812', amount: '7800' },
        { label: 'Aisha Patel', role: 'Security Auditor', address: '0x3b8E11c9F72D04A98B631c5E40f2a79C01', amount: '6450' },
        { label: 'Liam O’Connor', role: 'Relayer & RPC Infra', address: '0x52cD89a4B16eF0387cD219A67e10b848F1', amount: '4750' },
        { label: 'Sofia Rossi', role: 'Ecosystem DevRel', address: '0x18eA44b90C12dE765aF308bC29e117A42c', amount: '3250' },
      ],
    },
    otc: {
      key: 'otc',
      title: 'Confidential OTC Swap',
      asset: 'cUSDC (ERC-7984)',
      senderLabel: 'Institutional Liquidity Desk #09',
      treasuryBalance: '250000',
      memo: 'Block OTC Settlement — 250 BNB / 182,500 cUSDC Zero-Slippage Private Fill',
      recipients: [
        { label: 'Counterparty Desk Alpha', role: 'OTC Seller Settlement', address: '0xA91f02b4E73C81D920aB55e31c74f82E11', amount: '182000' },
        { label: 'Anoma Solver Relayer', role: 'MEV-Protected Execution', address: '0xca1e072236D231130059eeA6Bfceb7F4e9', amount: '500' },
      ],
    },
    grants: {
      key: 'grants',
      title: 'Treasury Grant Split',
      asset: 'BNB (Shielded ARM)',
      senderLabel: 'BNB Chain Privacy Ecosystem Fund',
      treasuryBalance: '120',
      memo: 'HackQuest Privacy Milestone Tranche #1 — Confidential Team Allocation',
      recipients: [
        { label: 'Team AnomaPay SDK', role: 'ARM Client Milestone', address: '0x44fA92c1D80b37E61aC902e54b18d71C04', amount: '35' },
        { label: 'Team ERC-7984 Bridge', role: 'FHE Wrapper Audit', address: '0x88bC15d7A39e60F24bD118c43e92a55B09', amount: '28.5' },
        { label: 'Team ASP Indexer', role: 'Clean-Set Verifier', address: '0x62eD73a9C41f82B19cA407d21f63e88D12', amount: '22.5' },
        { label: 'Team Relayer Mesh', role: 'Gas Abstraction', address: '0x19cB51e3F74a98D62eB305a87c14f29E07', amount: '14' },
      ],
    },
  };

  // ---------------------------------------------------------------------------
  // Application State
  // ---------------------------------------------------------------------------
  const state = {
    activeTab: 'tab-intent',
    activePreset: 'payroll',
    recipients: PRESETS.payroll.recipients.map((r) => ({ ...r })),
    honestIntent: null,
    displayedIntent: null,
    defenses: {
      amounts: true,
      stealth: true,
      timing: true,
      relayer: true,
    },
    aspDeposits: C.DEFAULT_ASP_DEPOSITS.map((d) => ({ ...d })),
    aspPool: null,
    selectedDepositId: 'DEP-01',
    aspVerification: null,
    viewKey: null,
    encryptedAudit: null,
    lastDecryptResult: null,
    rpcReport: null,
    rpcProbing: false,
  };

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
  }

  async function copyText(text) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      showToast(`Copied: ${C.shortHex(text, 16, 8)}`);
    } catch (_err) {
      showToast('Clipboard copy blocked by browser permissions.');
    }
  }

  // ---------------------------------------------------------------------------
  // Tab Navigation
  // ---------------------------------------------------------------------------
  function switchTab(tabId, updateHash = true) {
    const validTabs = ['tab-intent', 'tab-xray', 'tab-asp', 'tab-rpc'];
    if (!validTabs.includes(tabId)) return;
    state.activeTab = tabId;

    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === tabId;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === tabId);
    });

    if (updateHash && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', '#' + tabId);
    }

    if (tabId === 'tab-rpc') {
      renderAuditJsonPreview();
    }
  }

  // ===========================================================================
  // TAB 1: ARM SHIELDED INTENT STUDIO
  // ===========================================================================
  function loadPreset(presetKey) {
    const p = PRESETS[presetKey];
    if (!p) return;
    state.activePreset = presetKey;
    $('intent-title').value = p.title;
    $('intent-asset').value = p.asset;
    $('intent-treasury').value = p.treasuryBalance;
    $('intent-sender').value = p.senderLabel;
    $('intent-memo').value = p.memo;
    $('intent-asset-pill').textContent = p.asset;
    state.recipients = p.recipients.map((r) => ({ ...r }));

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.preset === presetKey);
    });

    renderRecipientsTable();
    compileCurrentIntent();
  }

  function renderRecipientsTable() {
    const tbody = $('recipients-tbody');
    $('recipient-count').textContent = String(state.recipients.length);

    tbody.innerHTML = state.recipients
      .map(
        (r, i) => `
      <tr data-idx="${i}">
        <td><input type="text" data-field="label" value="${escapeHtml(r.label)}" aria-label="Recipient label" /></td>
        <td><input type="text" data-field="role" value="${escapeHtml(r.role)}" aria-label="Recipient role" /></td>
        <td><input type="text" class="mono" data-field="address" value="${escapeHtml(r.address)}" aria-label="Recipient address" /></td>
        <td class="num"><input type="number" class="amt-input" min="0" step="0.01" data-field="amount" value="${escapeHtml(r.amount)}" aria-label="Recipient amount" /></td>
        <td class="act"><button class="btn-remove" data-remove="${i}" title="Remove recipient" type="button">×</button></td>
      </tr>`
      )
      .join('');

    updateBalancePreview();
  }

  function updateBalancePreview() {
    const asset = $('intent-asset').value;
    const sym = asset.split(' ')[0];
    $('intent-asset-pill').textContent = asset;

    let outWei = 0n;
    for (const r of state.recipients) {
      outWei += C.parseAmountToWei(r.amount, 18);
    }
    const treasWei = C.parseAmountToWei($('intent-treasury').value, 18);
    const inWei = treasWei > outWei ? treasWei : outWei;
    const changeWei = inWei - outWei;

    $('stat-input-total').textContent = `${C.formatWei(inWei, 18, 2)} ${sym}`;
    $('stat-output-total').textContent = `${C.formatWei(outWei, 18, 2)} ${sym}`;
    $('stat-change-total').textContent = `${C.formatWei(changeWei, 18, 2)} ${sym}`;
  }

  async function compileCurrentIntent() {
    try {
      const spec = {
        title: $('intent-title').value.trim() || 'Shielded ARM Intent',
        asset: $('intent-asset').value,
        decimals: 18,
        senderLabel: $('intent-sender').value.trim() || 'BNB DAO Shielded Treasury',
        treasuryBalance: $('intent-treasury').value,
        memo: $('intent-memo').value.trim(),
        recipients: state.recipients,
      };

      const compiled = await C.compileArmIntent(spec);
      state.honestIntent = compiled;
      state.displayedIntent = compiled;

      renderIntentProof(compiled);
      await syncEncryptedAuditPayload(compiled);
      renderXRayTab();
      renderAuditJsonPreview();
    } catch (err) {
      showToast(err.message || 'Unable to compile intent.');
    }
  }

  async function triggerTamperTest() {
    if (!state.honestIntent) return;
    const tampered = await C.tamperArmIntentOutput(state.honestIntent, 0, 1n);
    state.displayedIntent = tampered;
    renderIntentProof(tampered);
    renderAuditJsonPreview();
    showToast('Output OUT-0 tampered by +1 wei — Homomorphic Delta Proof REJECTED!');
  }

  function restoreHonestIntent() {
    if (!state.honestIntent) return;
    state.displayedIntent = state.honestIntent;
    renderIntentProof(state.honestIntent);
    renderAuditJsonPreview();
    showToast('Honest Pedersen commitments restored — Delta Proof VERIFIED.');
  }

  function renderIntentProof(intent) {
    const dv = intent.deltaVerification;
    const isFailed = !dv.valid;
    const box = $('delta-status-box');

    box.classList.toggle('status-verified', !isFailed);
    box.classList.toggle('status-failed', isFailed);

    $('compile-latency-pill').textContent = `${intent.compileTimeMs} ms · Real BigInt`;
    $('delta-icon').textContent = isFailed ? '✕' : '✓';

    if (!isFailed) {
      $('delta-headline').textContent = 'Prod(C_in) == Prod(C_out) * h^delta: VERIFIED';
      $('delta-subline').textContent =
        'Zero-inflation conservation mathematically proven over 256-bit safe prime group QR_p · Fiat-Shamir Schnorr Delta Binding: VALID';
      $('delta-pill').textContent = 'VERIFIED';
      $('delta-pill').className = 'status-pill verified';
      $('btn-restore-intent').classList.add('hidden');
      $('btn-tamper-intent').classList.remove('hidden');
    } else {
      $('delta-headline').textContent = 'Prod(C_in) != Prod(C_out) * h^delta: FAILED (+1 wei FORGERY)';
      $('delta-subline').textContent = intent.tamperedState.reason;
      $('delta-pill').textContent = 'FAILED';
      $('delta-pill').className = 'status-pill danger';
      $('btn-restore-intent').classList.remove('hidden');
    }

    const eqLhs = $('eq-lhs');
    const eqRhs = $('eq-rhs');
    const eqDelta = $('eq-delta');
    const eqSchnorr = $('eq-schnorr');

    eqLhs.textContent = dv.lhsHex;
    eqLhs.dataset.copy = dv.lhsHex;
    eqRhs.textContent = dv.rhsHex;
    eqRhs.dataset.copy = dv.rhsHex;
    eqDelta.textContent = dv.deltaHex;
    eqDelta.dataset.copy = dv.deltaHex;
    eqSchnorr.textContent = dv.schnorrValid
      ? `VALID · h^s = ${C.shortHex(dv.schnorrLhsHex, 14, 8)}`
      : `REJECTED · h^s (${C.shortHex(dv.schnorrLhsHex, 10, 6)}) != RHS (${C.shortHex(dv.schnorrRhsHex, 10, 6)})`;
    eqSchnorr.style.color = dv.schnorrValid ? 'var(--emerald-bright)' : 'var(--danger-bright)';

    eqLhs.parentElement.classList.toggle('mismatch', isFailed);
    eqRhs.parentElement.classList.toggle('mismatch', isFailed);

    const rootEl = $('arm-merkle-root');
    rootEl.textContent = intent.commitmentTree.root;
    rootEl.dataset.copy = intent.commitmentTree.root;

    const nfEl = $('arm-nullifier');
    nfEl.textContent = intent.inputs[0].nullifier;
    nfEl.dataset.copy = intent.inputs[0].nullifier;

    const idEl = $('arm-intent-id');
    idEl.textContent = intent.intentId;
    idEl.dataset.copy = intent.intentId;

    // Resource Table
    const rows = [];
    for (const inp of intent.inputs) {
      rows.push(`
        <tr>
          <td class="mono"><span class="badge-gold">${escapeHtml(inp.id)}</span></td>
          <td>
            <strong>${escapeHtml(inp.label)}</strong>
            <div class="muted-hint">${escapeHtml(inp.kind)} · ${escapeHtml(inp.amountFormatted)} ${escapeHtml(intent.asset.split(' ')[0])}</div>
          </td>
          <td class="mono-cell copyable" data-copy="${escapeHtml(inp.pedersenHex)}">${escapeHtml(C.shortHex(inp.pedersenHex, 12, 8))}</td>
          <td class="mono-cell copyable" data-copy="${escapeHtml(inp.nullifier)}">NF: ${escapeHtml(C.shortHex(inp.nullifier, 10, 6))}</td>
          <td><span class="status-pill cyan">CONSUMED</span></td>
        </tr>
      `);
    }

    for (const out of intent.outputs) {
      const tam = Boolean(out.tampered);
      rows.push(`
        <tr class="${tam ? 'row-tampered' : ''}">
          <td class="mono"><span class="${tam ? 'status-pill danger' : 'badge-cyan'}">${escapeHtml(out.id)}</span></td>
          <td>
            <strong>${escapeHtml(out.label)}</strong>
            <div class="muted-hint">${escapeHtml(out.role)} · ${escapeHtml(out.amountFormatted)} ${escapeHtml(intent.asset.split(' ')[0])}${tam ? ' <strong class="accent-danger">(+1 wei FORGED)</strong>' : ''}</div>
          </td>
          <td class="mono-cell copyable" data-copy="${escapeHtml(out.pedersenHex)}">${escapeHtml(C.shortHex(out.pedersenHex, 12, 8))}</td>
          <td class="mono-cell copyable" data-copy="${escapeHtml(out.commitment)}">CM: ${escapeHtml(C.shortHex(out.commitment, 10, 6))}</td>
          <td>${tam ? '<span class="status-pill danger">TAMPERED</span>' : '<span class="status-pill verified">CREATED</span>'}</td>
        </tr>
      `);
    }

    $('resources-tbody').innerHTML = rows.join('');
  }

  // ===========================================================================
  // TAB 2: LEAKAGE X-RAY (NAIVE BEP-20 VS SHIELDLENS)
  // ===========================================================================
  function computeXRayMetrics() {
    const vectors = [
      {
        key: 'amounts',
        label: 'Amount Leakage',
        naive: 98,
        shield: state.defenses.amounts ? 4 : 96,
        mitigation: state.defenses.amounts ? 'Pedersen C = g^v·h^r + ERC-7984 FHE' : 'EXPOSED: plaintext uint256 values',
      },
      {
        key: 'stealth',
        label: 'Counterparty Graph',
        naive: 96,
        shield: state.defenses.stealth ? 7 : 94,
        mitigation: state.defenses.stealth ? 'Stealth Owner Commitments + Unlinkable Nullifiers' : 'EXPOSED: direct wallet-to-wallet links',
      },
      {
        key: 'timing',
        label: 'Timing Correlation',
        naive: 88,
        shield: state.defenses.timing ? 8 : 86,
        mitigation: state.defenses.timing ? 'Batched Multi-Output Intent + Epoch Jitter' : 'EXPOSED: sequential tx timestamps',
      },
      {
        key: 'relayer',
        label: 'Relayer / Gas Linkability',
        naive: 94,
        shield: state.defenses.relayer ? 5 : 92,
        mitigation: state.defenses.relayer ? '0xbow Entrypoint Relayer + Gas Abstraction' : 'EXPOSED: sender EOA funds BNB gas',
      },
    ];

    const naiveAvg = Math.round(vectors.reduce((acc, v) => acc + v.naive, 0) / vectors.length);
    const shieldAvg = Math.round(vectors.reduce((acc, v) => acc + v.shield, 0) / vectors.length);
    return { vectors, naiveAvg, shieldAvg };
  }

  function polarToCartesian(cx, cy, r, angleDeg) {
    const rad = ((angleDeg - 90) * Math.PI) / 180;
    return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
  }

  function describeArc(cx, cy, r, startAngle, endAngle) {
    const start = polarToCartesian(cx, cy, r, endAngle);
    const end = polarToCartesian(cx, cy, r, startAngle);
    const largeArc = endAngle - startAngle <= 180 ? '0' : '1';
    return `M ${start.x.toFixed(2)} ${start.y.toFixed(2)} A ${r} ${r} 0 ${largeArc} 0 ${end.x.toFixed(2)} ${end.y.toFixed(2)}`;
  }

  function renderGaugeSvg(naiveScore, shieldScore) {
    // Semicircular gauge from -90 deg (left, 0) to +90 deg (right, 100)
    const cx = 190;
    const cy = 152;
    const rOuter = 122;
    const rInner = 96;

    const naiveEnd = -90 + (naiveScore / 100) * 180;
    const shieldEnd = -90 + (shieldScore / 100) * 180;
    const shieldColor = shieldScore <= 20 ? '#00E5FF' : shieldScore <= 55 ? '#F59E0B' : '#F43F5E';

    const needlePt = polarToCartesian(cx, cy, rInner - 8, shieldEnd);

    return `
      <svg viewBox="0 0 380 178" width="100%" style="max-width:410px;height:auto;" role="img" aria-label="Privacy Exposure Gauge: Naive ${naiveScore}/100 vs ShieldLens ${shieldScore}/100">
        <defs>
          <linearGradient id="naiveGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#F59E0B" />
            <stop offset="100%" stop-color="#F43F5E" />
          </linearGradient>
          <linearGradient id="shieldArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#10B981" />
            <stop offset="100%" stop-color="${shieldColor}" />
          </linearGradient>
        </defs>

        <!-- Background tracks -->
        <path d="${describeArc(cx, cy, rOuter, -90, 90)}" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="14" stroke-linecap="round" />
        <path d="${describeArc(cx, cy, rInner, -90, 90)}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="14" stroke-linecap="round" />

        <!-- Outer arc: Naive BEP-20 -->
        <path d="${describeArc(cx, cy, rOuter, -90, naiveEnd)}" fill="none" stroke="url(#naiveGrad)" stroke-width="14" stroke-linecap="round" opacity="0.88" />

        <!-- Inner arc: ShieldLens -->
        <path d="${describeArc(cx, cy, rInner, -90, Math.max(-86, shieldEnd))}" fill="none" stroke="url(#shieldArcGrad)" stroke-width="14" stroke-linecap="round" />

        <!-- Scale ticks -->
        <text x="48" y="164" fill="#34D399" font-size="10" font-family="monospace" font-weight="700">0 SAFE</text>
        <text x="176" y="18" fill="#64748B" font-size="10" font-family="monospace" font-weight="700">50</text>
        <text x="292" y="164" fill="#FB7185" font-size="10" font-family="monospace" font-weight="700">100 EXPOSED</text>

        <!-- Needle pointing to ShieldLens active exposure -->
        <line x1="${cx}" y1="${cy}" x2="${needlePt.x.toFixed(1)}" y2="${needlePt.y.toFixed(1)}" stroke="${shieldColor}" stroke-width="2.6" stroke-linecap="round" />
        <circle cx="${cx}" cy="${cy}" r="6" fill="#070B14" stroke="${shieldColor}" stroke-width="2.5" />

        <!-- Center readout -->
        <text x="${cx}" y="${cy - 28}" text-anchor="middle" fill="${shieldColor}" font-size="28" font-family="monospace" font-weight="800">${shieldScore}/100</text>
        <text x="${cx}" y="${cy - 11}" text-anchor="middle" fill="#94A3B8" font-size="10.5" font-weight="700" letter-spacing="1.2">SHIELDLENS EXPOSURE</text>
      </svg>
    `;
  }

  function renderRadarSvg(vectors) {
    const cx = 115;
    const cy = 115;
    const maxR = 82;
    const angles = [0, 90, 180, 270]; // Top, Right, Bottom, Left

    const gridRings = [0.25, 0.5, 0.75, 1.0].map((frac) => {
      const pts = angles
        .map((a) => {
          const pt = polarToCartesian(cx, cy, maxR * frac, a);
          return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
        })
        .join(' ');
      return `<polygon points="${pts}" fill="none" stroke="rgba(148,163,184,0.16)" stroke-width="1" />`;
    });

    const axes = angles.map((a) => {
      const pt = polarToCartesian(cx, cy, maxR, a);
      return `<line x1="${cx}" y1="${cy}" x2="${pt.x.toFixed(1)}" y2="${pt.y.toFixed(1)}" stroke="rgba(148,163,184,0.18)" stroke-width="1" />`;
    });

    const polyPoints = (field) =>
      vectors
        .map((v, idx) => {
          const pt = polarToCartesian(cx, cy, (v[field] / 100) * maxR, angles[idx]);
          return `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`;
        })
        .join(' ');

    const shieldDots = vectors
      .map((v, idx) => {
        const pt = polarToCartesian(cx, cy, (v.shield / 100) * maxR, angles[idx]);
        return `<circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="3.5" fill="#00E5FF" stroke="#070B14" stroke-width="1.2" />`;
      })
      .join('');

    const labels = [
      { text: 'Amount', x: cx, y: 18, anchor: 'middle' },
      { text: 'Graph', x: 215, y: cy + 4, anchor: 'middle' },
      { text: 'Timing', x: cx, y: 218, anchor: 'middle' },
      { text: 'Relayer', x: 16, y: cy + 4, anchor: 'middle' },
    ]
      .map(
        (l) =>
          `<text x="${l.x}" y="${l.y}" text-anchor="${l.anchor}" fill="#94A3B8" font-size="10.5" font-weight="700">${l.text}</text>`
      )
      .join('');

    return `
      <svg viewBox="0 0 230 230" width="225" height="225" role="img" aria-label="4-Vector Privacy Threat Radar">
        ${gridRings.join('')}
        ${axes.join('')}
        <polygon points="${polyPoints('naive')}" fill="rgba(244,63,94,0.22)" stroke="#F43F5E" stroke-width="1.8" />
        <polygon points="${polyPoints('shield')}" fill="rgba(0,229,255,0.24)" stroke="#00E5FF" stroke-width="2" />
        ${shieldDots}
        ${labels}
      </svg>
    `;
  }

  function renderXRayTab() {
    const intent = state.honestIntent;
    if (!intent) return;
    const { vectors, naiveAvg, shieldAvg } = computeXRayMetrics();
    const diff = naiveAvg - shieldAvg;
    const pct = naiveAvg > 0 ? ((diff / naiveAvg) * 100).toFixed(1) : '0.0';

    $('xray-gauge-svg').innerHTML = renderGaugeSvg(naiveAvg, shieldAvg);
    $('xray-naive-score').innerHTML = `${naiveAvg}<small>/100</small>`;
    $('xray-shield-score').innerHTML = `${shieldAvg}<small>/100</small>`;
    $('xray-reduction-pill').textContent = `−${diff} pts (−${pct}%)`;

    const shieldBox = $('xray-shield-box');
    const shieldTag = $('xray-shield-tag');
    const payloadBadge = $('xray-payload-badge');
    shieldBox.classList.remove('score-safe', 'score-warn', 'score-danger');
    if (shieldAvg <= 20) {
      shieldBox.classList.add('score-safe');
      shieldTag.className = 'score-tag safe';
      shieldTag.textContent = 'SHIELDED';
      payloadBadge.className = 'status-pill verified';
      payloadBadge.textContent = `${shieldAvg}/100 SHIELDED`;
    } else if (shieldAvg <= 55) {
      shieldBox.classList.add('score-warn');
      shieldTag.className = 'score-tag warn';
      shieldTag.textContent = 'PARTIAL PRIVACY';
      payloadBadge.className = 'status-pill cyan';
      payloadBadge.textContent = `${shieldAvg}/100 PARTIAL`;
    } else {
      shieldBox.classList.add('score-danger');
      shieldTag.className = 'score-tag danger';
      shieldTag.textContent = 'EXPOSED';
      payloadBadge.className = 'status-pill danger';
      payloadBadge.textContent = `${shieldAvg}/100 EXPOSED`;
    }

    $('xray-radar-svg').innerHTML = renderRadarSvg(vectors);
    $('xray-bars').innerHTML = vectors
      .map(
        (v) => `
      <div class="vbar-item">
        <div class="vbar-head">
          <span>${escapeHtml(v.label)}</span>
          <span class="vbar-nums"><span class="accent-danger">${v.naive}</span> → <span class="${v.shield <= 20 ? 'accent-cyan' : 'accent-danger'}">${v.shield}</span></span>
        </div>
        <div class="vbar-track">
          <div class="vbar-fill-naive" style="width:${v.naive}%"></div>
          <div class="vbar-fill-shield" style="width:${v.shield}%"></div>
        </div>
        <div class="muted-hint">${escapeHtml(v.mitigation)}</div>
      </div>`
      )
      .join('');

    // Naive BEP-20 Public Trace
    const sym = intent.asset.split(' ')[0].replace(/^c/, '');
    const recipientOutputs = intent.outputs.filter((o) => o.kind !== 'Treasury Change Note');
    const naiveRows = recipientOutputs.map(
      (o, idx) => `
      <div class="trace-row leak">
        <div class="trace-row-head">
          <span class="trace-ev">Transfer #${idx + 1} · BEP-20 Event Log (Block #140695428)</span>
          <span class="leak-pill">${idx === 0 ? 'EXACT SALARY / PAYOUT PUBLIC' : 'COUNTERPARTY LINKED'}</span>
        </div>
        <div class="trace-kv">
          from: <strong>${escapeHtml(intent.senderLabel)}</strong> (<span class="hl-red">0x71C7…DAO_TREASURY</span>)<br/>
          to: <span class="hl-red">${escapeHtml(o.address)}</span> (${escapeHtml(o.label)} · ${escapeHtml(o.role)})<br/>
          value: <span class="hl-red">${escapeHtml(o.amountFormatted)} ${escapeHtml(sym)}</span> · gasPayer: <span class="hl-red">Same Treasury EOA</span>
        </div>
      </div>`
    );
    naiveRows.push(`
      <div class="trace-row leak">
        <div class="trace-row-head">
          <span class="trace-ev">Chainalysis / MEV Graph Inference</span>
          <span class="leak-pill">TREASURY RUNWAY EXPOSED</span>
        </div>
        <div class="trace-kv">
          Observed total outflow: <span class="hl-red">${escapeHtml(intent.totalPayoutFormatted)} ${escapeHtml(sym)}</span> · Remaining public balance: <span class="hl-red">${escapeHtml(intent.changeFormatted)} ${escapeHtml(sym)}</span> · ${recipientOutputs.length} clustered wallets permanently linked.
        </div>
      </div>`);
    $('xray-naive-trace').innerHTML = naiveRows.join('');

    // ShieldLens Shielded Payload
    const encHex = state.encryptedAudit ? C.shortHex(state.encryptedAudit.ciphertextHex, 24, 14) : '0x…';
    const shieldRows = [
      `
      <div class="trace-row safe">
        <div class="trace-row-head">
          <span class="trace-ev">ShieldedAction · Consumed Input Nullifier</span>
          <span class="safe-pill">${state.defenses.stealth ? 'SENDER UNLINKABLE' : 'SENDER LINKED'}</span>
        </div>
        <div class="trace-kv">
          nullifier: <span class="hl-cyan">${escapeHtml(C.shortHex(intent.inputs[0].nullifier, 22, 12))}</span><br/>
          relayer: <span class="hl-cyan">${state.defenses.relayer ? '0xca1e…1F0C3 (0xbow Entrypoint · Gas Sponsored)' : 'EXPOSED: Direct Sender EOA Gas'}</span>
        </div>
      </div>`,
      ...intent.outputs.map(
        (o, idx) => `
      <div class="trace-row safe">
        <div class="trace-row-head">
          <span class="trace-ev">Output ResourceCommitment #${idx + 1} (${escapeHtml(o.id)})</span>
          <span class="safe-pill">${state.defenses.amounts ? 'AMOUNT HIDDEN' : 'AMOUNT VISIBLE'}</span>
        </div>
        <div class="trace-kv">
          pedersen_C: <span class="hl-cyan">${state.defenses.amounts ? escapeHtml(C.shortHex(o.pedersenHex, 22, 12)) : `<span class="hl-red">${escapeHtml(o.amountFormatted)} ${escapeHtml(sym)} (UNSHIELDED)</span>`}</span><br/>
          owner_hash: <span class="hl-cyan">${state.defenses.stealth ? escapeHtml(C.shortHex(o.ownerHash, 22, 12)) : `<span class="hl-red">${escapeHtml(o.address)}</span>`}</span>
        </div>
      </div>`
      ),
      `
      <div class="trace-row safe">
        <div class="trace-row-head">
          <span class="trace-ev">Homomorphic Delta Proof + AES-256-GCM Audit Blob</span>
          <span class="safe-pill">${state.defenses.timing ? 'BATCHED + ASP COMPLIANT' : 'TIMING UNJITTERED'}</span>
        </div>
        <div class="trace-kv">
          delta_proof: <span class="hl-cyan">Prod(C_in) == Prod(C_out)·h^Δr (VERIFIED)</span><br/>
          audit_ciphertext: <span class="hl-cyan">${escapeHtml(encHex)}</span> (decryptable ONLY with Auditor View Key)
        </div>
      </div>`,
    ];
    $('xray-shield-trace').innerHTML = shieldRows.join('');
  }

  // ===========================================================================
  // TAB 3: ASP COMPLIANCE & AES-256-GCM AUDITOR VIEW-KEY
  // ===========================================================================
  async function rebuildAspPool(selectId) {
    state.aspPool = await C.buildAspPoolState(state.aspDeposits);
    const targetId = selectId || state.selectedDepositId || state.aspPool.deposits[0].id;
    state.selectedDepositId = targetId;
    renderAspPoolTable();
    await inspectAspDeposit(targetId);
    renderAuditJsonPreview();
  }

  function renderAspPoolTable() {
    const pool = state.aspPool;
    $('asp-pool-counts').textContent = `${pool.cleanCount} Clean · ${pool.flaggedCount} Flagged`;
    $('asp-total-leaves').textContent = String(pool.depositTree.leafCount);
    $('asp-clean-leaves').textContent = String(pool.aspCleanTree.leafCount);

    const depRoot = $('asp-deposit-root');
    depRoot.textContent = pool.depositTree.root;
    depRoot.dataset.copy = pool.depositTree.root;

    const cleanRoot = $('asp-clean-root');
    cleanRoot.textContent = pool.aspCleanTree.root;
    cleanRoot.dataset.copy = pool.aspCleanTree.root;

    $('asp-tbody').innerHTML = pool.deposits
      .map((d) => {
        const isClean = d.aspStatus === 'CLEAN';
        const selected = d.id === state.selectedDepositId;
        const rowClass = selected ? (isClean ? 'selected-clean' : 'selected-flagged') : '';
        return `
        <tr class="${rowClass}" data-dep-id="${escapeHtml(d.id)}">
          <td class="mono"><strong>${escapeHtml(d.id)}</strong><div class="muted-hint">${escapeHtml(d.depositor)}</div></td>
          <td>${escapeHtml(d.label)}<div class="muted-hint">${escapeHtml(d.timestamp)}</div></td>
          <td class="mono">${escapeHtml(d.amount)}</td>
          <td class="mono-cell">${escapeHtml(C.shortHex(d.commitment, 10, 6))}</td>
          <td><span class="status-pill ${isClean ? 'verified' : 'danger'}">${isClean ? 'CLEAN' : 'FLAGGED'}</span></td>
        </tr>`;
      })
      .join('');
  }

  async function inspectAspDeposit(depositId) {
    state.selectedDepositId = depositId;
    const res = await C.verifyAspDeposit(state.aspPool, depositId);
    state.aspVerification = res;
    renderAspPoolTable();

    const box = $('asp-proof-result');
    box.className = `asp-result-box mt-12 ${res.compliant ? 'compliant' : 'rejected'}`;

    const renderSteps = (check) => {
      if (!check.steps || check.steps.length === 0) {
        return `<div class="proof-step accent-danger">${escapeHtml(check.reason)}</div>`;
      }
      return check.steps
        .map(
          (st) => `
        <div class="proof-step">
          L${st.level}: hash(${st.siblingSide === 'left' ? 'sib, cur' : 'cur, sib'}) → <span class="accent-cyan">${escapeHtml(C.shortHex(st.output, 12, 8))}</span>
        </div>`
        )
        .join('');
    };

    box.innerHTML = `
      <div class="delta-top" style="margin-bottom:8px;">
        <div>
          <div class="delta-headline" style="color:${res.compliant ? 'var(--emerald-bright)' : 'var(--danger-bright)'};">
            ${res.compliant ? '✓' : '✕'} ${escapeHtml(res.verdict)}
          </div>
          <div class="delta-subline">
            <strong>${escapeHtml(res.deposit.id)}</strong> (${escapeHtml(res.deposit.label)}) — ${escapeHtml(res.deposit.riskNote)}
          </div>
        </div>
        <span class="status-pill ${res.compliant ? 'verified' : 'danger'}">${res.compliant ? 'AUTHORIZED' : 'BLOCKED'}</span>
      </div>

      <div class="dual-proof-grid">
        <div class="proof-tree-card ${res.depositCheck.valid ? 'pass' : 'fail'}">
          <div class="card-header" style="margin-bottom:6px;">
            <strong style="font-size:12px;">Tree A · Global Deposit Tree</strong>
            <span class="status-pill ${res.depositCheck.valid ? 'verified' : 'danger'}">${res.depositCheck.valid ? 'PASS' : 'FAIL'}</span>
          </div>
          <div class="muted-hint" style="margin-bottom:6px;">Leaf index #${res.deposit.poolIndex} · Depth ${res.depositProof.depth}</div>
          ${renderSteps(res.depositCheck)}
        </div>

        <div class="proof-tree-card ${res.aspCheck.valid ? 'pass' : 'fail'}">
          <div class="card-header" style="margin-bottom:6px;">
            <strong style="font-size:12px;">Tree B · ASP Clean Set Tree</strong>
            <span class="status-pill ${res.aspCheck.valid ? 'verified' : 'danger'}">${res.aspCheck.valid ? 'PASS' : 'REJECTED'}</span>
          </div>
          <div class="muted-hint" style="margin-bottom:6px;">${
            res.aspProof
              ? `Clean index #${res.aspProof.index} · Depth ${res.aspProof.depth}`
              : 'Not present in ASP Clean Association Root'
          }</div>
          ${renderSteps(res.aspCheck)}
        </div>
      </div>
    `;
  }

  async function addSimulatedDeposit(status) {
    const nextNum = String(state.aspDeposits.length + 1).padStart(2, '0');
    const id = `DEP-${nextNum}`;
    const randHex = C.randomHex(4).slice(2, 6).toUpperCase();
    const isClean = status === 'CLEAN';
    const dep = {
      id,
      depositor: `0x${randHex}…${C.randomHex(2).slice(2).toUpperCase()}`,
      label: isClean ? `DAO Treasury Deposit #${nextNum}` : `Sanctioned Mixer Hop #${nextNum}`,
      amount: isClean ? '15.00 BNB' : '20.00 BNB',
      timestamp: new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC',
      aspStatus: status,
      riskScore: isClean ? 5 : 97,
      riskNote: isClean
        ? 'Screened clean deposit — automatically added to ASP Clean Set root'
        : 'Excluded from ASP Clean Set — flagged by sanctions/exploit screening oracle',
    };
    state.aspDeposits.push(dep);
    await rebuildAspPool(id);
    showToast(`Added ${id} (${status}) and rebuilt both SHA-256 Merkle trees.`);
  }

  // AES-256-GCM Selective Disclosure
  async function rotateViewKey() {
    state.viewKey = await C.generateAuditorViewKey();
    $('viewkey-input').value = state.viewKey.keyHex;
    $('viewkey-fp').textContent = `FP: ${state.viewKey.fingerprint}`;
    if (state.honestIntent) {
      await syncEncryptedAuditPayload(state.honestIntent);
      renderXRayTab();
    }
  }

  async function syncEncryptedAuditPayload(intent) {
    if (!state.viewKey) {
      state.viewKey = await C.generateAuditorViewKey();
      $('viewkey-input').value = state.viewKey.keyHex;
      $('viewkey-fp').textContent = `FP: ${state.viewKey.fingerprint}`;
    }

    const auditPayload = {
      schema: 'ShieldLens-BNB.SelectiveDisclosureAudit.v1',
      provenance: C.PROVENANCE_SIM,
      intentId: intent.intentId,
      title: intent.title,
      asset: intent.asset,
      sender: intent.senderLabel,
      memo: intent.memo,
      totalInput: intent.totalInputFormatted,
      totalPayout: intent.totalPayoutFormatted,
      shieldedChange: intent.changeFormatted,
      commitmentMerkleRoot: intent.commitmentTree.root,
      consumedNullifier: intent.inputs[0].nullifier,
      recipients: intent.outputs
        .filter((o) => o.kind !== 'Treasury Change Note')
        .map((o) => ({
          id: o.id,
          label: o.label,
          role: o.role,
          address: o.address,
          amount: o.amountFormatted,
        })),
      compiledAt: intent.compiledAt,
    };

    state.encryptedAudit = await C.encryptAuditPayload(auditPayload, state.viewKey.keyHex);
    $('aes-iv').textContent = state.encryptedAudit.ivHex;
    $('aes-iv').dataset.copy = state.encryptedAudit.ivHex;
    $('aes-tag').textContent = state.encryptedAudit.authTagHex;
    $('aes-tag').dataset.copy = state.encryptedAudit.authTagHex;
    $('aes-ciphertext').textContent = state.encryptedAudit.ciphertextHex;
    $('aes-ciphertext').dataset.copy = state.encryptedAudit.ciphertextHex;

    // Automatically run authorized decrypt preview so tab looks rich immediately
    await runDecrypt(state.viewKey.keyHex, false);
  }

  async function runDecrypt(keyHex, isWrongKeyDemo) {
    if (!state.encryptedAudit) return;
    const res = await C.decryptAuditPayload(state.encryptedAudit, keyHex);
    state.lastDecryptResult = { ...res, isWrongKeyDemo, testedKeyFingerprint: C.shortHex(keyHex, 12, 8) };

    const box = $('aes-result-box');
    if (res.ok) {
      box.className = 'aes-result ok mt-12';
      box.innerHTML = `
        <div class="delta-top" style="margin-bottom:6px;">
          <div>
            <div class="delta-headline">✓ AUTHENTICATED — AES-256-GCM TAG VALID</div>
            <div class="delta-subline">
              Plaintext audit log decrypted locally via WebCrypto · SHA-256 integrity: ${res.hashMatches ? 'MATCH' : 'MISMATCH'}
            </div>
          </div>
          <span class="status-pill verified">DECRYPTED</span>
        </div>
        <pre class="json-mini">${escapeHtml(res.plaintext)}</pre>
      `;
    } else {
      box.className = 'aes-result fail mt-12';
      box.innerHTML = `
        <div class="delta-top" style="margin-bottom:6px;">
          <div>
            <div class="delta-headline" style="color:var(--danger-bright);">✕ DECRYPTION REJECTED — AES-256-GCM AUTH TAG INVALID</div>
            <div class="delta-subline">${escapeHtml(res.error)}</div>
          </div>
          <span class="status-pill danger">REJECTED</span>
        </div>
        <div class="trace-kv mono" style="font-size:11px;margin-top:6px;">
          WebCrypto Exception: <span class="hl-red">${escapeHtml(res.errorName)}</span><br/>
          Tested Wrong Key (1-bit flipped): <span class="hl-red">${escapeHtml(keyHex)}</span><br/>
          Zero plaintext bytes leaked — GCM authentication rejected unauthorized auditor key.
        </div>
      `;
    }
    renderAuditJsonPreview();
  }

  // ===========================================================================
  // TAB 4: LIVE BSC PRIVACY PROTOCOL INSPECTOR
  // ===========================================================================
  async function runLiveBscProbe(userTriggered = false) {
    if (state.rpcProbing) return;
    state.rpcProbing = true;

    const btn = $('btn-probe-rpc');
    btn.disabled = true;
    btn.textContent = 'Probing BSC Testnet & Mainnet…';

    try {
      const report = await B.probeAllProtocols();
      state.rpcReport = report;
      renderRpcInspector(report);
      renderAuditJsonPreview();
      if (userTriggered) {
        showToast(
          report.allLive
            ? `Live BSC RPC Verified! Testnet #${report.networks.testnet.blockNumber.toLocaleString()} · Mainnet #${report.networks.mainnet.blockNumber.toLocaleString()}`
            : 'Browser RPC unreachable — loaded clearly-badged Verified RPC Snapshot fallback.'
        );
      }
    } finally {
      state.rpcProbing = false;
      btn.disabled = false;
      btn.textContent = 'Probe Live BSC Testnet & Mainnet';
    }
  }

  function renderRpcInspector(report) {
    const tn = report.networks.testnet;
    const mn = report.networks.mainnet;

    // Header pill + tab badge + nav tag
    const headerPill = $('header-rpc-pill');
    const tabBadge = $('rpc-tab-badge');
    const navTag = $('nav-rpc-tag');

    if (report.allLive) {
      headerPill.className = 'prov-badge prov-rpc clickable';
      headerPill.querySelector('.prov-label').textContent = 'ON-CHAIN VERIFIED RPC';
      tabBadge.className = 'prov-badge prov-rpc';
      tabBadge.innerHTML = '<span class="pulse-dot"></span>ON-CHAIN VERIFIED RPC';
      navTag.className = 'mini-tag tag-rpc';
      navTag.textContent = 'LIVE RPC';
    } else {
      headerPill.className = 'prov-badge prov-snapshot clickable';
      headerPill.querySelector('.prov-label').textContent = report.anyLive ? 'PARTIAL LIVE RPC' : 'VERIFIED RPC SNAPSHOT';
      tabBadge.className = 'prov-badge prov-snapshot';
      tabBadge.innerHTML = `<span class="pulse-dot"></span>${escapeHtml(report.provenance)}`;
      navTag.className = 'mini-tag tag-snap';
      navTag.textContent = 'SNAPSHOT';
    }

    $('header-rpc-blocks').textContent = `T:${tn.blockNumber.toLocaleString()} · M:${mn.blockNumber.toLocaleString()}`;
    $('rpc-probed-at').textContent = report.allLive
      ? `Live Probed: ${report.probedAt.replace('T', ' ').slice(0, 19)} UTC`
      : `Snapshot Captured: ${report.snapshotCapturedAt.replace('T', ' ').slice(0, 19)} UTC`;

    // Render Network Cards
    const renderNetCard = (net, badgeId, metricsId) => {
      const b = $(badgeId);
      b.className = `prov-badge ${net.isLive ? 'prov-rpc' : 'prov-snapshot'}`;
      b.innerHTML = `<span class="pulse-dot"></span>${escapeHtml(net.provenance)}`;

      $(metricsId).innerHTML = `
        <div class="net-metric">
          <span class="k">Block Height</span>
          <span class="v accent-gold">#${net.blockNumber.toLocaleString()}</span>
        </div>
        <div class="net-metric">
          <span class="k">Chain ID</span>
          <span class="v">${net.chainId} (${escapeHtml(net.chainIdHex)})</span>
        </div>
        <div class="net-metric">
          <span class="k">RPC Latency</span>
          <span class="v accent-cyan">${net.latencyMs !== null ? `${net.latencyMs} ms` : 'Snapshot'}</span>
        </div>
        <div class="net-metric">
          <span class="k">Block UTC</span>
          <span class="v">${escapeHtml(String(net.blockTimestamp || '').slice(11, 19))}Z</span>
        </div>
      `;
    };

    renderNetCard(tn, 'net-badge-testnet', 'net-metrics-testnet');
    renderNetCard(mn, 'net-badge-mainnet', 'net-metrics-mainnet');

    // Render 5 Contracts
    $('rpc-contracts-grid').innerHTML = report.contracts
      .map((ct) => {
        const netTag = ct.network === 'testnet' ? 'BSC Testnet (97)' : 'BSC Mainnet (56)';
        const proxyHtml = ct.isProxy
          ? `<a class="ext-link" href="${escapeHtml(ct.implExplorerUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(C.shortHex(ct.implementation, 10, 6))} (${ct.implBytecodeBytes ? ct.implBytecodeBytes.toLocaleString() + ' B' : 'Proxy'})</a>`
          : 'Direct Contract (Non-Proxy)';

        const tokenMetaHtml = ct.expectTokenMeta
          ? `
            <div class="ckv">
              <span class="k">Decoded Symbol / Decimals</span>
              <span class="v accent-gold">${escapeHtml(ct.symbol || '—')} · ${ct.decimals !== null ? ct.decimals + ' dec' : '—'}</span>
            </div>
            <div class="ckv">
              <span class="k">Total Supply / Privacy State</span>
              <span class="v ${ct.id === 'zama-cusdc' ? 'accent-cyan' : ''}">${escapeHtml(ct.totalSupplyFormatted || '—')}</span>
            </div>`
          : `
            <div class="ckv">
              <span class="k">Protocol Role</span>
              <span class="v">${escapeHtml(ct.protocol)}</span>
            </div>
            <div class="ckv">
              <span class="k">Bytecode Fingerprint</span>
              <span class="v">${ct.codeDigest ? escapeHtml(C.shortHex(ct.codeDigest, 12, 8)) : 'Verified Snapshot'}</span>
            </div>`;

        return `
        <article class="contract-card">
          <div class="contract-top">
            <div>
              <div class="contract-name">${escapeHtml(ct.name)} <span class="muted-hint">· ${netTag}</span></div>
              <div class="contract-proto">${escapeHtml(ct.protocol)} — ${escapeHtml(ct.role)}</div>
            </div>
            <span class="status-pill ${ct.isLive ? 'verified' : 'cyan'}">${ct.deployed ? (ct.isLive ? 'LIVE VERIFIED' : 'SNAPSHOT') : 'NO CODE'}</span>
          </div>

          <div class="contract-addr-row">
            <code class="contract-addr copyable" data-copy="${escapeHtml(ct.address)}">${escapeHtml(ct.address)}</code>
            <a class="ext-link" href="${escapeHtml(ct.explorerUrl)}" target="_blank" rel="noopener noreferrer">BscScan ↗</a>
          </div>

          <div class="contract-kv-grid">
            <div class="ckv">
              <span class="k">Deployed Bytecode</span>
              <span class="v accent-emerald">${ct.bytecodeBytes.toLocaleString()} bytes${ct.isProxy ? ' (Proxy)' : ''}</span>
            </div>
            <div class="ckv">
              <span class="k">EIP-1967 Implementation</span>
              <span class="v">${proxyHtml}</span>
            </div>
            ${tokenMetaHtml}
          </div>

          <div class="contract-note">${escapeHtml(ct.privacyNote)}</div>
        </article>`;
      })
      .join('');
  }

  // ---------------------------------------------------------------------------
  // Combined JSON Audit Report Builder & Export
  // ---------------------------------------------------------------------------
  function buildAuditReportObject() {
    const xray = computeXRayMetrics();
    const intent = state.displayedIntent;
    return {
      schema: 'ShieldLens-BNB.HackathonAuditReport.v1',
      generatedAt: new Date().toISOString(),
      provenanceDisclosure: {
        onChainVerifiedRpc:
          'Direct read-only JSON-RPC calls against BNB Smart Chain Testnet & Mainnet (or clearly marked snapshot fallback).',
        inBrowserCryptoSimulation:
          'Genuine client-side WebCrypto SHA-256, 256-bit safe-prime Pedersen commitments, Merkle proofs, and AES-256-GCM; NOT broadcast on-chain.',
      },
      onChainVerifiedRpc: state.rpcReport
        ? {
            provenance: state.rpcReport.provenance,
            allLive: state.rpcReport.allLive,
            probedAt: state.rpcReport.probedAt,
            networks: {
              testnet: {
                chainId: state.rpcReport.networks.testnet.chainId,
                blockNumber: state.rpcReport.networks.testnet.blockNumber,
                blockTimestamp: state.rpcReport.networks.testnet.blockTimestamp,
                latencyMs: state.rpcReport.networks.testnet.latencyMs,
                isLive: state.rpcReport.networks.testnet.isLive,
              },
              mainnet: {
                chainId: state.rpcReport.networks.mainnet.chainId,
                blockNumber: state.rpcReport.networks.mainnet.blockNumber,
                blockTimestamp: state.rpcReport.networks.mainnet.blockTimestamp,
                latencyMs: state.rpcReport.networks.mainnet.latencyMs,
                isLive: state.rpcReport.networks.mainnet.isLive,
              },
            },
            contracts: state.rpcReport.contracts.map((c) => ({
              name: c.name,
              protocol: c.protocol,
              network: c.network,
              address: c.address,
              deployed: c.deployed,
              bytecodeBytes: c.bytecodeBytes,
              isProxy: c.isProxy,
              implementation: c.implementation,
              implBytecodeBytes: c.implBytecodeBytes,
              symbol: c.symbol,
              decimals: c.decimals,
              totalSupplyFormatted: c.totalSupplyFormatted,
              provenance: c.provenance,
            })),
          }
        : { status: 'pending' },
      inBrowserCryptoSimulation: {
        provenance: C.PROVENANCE_SIM,
        armShieldedIntent: intent
          ? {
              intentId: intent.intentId,
              title: intent.title,
              asset: intent.asset,
              commitmentMerkleRoot: intent.commitmentTree.root,
              consumedNullifier: intent.inputs[0].nullifier,
              deltaVerified: intent.deltaVerification.valid,
              homomorphicMatch: intent.deltaVerification.homomorphicMatch,
              schnorrValid: intent.deltaVerification.schnorrValid,
              tampered: Boolean(intent.tamperedState),
              resourceCounts: { inputs: intent.inputs.length, outputs: intent.outputs.length },
            }
          : null,
        leakageXRay: {
          naiveExposureScore: xray.naiveAvg,
          shieldLensExposureScore: xray.shieldAvg,
          vectors: xray.vectors.map((v) => ({
            vector: v.label,
            naive: v.naive,
            shieldLens: v.shield,
          })),
        },
        aspDualMerklePool: state.aspPool
          ? {
              depositTreeRoot: state.aspPool.depositTree.root,
              aspCleanSetRoot: state.aspPool.aspCleanTree.root,
              totalDeposits: state.aspPool.deposits.length,
              cleanDeposits: state.aspPool.cleanCount,
              flaggedDeposits: state.aspPool.flaggedCount,
              lastInspected: state.aspVerification
                ? {
                    depositId: state.aspVerification.deposit.id,
                    verdict: state.aspVerification.verdict,
                    compliant: state.aspVerification.compliant,
                  }
                : null,
            }
          : null,
        auditorViewKeyEncryption: state.encryptedAudit
          ? {
              algorithm: state.encryptedAudit.algorithm,
              viewKeyHex: '[REDACTED_IN_AUDIT_EXPORT]',
              viewKeyFingerprint: state.viewKey ? state.viewKey.fingerprint : null,
              ivHex: state.encryptedAudit.ivHex,
              authTagHex: state.encryptedAudit.authTagHex,
              payloadHash: state.encryptedAudit.payloadHash,
            }
          : null,
      },
    };
  }

  function renderAuditJsonPreview() {
    const pre = $('audit-json-preview');
    if (!pre) return;
    pre.textContent = JSON.stringify(buildAuditReportObject(), null, 2);
  }

  function exportAuditReportJson() {
    const json = JSON.stringify(buildAuditReportObject(), null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `shieldlens-bnb-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Exported ShieldLens BNB JSON Audit Report.');
  }

  // ---------------------------------------------------------------------------
  // Event Binding & Bootstrapping
  // ---------------------------------------------------------------------------
  function bindEvents() {
    // Tab switching
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    $('header-rpc-pill').addEventListener('click', () => switchTab('tab-rpc'));

    // Global copy-to-clipboard delegation
    document.addEventListener('click', (e) => {
      const target = e.target.closest('.copyable');
      if (target && target.dataset.copy) {
        copyText(target.dataset.copy);
      }
    });

    // Tab 1 presets & recipient editing
    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => loadPreset(btn.dataset.preset));
    });

    $('intent-asset').addEventListener('change', updateBalancePreview);
    $('intent-treasury').addEventListener('input', updateBalancePreview);

    $('recipients-tbody').addEventListener('input', (e) => {
      const row = e.target.closest('tr[data-idx]');
      if (!row) return;
      const idx = Number(row.dataset.idx);
      const field = e.target.dataset.field;
      if (state.recipients[idx] && field) {
        state.recipients[idx][field] = e.target.value;
        updateBalancePreview();
      }
    });

    $('recipients-tbody').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove]');
      if (!btn) return;
      const idx = Number(btn.dataset.remove);
      if (state.recipients.length <= 1) {
        showToast('Keep at least one recipient in the shielded intent.');
        return;
      }
      state.recipients.splice(idx, 1);
      renderRecipientsTable();
    });

    $('btn-add-recipient').addEventListener('click', () => {
      const n = state.recipients.length + 1;
      state.recipients.push({
        label: `Contributor #${n}`,
        role: 'Core Builder',
        address: `0x${C.randomHex(16).slice(2, 36)}`,
        amount: '2500',
      });
      renderRecipientsTable();
    });

    $('btn-compile-intent').addEventListener('click', () => {
      compileCurrentIntent().then(() => showToast('Compiled ARM Shielded Intent & Pedersen Delta Proof!'));
    });

    $('btn-tamper-intent').addEventListener('click', triggerTamperTest);
    $('btn-restore-intent').addEventListener('click', restoreHonestIntent);

    // Tab 2 defense toggles
    ['amounts', 'stealth', 'timing', 'relayer'].forEach((k) => {
      const el = $('def-' + k);
      el.addEventListener('change', () => {
        state.defenses[k] = el.checked;
        renderXRayTab();
        renderAuditJsonPreview();
      });
    });

    // Tab 3 ASP pool table & simulated additions
    $('asp-tbody').addEventListener('click', (e) => {
      const row = e.target.closest('tr[data-dep-id]');
      if (!row) return;
      inspectAspDeposit(row.dataset.depId);
    });

    $('btn-add-clean-dep').addEventListener('click', () => addSimulatedDeposit('CLEAN'));
    $('btn-add-flagged-dep').addEventListener('click', () => addSimulatedDeposit('FLAGGED'));

    // Tab 3 AES-256-GCM View-Key controls
    $('btn-rotate-key').addEventListener('click', async () => {
      await rotateViewKey();
      showToast('Rotated 256-bit AES-GCM Auditor View Key & re-encrypted audit payload.');
    });

    $('btn-copy-key').addEventListener('click', () => copyText($('viewkey-input').value.trim()));

    $('btn-decrypt-valid').addEventListener('click', async () => {
      const keyHex = $('viewkey-input').value.trim();
      await runDecrypt(keyHex, false);
      showToast(state.lastDecryptResult && state.lastDecryptResult.ok
        ? 'AES-256-GCM decryption authenticated!'
        : 'Decryption failed — check View Key.');
    });

    $('btn-decrypt-wrong').addEventListener('click', async () => {
      const baseKey = state.viewKey ? state.viewKey.keyHex : $('viewkey-input').value.trim();
      const wrongKey = C.corruptKeyHex(baseKey);
      await runDecrypt(wrongKey, true);
      showToast('Wrong 256-bit key tested — WebCrypto AES-GCM rejected auth tag!');
    });

    // Tab 4 Live BSC RPC Inspector controls
    $('btn-probe-rpc').addEventListener('click', () => runLiveBscProbe(true));
    $('btn-export-audit').addEventListener('click', exportAuditReportJson);
    $('btn-copy-audit').addEventListener('click', () => copyText($('audit-json-preview').textContent));

    // Hash routing
    window.addEventListener('hashchange', () => {
      const h = window.location.hash.replace('#', '');
      if (h) switchTab(h, false);
    });
  }

  async function init() {
    bindEvents();

    const initialHash = window.location.hash.replace('#', '');
    if (['tab-intent', 'tab-xray', 'tab-asp', 'tab-rpc'].includes(initialHash)) {
      switchTab(initialHash, false);
    }

    renderRecipientsTable();
    try {
      await compileCurrentIntent();
      await rebuildAspPool('DEP-01');
    } catch (err) {
      showToast(
        (err && err.message) ||
          'WebCrypto requires a secure context (HTTPS / GitHub Pages / localhost).'
      );
    }
    // Launch live BSC Testnet & Mainnet verification gently in background
    runLiveBscProbe(false);
  }

  document.addEventListener('DOMContentLoaded', init);
})();
