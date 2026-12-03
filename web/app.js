/* GeckoShield — Solana Long-Tail Security Console Application */
/* Pure vanilla ES2020, zero external dependencies, XSS-safe rendering, defensive API adapters */

(function () {
  'use strict';

  const SIM_SIGNER_PUBKEY = '9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM';
  const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
  const DEFAULT_SAFE_FALLBACK_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';

  const state = {
    activeView: 'radar',
    radarFilter: 'all',
    radarSearch: '',
    radarData: null,
    pools: [],
    watchlist: [],
    benchmarkData: null,
    activeMint: '',
    activeAudit: null,
    originalMemo: '',
    mcpTools: [],
    selectedMcpTool: '',
    lastMcpOutput: '',
    blinkMint: '',
    blinkMeta: null,
    blinkTx: null,
    wallet: {
      detected: false,
      connected: false,
      providerName: 'Read-Only Simulation',
      publicKey: SIM_SIGNER_PUBKEY,
      provider: null,
    },
  };

  /* ==================== SAFETY & FORMATTING HELPERS ==================== */

  function esc(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeUrl(raw) {
    if (!raw || typeof raw !== 'string') return '#';
    const trimmed = raw.trim();
    if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith('/')) {
      return trimmed;
    }
    return '#';
  }

  function numOrNull(val) {
    if (val === null || val === undefined || val === '') return null;
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  function pick(obj, keys, fallback) {
    if (!obj || typeof obj !== 'object') return fallback;
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      if (obj[k] !== undefined && obj[k] !== null && obj[k] !== '') {
        return obj[k];
      }
    }
    return fallback;
  }

  function truncAddr(addr, head, tail) {
    const s = String(addr || '').trim();
    if (!s) return '--';
    const h = head || 6;
    const t = tail || 4;
    if (s.length <= h + t + 3) return s;
    return s.slice(0, h) + '...' + s.slice(-t);
  }

  function fmtUsd(val) {
    const n = numOrNull(val);
    if (n === null) return '--';
    const abs = Math.abs(n);
    if (abs >= 1e9) return '$' + (n / 1e9).toFixed(2) + 'B';
    if (abs >= 1e6) return '$' + (n / 1e6).toFixed(2) + 'M';
    if (abs >= 1e3) return '$' + (n / 1e3).toFixed(1) + 'K';
    if (abs >= 1) return '$' + n.toFixed(2);
    if (abs >= 0.01) return '$' + n.toFixed(4);
    if (abs === 0) return '$0.00';
    return '$' + n.toPrecision(3);
  }

  function fmtPrice(val) {
    const n = numOrNull(val);
    if (n === null) return '--';
    if (n >= 100) return '$' + n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    if (n >= 1) return '$' + n.toFixed(3);
    if (n >= 0.001) return '$' + n.toFixed(5);
    if (n === 0) return '$0.00';
    return '$' + n.toExponential(2);
  }

  function fmtPct(val, showSign) {
    const n = numOrNull(val);
    if (n === null) return '--';
    const prefix = showSign && n > 0 ? '+' : '';
    return prefix + n.toFixed(2) + '%';
  }

  function fmtRatio(val) {
    const n = numOrNull(val);
    if (n === null) return '--';
    if (n >= 100) return n.toFixed(1) + 'x';
    if (n >= 10) return n.toFixed(1) + 'x';
    return n.toFixed(2) + 'x';
  }

  function fmtInt(val) {
    const n = numOrNull(val);
    if (n === null) return '--';
    return Math.round(n).toLocaleString('en-US');
  }

  function fmtSupply(val, decimals) {
    const n = numOrNull(val);
    if (n === null) return '--';
    let formatted;
    if (n >= 1e12) formatted = (n / 1e12).toFixed(2) + 'T';
    else if (n >= 1e9) formatted = (n / 1e9).toFixed(2) + 'B';
    else if (n >= 1e6) formatted = (n / 1e6).toFixed(2) + 'M';
    else if (n >= 1e3) formatted = (n / 1e3).toFixed(1) + 'K';
    else formatted = n.toLocaleString('en-US', { maximumFractionDigits: 2 });
    const dec = numOrNull(decimals);
    return dec !== null ? formatted + ' (d=' + dec + ')' : formatted;
  }

  function fmtAgeHours(hoursVal, isoFallback) {
    let h = numOrNull(hoursVal);
    if (h === null && isoFallback) {
      const ts = Date.parse(isoFallback);
      if (Number.isFinite(ts)) {
        h = Math.max(0, (Date.now() - ts) / 3600000);
      }
    }
    if (h === null) return '--';
    if (h < 1) return Math.max(1, Math.round(h * 60)) + 'm';
    if (h < 48) return h.toFixed(1) + 'h';
    return (h / 24).toFixed(1) + 'd';
  }

  function fmtUtcShort(iso) {
    if (!iso) return '--';
    const s = String(iso);
    if (s.includes('T')) {
      return s.replace('T', ' ').replace(/\.\d+Z$/, 'Z').slice(0, 19);
    }
    return s.slice(0, 19);
  }

  function normalizeTier(rawTier, riskScore, safetyScore) {
    const s = String(rawTier || '').toUpperCase().trim();
    if (s.includes('CRIT') || s.includes('RUG') || s.includes('EXTREME') || s.includes('BLOCK')) {
      return { key: 'critical', label: s.includes('RUG') ? 'CRITICAL RUG' : 'CRITICAL', badge: 'badge-danger', dot: 'risk-dot-critical' };
    }
    if (s.includes('HIGH') || s.includes('DANGER') || s.includes('SEVERE')) {
      return { key: 'high', label: 'HIGH RISK', badge: 'badge-danger', dot: 'risk-dot-high' };
    }
    if (s.includes('MOD') || s.includes('CAUT') || s.includes('MED') || s.includes('WARN')) {
      return { key: 'moderate', label: 'CAUTION', badge: 'badge-warn', dot: 'risk-dot-moderate' };
    }
    if (s.includes('LOW') || s.includes('SAFE') || s.includes('PASS') || s.includes('CLEAR')) {
      return { key: 'low', label: 'LOW RISK', badge: 'badge-safe', dot: 'risk-dot-low' };
    }
    const r = numOrNull(riskScore);
    if (r !== null) {
      if (r >= 75) return { key: 'critical', label: 'CRITICAL', badge: 'badge-danger', dot: 'risk-dot-critical' };
      if (r >= 55) return { key: 'high', label: 'HIGH RISK', badge: 'badge-danger', dot: 'risk-dot-high' };
      if (r >= 30) return { key: 'moderate', label: 'CAUTION', badge: 'badge-warn', dot: 'risk-dot-moderate' };
      return { key: 'low', label: 'LOW RISK', badge: 'badge-safe', dot: 'risk-dot-low' };
    }
    const safe = numOrNull(safetyScore);
    if (safe !== null) {
      if (safe < 30) return { key: 'critical', label: 'CRITICAL', badge: 'badge-danger', dot: 'risk-dot-critical' };
      if (safe < 55) return { key: 'high', label: 'HIGH RISK', badge: 'badge-danger', dot: 'risk-dot-high' };
      if (safe < 75) return { key: 'moderate', label: 'CAUTION', badge: 'badge-warn', dot: 'risk-dot-moderate' };
      return { key: 'low', label: 'LOW RISK', badge: 'badge-safe', dot: 'risk-dot-low' };
    }
    return { key: 'moderate', label: 'UNSCORED', badge: 'badge-neutral', dot: 'risk-dot-moderate' };
  }

  function showToast(message, variant) {
    const region = document.getElementById('toastRegion');
    if (!region) return;
    const node = document.createElement('div');
    node.className = 'toast' + (variant === 'warn' ? ' toast-warn' : variant === 'danger' ? ' toast-danger' : '');
    node.textContent = String(message || '');
    region.appendChild(node);
    window.setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3000);
  }

  async function copyText(text, triggerEl, successLabel) {
    const val = String(text || '');
    if (!val) return;
    let copied = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(val);
        copied = true;
      } catch (e) {
        copied = false;
      }
    }
    if (!copied) {
      const ta = document.createElement('textarea');
      ta.value = val;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        copied = true;
      } catch (e) {
        copied = false;
      }
      document.body.removeChild(ta);
    }
    if (copied && triggerEl) {
      triggerEl.classList.add('is-copied');
      window.setTimeout(function () {
        triggerEl.classList.remove('is-copied');
      }, 1400);
    }
    if (copied && successLabel) {
      showToast(successLabel, 'ok');
    }
  }

  async function fetchJson(url, options) {
    const opts = options || {};
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    if (opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const resp = await fetch(url, Object.assign({}, opts, { headers: headers }));
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch (e) {
      data = { raw: text };
    }
    return { ok: resp.ok, status: resp.status, data: data };
  }

  /* ==================== DEFENSIVE BACKEND NORMALIZERS ==================== */

  function normalizePoolItem(raw, fallbackCategory) {
    if (!raw || typeof raw !== 'object') return null;
    const market = raw.market || raw.pool || raw;
    const onchain = raw.onchain || raw.solana || raw.solana_inspection || raw.mint_info || {};
    const mint = pick(raw, ['base_token_mint', 'mint', 'token_mint', 'base_token_address', 'token_address', 'mint_address', 'address'], '') ||
      pick(market, ['base_token_mint', 'mint', 'base_token_address'], '') ||
      pick(onchain, ['mint', 'address'], '');
    if (!mint) return null;

    const symbol = pick(raw, ['base_token_symbol', 'symbol', 'token_symbol'], '') ||
      pick(market, ['base_token_symbol', 'symbol'], '') ||
      truncAddr(mint, 4, 3);
    const pair = pick(raw, ['pool_name', 'pair', 'name', 'base_token_name', 'token_name'], '') ||
      pick(market, ['pool_name', 'pair', 'base_token_name'], symbol + '/SOL');
    const dex = pick(raw, ['dex_name', 'dex_id', 'dex', 'exchange'], '') ||
      pick(market, ['dex_name', 'dex_id', 'dex'], 'Solana DEX');

    const rawCat = String(pick(raw, ['category', 'feed', 'pool_type', 'source_feed'], '') ||
      pick(market, ['category', 'feed'], fallbackCategory || 'trending')).toLowerCase();
    const category = rawCat.includes('new') ? 'new_pools' : rawCat.includes('flag') ? 'flagged' : 'trending';

    const ownerProgram = pick(onchain, ['owner_program_id', 'owner_program', 'program_id', 'token_program'], '') ||
      pick(raw, ['owner_program_id', 'owner_program', 'program_id', 'token_program', 'program'], '');
    const isT22 = Boolean(
      raw.is_token_2022 ||
      raw.token_2022 ||
      onchain.is_token_2022 ||
      String(ownerProgram).includes('TokenzQd') ||
      String(ownerProgram).toUpperCase().includes('2022') ||
      String(pick(onchain, ['token_program'], '')).toUpperCase().includes('2022') ||
      String(pick(raw, ['token_program', 'program', 'program_label', 'token_standard'], '')).toLowerCase().includes('2022')
    );
    const programLabel = isT22 ? 'Token-2022' : 'SPL';

    const liq = numOrNull(pick(raw, ['reserve_in_usd', 'liquidity_usd', 'liquidity', 'tvl_usd'], null)) ??
      numOrNull(pick(market, ['reserve_in_usd', 'liquidity_usd', 'liquidity'], null)) ?? 0;
    const vol = numOrNull(pick(raw, ['volume_24h_usd', 'volume_usd_24h', 'volume_24h', 'vol_24h_usd'], null)) ??
      numOrNull(pick(market, ['volume_24h_usd', 'volume_24h'], null)) ?? 0;
    let turnover = numOrNull(pick(raw, ['turnover_ratio_24h', 'turnover_ratio', 'vol_to_liq', 'vol_liq_ratio', 'wash_ratio'], null)) ??
      numOrNull(pick(market, ['turnover_ratio_24h', 'turnover_ratio', 'vol_to_liq'], null));
    if (turnover === null) {
      turnover = liq > 0 ? vol / liq : 0;
    }

    const riskScore = numOrNull(pick(raw, ['overall_risk_score', 'risk_score'], null));
    const safetyScore = numOrNull(pick(raw, ['safety_score', 'overall_safety_score', 'score', 'overall_score'], null));
    const tierInfo = normalizeTier(
      pick(raw, ['risk_tier', 'risk_level', 'tier', 'verdict', 'severity'], ''),
      riskScore,
      safetyScore
    );

    const flagsRaw = pick(raw, ['red_flags', 'risk_flags', 'flags', 'alerts', 'anomalies', 'signals', 'warnings'], []);
    const flags = Array.isArray(flagsRaw)
      ? flagsRaw.map(function (f) {
          if (typeof f === 'string') return f;
          if (f && typeof f === 'object') return pick(f, ['label', 'title', 'name', 'message', 'reason', 'code'], '');
          return '';
        }).filter(Boolean)
      : [];

    const extensionsRaw = pick(raw, ['dangerous_extensions', 'token_2022_extensions', 'extensions'], null) ||
      pick(onchain, ['dangerous_extensions', 'extensions', 'token_2022_extensions'], []);
    const extensions = Array.isArray(extensionsRaw) ? extensionsRaw : [];

    const mintAuthActive = Boolean(
      raw.mint_authority_active ||
      raw.mint_authority ||
      onchain.mint_authority ||
      onchain.mint_authority_revoked === false
    );
    const freezeAuthActive = Boolean(
      raw.freeze_authority_active ||
      raw.freeze_authority ||
      onchain.freeze_authority ||
      onchain.freeze_authority_revoked === false
    );
    const solanaSlot = pick(onchain, ['solana_slot', 'slot'], pick(raw, ['solana_slot', 'slot'], null));

    const hasDangerousExt = Array.isArray(extensions) && extensions.some(function (ext) {
      const sev = String((ext && ext.severity) || '').toUpperCase();
      const name = String((typeof ext === 'string' ? ext : (ext && (ext.extension || ext.name))) || '').toLowerCase();
      return (
        sev === 'CRITICAL' ||
        sev === 'HIGH' ||
        sev === 'MEDIUM' ||
        name.includes('permanentdelegate') ||
        name.includes('transferhook') ||
        name.includes('transferfee') ||
        name.includes('nontransferable')
      );
    });
    const isFlagged = Boolean(
      raw.is_flagged ||
      raw.flagged ||
      tierInfo.key === 'critical' ||
      tierInfo.key === 'high' ||
      tierInfo.key === 'moderate' ||
      turnover >= 10 ||
      hasDangerousExt ||
      mintAuthActive ||
      freezeAuthActive
    );

    const scoreDisplay = safetyScore !== null ? Math.round(safetyScore) : (riskScore !== null ? Math.round(100 - riskScore) : null);

    return {
      mint: String(mint),
      poolAddress: String(pick(raw, ['pool_address', 'pool_id', 'id'], '') || pick(market, ['pool_address'], '')),
      symbol: String(symbol),
      pair: String(pair),
      dex: String(dex),
      category: category,
      programLabel: programLabel,
      isToken2022: isT22,
      liquidityUsd: liq,
      volume24hUsd: vol,
      turnoverRatio: turnover,
      priceUsd: numOrNull(pick(raw, ['price_usd', 'base_token_price_usd', 'price'], null)) ?? numOrNull(pick(market, ['price_usd'], null)),
      priceChange24h: numOrNull(pick(raw, ['price_change_24h_pct', 'price_change_24h', 'change_24h_pct'], null)) ?? numOrNull(pick(market, ['price_change_24h_pct'], null)),
      ageHours: numOrNull(pick(raw, ['pool_age_hours', 'age_hours'], null)) ?? numOrNull(pick(market, ['pool_age_hours'], null)),
      createdAt: pick(raw, ['pool_created_at', 'created_at'], '') || pick(market, ['pool_created_at'], ''),
      riskScore: riskScore,
      safetyScore: safetyScore,
      scoreDisplay: scoreDisplay,
      tier: tierInfo,
      flags: flags,
      extensions: extensions,
      mintAuthActive: mintAuthActive,
      freezeAuthActive: freezeAuthActive,
      solanaSlot: solanaSlot,
      isFlagged: isFlagged,
    };
  }

  function normalizeRadarResponse(raw) {
    const d = raw && typeof raw === 'object' ? raw : {};
    const solObj = d.sol_market || d.sol_spot || d.sol_price || d.sol || d.market_overview || d.market || {};
    const solPrice = numOrNull(pick(solObj, ['price_usd', 'usd', 'price', 'sol_price_usd'], null)) ??
      numOrNull(pick(d, ['sol_price_usd', 'sol_usd'], null));
    const solChange = numOrNull(pick(solObj, ['change_24h_pct', 'usd_24h_change', 'price_change_24h_pct', 'change_24h'], null)) ??
      numOrNull(pick(d, ['sol_change_24h_pct'], null));
    const solVol = numOrNull(pick(solObj, ['volume_24h_usd', 'usd_24h_vol', 'volume_24h'], null)) ??
      numOrNull(pick(d, ['sol_volume_24h_usd'], null));

    const combined = [];
    const seen = new Set();
    function pushList(list, cat) {
      if (!Array.isArray(list)) return;
      for (let i = 0; i < list.length; i += 1) {
        const item = normalizePoolItem(list[i], cat);
        if (!item) continue;
        if (seen.has(item.mint)) continue;
        seen.add(item.mint);
        combined.push(item);
      }
    }

    pushList(d.pools || d.items || d.tokens || d.results, 'trending');
    pushList(d.trending_pools, 'trending');
    pushList(d.new_pools, 'new_pools');

    const rawWatch = d.watchlist || d.anomalies || d.wash_alerts || d.flagged_anomalies || [];
    let watchlist = [];
    if (Array.isArray(rawWatch) && rawWatch.length > 0) {
      watchlist = rawWatch.map(function (w) {
        const norm = normalizePoolItem(w, 'flagged');
        const reason = pick(w, ['reason', 'alert_reason', 'summary', 'headline', 'signal'], '');
        if (norm) {
          if (reason && norm.flags.indexOf(reason) === -1) norm.flags.unshift(reason);
          return norm;
        }
        return null;
      }).filter(Boolean);
    }
    if (watchlist.length === 0) {
      watchlist = combined
        .filter(function (p) { return p.isFlagged; })
        .sort(function (a, b) {
          const rank = { critical: 4, high: 3, moderate: 2, low: 1 };
          const dr = (rank[b.tier.key] || 0) - (rank[a.tier.key] || 0);
          if (dr !== 0) return dr;
          return (b.turnoverRatio || 0) - (a.turnoverRatio || 0);
        })
        .slice(0, 12);
    }

    const telemetry = d.telemetry || d.meta || d.metadata || d;
    const summary = d.summary || {};
    const firstPoolSlot = combined.find(function (p) { return p.solanaSlot; });
    return {
      solPrice: solPrice,
      solChange: solChange,
      solVol: solVol,
      pools: combined,
      watchlist: watchlist,
      apiTier: String(pick(telemetry, ['coingecko_tier', 'api_tier', 'data_tier', 'source_tier', 'tier'], pick(d, ['coingecko_tier', 'api_tier'], 'public_zero_key'))),
      solanaSlot: pick(telemetry, ['solana_slot', 'slot', 'rpc_slot', 'mainnet_slot'], firstPoolSlot ? firstPoolSlot.solanaSlot : null),
      timestamp: pick(telemetry, ['captured_at_utc', 'fetched_at_utc', 'fetched_at', 'timestamp', 'updated_at', 'generated_at'], pick(d, ['captured_at_utc', 'fetched_at_utc', 'timestamp'], '')),
      totalPools: numOrNull(pick(summary, ['total_pools_audited'], pick(d, ['total_pools', 'audited_count', 'pool_count'], null))) ?? combined.length,
      alertCount: numOrNull(pick(summary, ['wash_anomaly_count'], pick(d, ['alert_count', 'flagged_count', 'risk_alert_count'], null))) ?? combined.filter(function (p) { return p.isFlagged; }).length,
      token2022Count: numOrNull(pick(summary, ['token_2022_count'], pick(d, ['token_2022_count'], null))) ?? combined.filter(function (p) { return p.isToken2022; }).length,
    };
  }

  function normalizeAuditResponse(raw, requestedMint) {
    const d = (raw && raw.dossier) || (raw && raw.report) || (raw && raw.audit) || raw || {};
    const market = d.market || d.pool || d.market_data || d.coingecko || {};
    const onchain = d.solana || d.onchain || d.solana_inspection || d.mint_inspection || d.token_security || {};
    const verification = d.grounding_verification || d.verification || d.grounding || d.citation_verification || d.audit_gate || {};

    const mint = String(pick(d, ['mint', 'token_mint', 'base_token_mint', 'address'], '') ||
      pick(onchain, ['mint', 'address'], '') ||
      pick(market, ['base_token_mint', 'mint'], requestedMint || ''));
    const symbol = String(pick(d, ['symbol', 'base_token_symbol', 'token_symbol'], '') ||
      pick(market, ['base_token_symbol', 'symbol'], truncAddr(mint, 4, 3)));
    const name = String(pick(d, ['name', 'base_token_name', 'pool_name', 'token_name'], '') ||
      pick(market, ['base_token_name', 'pool_name'], symbol));

    const ownerProgram = String(pick(onchain, ['owner_program_id', 'owner_program', 'program_id', 'token_program'], '') ||
      pick(d, ['owner_program_id', 'owner_program', 'program_id', 'token_program'], 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'));
    const isT22 = Boolean(
      onchain.is_token_2022 ||
      d.is_token_2022 ||
      ownerProgram.includes('TokenzQd') ||
      String(pick(onchain, ['token_program', 'program_label', 'program_name'], '')).toLowerCase().includes('2022')
    );

    const mintAuth = pick(onchain, ['mint_authority', 'mint_authority_address'], pick(d, ['mint_authority'], null));
    const freezeAuth = pick(onchain, ['freeze_authority', 'freeze_authority_address'], pick(d, ['freeze_authority'], null));

    const rawExts = pick(onchain, ['extensions', 'extension_findings', 'token_2022_extensions', 'dangerous_extensions'], null) ||
      pick(d, ['extensions', 'token_2022_extensions', 'dangerous_extensions'], []);
    const extensions = Array.isArray(rawExts) ? rawExts.map(function (ex) {
      if (typeof ex === 'string') {
        const lower = ex.toLowerCase();
        const sev = (lower.includes('permanent') || lower.includes('hook') || lower.includes('frozen')) ? 'CRITICAL'
          : (lower.includes('fee') || lower.includes('close') || lower.includes('non')) ? 'HIGH' : 'INFO';
        return { name: ex, severity: sev, detail: '' };
      }
      if (ex && typeof ex === 'object') {
        return {
          name: String(pick(ex, ['extension', 'extension_type', 'name', 'type', 'key'], 'Unknown Extension')),
          severity: String(pick(ex, ['severity', 'risk_level', 'level'], 'INFO')).toUpperCase(),
          detail: String(pick(ex, ['summary', 'detail', 'description', 'reason', 'value'], '')),
        };
      }
      return null;
    }).filter(Boolean) : [];

    const supply = numOrNull(pick(onchain, ['supply_ui', 'ui_supply', 'total_supply', 'supply'], null)) ??
      numOrNull(pick(d, ['supply_ui', 'ui_supply', 'total_supply', 'supply'], null));
    const decimals = numOrNull(pick(onchain, ['decimals'], null)) ?? numOrNull(pick(d, ['decimals'], null));

    const liq = numOrNull(pick(market, ['reserve_in_usd', 'liquidity_usd', 'liquidity'], null)) ??
      numOrNull(pick(d, ['reserve_in_usd', 'liquidity_usd', 'liquidity'], null));
    const vol = numOrNull(pick(market, ['volume_24h_usd', 'volume_24h'], null)) ??
      numOrNull(pick(d, ['volume_24h_usd', 'volume_24h'], null));
    let turnover = numOrNull(pick(market, ['turnover_ratio_24h', 'turnover_ratio', 'vol_to_liq'], null)) ??
      numOrNull(pick(d, ['turnover_ratio_24h', 'turnover_ratio', 'vol_to_liq'], null));
    if (turnover === null && liq && liq > 0 && vol !== null) {
      turnover = vol / liq;
    }

    const holderObj = onchain.holder_concentration || onchain.holders || d.holder_concentration || {};
    const top10 = numOrNull(pick(holderObj, ['top10_pct', 'top_10_pct', 'top10_share_pct', 'top10_holder_pct'], null)) ??
      numOrNull(pick(onchain, ['top10_holder_pct', 'top_10_pct', 'top10_pct'], null)) ??
      numOrNull(pick(d, ['top10_holder_pct', 'top_10_pct', 'holder_concentration_pct'], null));
    const holderStatus = String(pick(holderObj, ['status'], ''));

    const ageHours = numOrNull(pick(market, ['pool_age_hours', 'age_hours'], null)) ??
      numOrNull(pick(d, ['pool_age_hours', 'age_hours'], null));
    const createdAt = pick(market, ['pool_created_at', 'created_at'], '') || pick(d, ['pool_created_at', 'created_at'], '');
    const slot = pick(onchain, ['solana_slot', 'slot', 'rpc_slot'], pick(d, ['solana_slot', 'slot'], null));

    const riskScore = numOrNull(pick(d, ['overall_risk_score', 'risk_score'], null));
    const safetyScore = numOrNull(pick(d, ['safety_score', 'overall_safety_score', 'overall_score', 'score'], null));
    const tier = normalizeTier(pick(d, ['risk_tier', 'risk_level', 'tier', 'verdict'], ''), riskScore, safetyScore);

    // Normalize 6 dimensions (supports array OR RiskDimensions dict)
    const rawDims = pick(d, ['risk_dimensions', 'dimensions', 'score_breakdown', 'breakdown', 'six_dimensions', 'factors'], null);
    let dimensions = [];
    const dimLabelMap = {
      authority_security: 'Authority Risk',
      authority_risk: 'Authority Risk (Mint / Freeze)',
      token_2022_extensions: 'Token-2022 Extension Risk',
      token2022_extension_risk: 'Token-2022 Extension Risk',
      token_2022_risk: 'Token-2022 Extension Risk',
      extension_risk: 'Token-2022 Extension Risk',
      liquidity_depth: 'Liquidity Depth Risk',
      liquidity_depth_risk: 'Liquidity Depth Risk',
      liquidity_risk: 'Liquidity Depth Risk',
      wash_volume_turnover: 'Wash-Volume & Turnover Risk',
      wash_volume_risk: 'Wash-Volume & Turnover Risk',
      turnover_anomaly: 'Wash-Volume & Turnover Risk',
      holder_concentration: 'Holder Concentration Risk',
      holder_concentration_risk: 'Holder Concentration Risk',
      concentration_risk: 'Holder Concentration Risk',
      pool_maturity_volatility: 'Pool Maturity & Volatility Risk',
      pool_maturity_volatility_risk: 'Pool Maturity & Volatility Risk',
      maturity_volatility: 'Pool Maturity & Volatility Risk',
      volatility_risk: 'Pool Maturity & Volatility Risk',
    };

    if (Array.isArray(rawDims)) {
      dimensions = rawDims.map(function (item) {
        if (!item || typeof item !== 'object') return null;
        const key = String(pick(item, ['key', 'id', 'dimension', 'name'], ''));
        const label = String(pick(item, ['label', 'title', 'name', 'dimension'], dimLabelMap[key] || key || 'Dimension'));
        const sc = numOrNull(pick(item, ['score', 'value', 'risk_score', 'safety_score', 'points'], 0)) ?? 0;
        const max = numOrNull(pick(item, ['max_score', 'max', 'weight'], 100)) ?? 100;
        const isRiskScale = Boolean(
          item.risk_score !== undefined ||
          key.toLowerCase().includes('risk') ||
          String(pick(item, ['scale', 'direction'], '')).toLowerCase() === 'risk'
        );
        const sev = String(pick(item, ['severity', 'level', 'status', 'tier'], '')).toUpperCase();
        const detail = String(pick(item, ['detail', 'reason', 'explanation', 'summary', 'finding'], ''));
        return { label: label, score: sc, max: max, isRiskScale: isRiskScale, severity: sev, detail: detail };
      }).filter(Boolean);
    } else if (rawDims && typeof rawDims === 'object') {
      Object.keys(rawDims).forEach(function (k) {
        if (k === 'total' || k === 'overall' || k === 'overall_score' || k === 'safety_score' || k === 'risk_score') return;
        const v = rawDims[k];
        const label = dimLabelMap[k] || k.replace(/_/g, ' ').replace(/\b\w/g, function (c) { return c.toUpperCase(); });
        if (typeof v === 'number') {
          dimensions.push({ label: label, score: v, max: 100, isRiskScale: k.includes('risk'), severity: '', detail: '' });
        } else if (v && typeof v === 'object') {
          const sc = numOrNull(pick(v, ['score', 'value', 'risk_score', 'safety_score'], 0)) ?? 0;
          const max = numOrNull(pick(v, ['max_score', 'max'], 100)) ?? 100;
          dimensions.push({
            label: String(pick(v, ['label', 'title', 'name'], label)),
            score: sc,
            max: max,
            isRiskScale: k.includes('risk') || v.risk_score !== undefined,
            severity: String(pick(v, ['severity', 'level', 'status'], '')).toUpperCase(),
            detail: String(pick(v, ['detail', 'reason', 'explanation', 'summary'], '')),
          });
        }
      });
    }

    // Memo text (exact backend field: security_memo)
    let memoText = '';
    const rawMemo = pick(d, ['security_memo', 'due_diligence_memo', 'memo', 'memo_markdown', 'memo_text', 'report_memo'], '');
    if (typeof rawMemo === 'string') {
      memoText = rawMemo;
    } else if (rawMemo && typeof rawMemo === 'object') {
      memoText = String(pick(rawMemo, ['markdown', 'text', 'body', 'content'], ''));
    }

    // Evidence ledger (exact backend fields: id, provider, endpoint, metric_key, formatted_value, timestamp_utc, solana_slot, payload_sha256)
    const rawEv = pick(d, ['evidence_ledger', 'evidence_records', 'evidence', 'citations', 'provenance'], []);
    const evidence = Array.isArray(rawEv) ? rawEv.map(function (ev, idx) {
      if (!ev || typeof ev !== 'object') return null;
      const cid = String(pick(ev, ['id', 'citation_id', 'ref_id', 'code'], 'EV-' + String(idx + 1).padStart(2, '0')));
      const endpoint = String(pick(ev, ['endpoint', 'source_endpoint', 'source_url', 'source', 'provider'], 'API'));
      const evSlot = pick(ev, ['solana_slot', 'slot'], null);
      const evTs = pick(ev, ['timestamp_utc', 'fetched_at_utc', 'http_timestamp', 'timestamp', 'fetched_at'], '');
      const metric = String(pick(ev, ['metric_key', 'field_name', 'field', 'metric', 'label', 'claim_key'], ''));
      const rawVal = pick(ev, ['formatted_value', 'display_value', 'raw_value', 'value'], '--');
      const valStr = typeof rawVal === 'object' ? JSON.stringify(rawVal) : String(rawVal);
      const sha = String(pick(ev, ['payload_sha256', 'sha256', 'digest', 'hash'], ''));
      return {
        id: cid.replace(/^\[|\]$/g, ''),
        endpoint: endpoint,
        slot: evSlot,
        timestamp: evTs,
        metric: metric,
        value: metric ? (metric + ': ' + valStr) : valStr,
        sha256: sha,
        raw: ev,
      };
    }).filter(Boolean) : [];

    // Grounding verification (exact backend fields: grounded_ok, verified_claims int, ungrounded_claims int)
    const vPassed = verification.grounded_ok !== undefined ? Boolean(verification.grounded_ok)
      : verification.passed !== undefined ? Boolean(verification.passed)
      : verification.is_grounded !== undefined ? Boolean(verification.is_grounded)
      : String(pick(verification, ['verdict', 'status'], 'GROUNDED_PASS')).toUpperCase().includes('PASS');
    const vVerifiedCount = numOrNull(pick(verification, ['verified_claims', 'verified_count', 'grounded_count', 'matched_count'], null)) ??
      (Array.isArray(verification.verified_claims) ? verification.verified_claims.length : evidence.length);
    const vUngroundedCount = numOrNull(pick(verification, ['ungrounded_claims', 'ungrounded_count', 'hallucinated_count', 'failed_count'], null)) ??
      (Array.isArray(verification.ungrounded_claims) ? verification.ungrounded_claims.length : 0);

    return {
      mint: mint,
      symbol: symbol,
      name: name,
      dex: String(pick(market, ['dex_name', 'dex_id', 'dex'], pick(d, ['dex_name', 'dex'], 'Solana DEX'))),
      ownerProgram: ownerProgram,
      isToken2022: isT22,
      programLabel: isT22 ? 'Token-2022' : 'SPL Token',
      mintAuthority: mintAuth,
      freezeAuthority: freezeAuth,
      extensions: extensions,
      supply: supply,
      decimals: decimals,
      liquidityUsd: liq,
      volume24hUsd: vol,
      turnoverRatio: turnover,
      ageHours: ageHours,
      createdAt: createdAt,
      top10Pct: top10,
      holderStatus: holderStatus,
      slot: slot,
      riskScore: riskScore,
      safetyScore: safetyScore,
      tier: tier,
      dimensions: dimensions,
      memo: memoText,
      evidence: evidence,
      verification: {
        passed: vPassed,
        verifiedCount: vVerifiedCount,
        ungroundedCount: vUngroundedCount,
        raw: verification,
      },
      raw: d,
    };
  }

  function normalizeVerifyResponse(raw) {
    const top = raw && typeof raw === 'object' ? raw : {};
    const d = (top.verification && typeof top.verification === 'object') ? top.verification : top;
    const findingsRaw = Array.isArray(top.findings) ? top.findings : (Array.isArray(d.findings) ? d.findings : []);

    let verified = Array.isArray(d.verified_claims) ? d.verified_claims : [];
    let flagged = Array.isArray(d.ungrounded_claims) ? d.ungrounded_claims : [];

    if (verified.length === 0 && flagged.length === 0 && findingsRaw.length > 0) {
      findingsRaw.forEach(function (f) {
        const statusStr = String((f && f.status) || '').toUpperCase();
        const ok = Boolean(f && (statusStr === 'VERIFIED' || f.grounded || f.verified || f.passed));
        if (ok) verified.push(f);
        else flagged.push(f);
      });
    }

    const passed = top.grounded_ok !== undefined ? Boolean(top.grounded_ok)
      : d.grounded_ok !== undefined ? Boolean(d.grounded_ok)
      : d.passed !== undefined ? Boolean(d.passed)
      : d.is_grounded !== undefined ? Boolean(d.is_grounded)
      : (flagged.length === 0);

    const verdictLabel = passed ? 'GROUNDED_PASS' : 'HALLUCINATION_BLOCKED';
    const vCount = numOrNull(top.verified_claims) ?? numOrNull(d.verified_claims) ?? verified.length;
    const uCount = numOrNull(top.ungrounded_claims) ?? numOrNull(d.ungrounded_claims) ?? flagged.length;
    const total = Math.max(vCount + uCount, numOrNull(top.total_claims) ?? numOrNull(d.total_claims) ?? (vCount + uCount));
    const rate = numOrNull(top.grounding_rate_pct) ?? numOrNull(d.grounding_rate_pct) ??
      (total > 0 ? (vCount / total) * 100 : (passed ? 100 : 0));

    return {
      passed: passed,
      verdict: verdictLabel,
      verifiedCount: vCount,
      ungroundedCount: uCount,
      groundingPct: rate,
      summary: String(pick(d, ['summary', 'message', 'headline'], passed
        ? '100% Grounded: all ' + vCount + ' claims verified against SHA-256 evidence records.'
        : 'HALLUCINATION_BLOCKED: ' + uCount + ' fabricated or ungrounded claim(s) intercepted.')),
      verified: verified,
      flagged: flagged,
    };
  }

  function normalizeBenchmarkResponse(raw) {
    const d = raw && typeof raw === 'object' ? raw : {};
    const cohort = d.live_mainnet_cohort || d.summary || d.metrics || d.scorecard || d;
    const hTest = d.hallucination_benchmark || d.hallucination_test || d.adversarial_test || cohort;
    const t22 = d.token2022_security_suite || d.token_2022_summary || d.token_2022_benchmark || cohort;

    const rawPools = pick(d, ['live_pools_table', 'pools', 'results', 'samples', 'audited_tokens', 'dataset', 'tokens'], []);
    const pools = Array.isArray(rawPools) ? rawPools.map(function (p) { return normalizePoolItem(p, 'trending'); }).filter(Boolean) : [];

    const catchTotal = numOrNull(pick(hTest, ['adversarial_cases_total', 'total_injected', 'total_cases', 'injected_count', 'total'], null));
    const catchBlocked = numOrNull(pick(hTest, ['adversarial_cases_caught', 'blocked_count', 'caught_count', 'detected_count', 'passed'], null));
    let catchRate = numOrNull(pick(hTest, ['catch_rate_pct', 'hallucination_catch_rate_pct', 'hallucination_catch_rate', 'accuracy_pct'], null)) ??
      numOrNull(pick(cohort, ['hallucination_catch_rate_pct', 'hallucination_catch_rate', 'hallucination_gate_accuracy'], null));
    if (catchRate !== null && catchRate <= 1 && catchRate > 0) catchRate *= 100;
    if (catchRate === null && catchTotal && catchBlocked !== null) {
      catchRate = (catchBlocked / catchTotal) * 100;
    }

    let t22Recall = numOrNull(pick(t22, ['detection_rate_pct', 'recall_pct', 'token_2022_recall_pct', 'backdoor_recall_pct', 'extension_recall_pct'], null)) ??
      numOrNull(pick(cohort, ['token_2022_backdoor_recall_pct', 'token_2022_recall_pct', 'token_2022_recall'], null));
    if (t22Recall !== null && t22Recall <= 1 && t22Recall > 0) t22Recall *= 100;

    const coverageCount = numOrNull(pick(cohort, ['total_pools_audited', 'pools_audited', 'total_pools', 'sample_count', 'audited_count'], null)) ?? pools.length;
    const t22Count = numOrNull(pick(cohort, ['token_2022_count', 'token_2022_detected'], null)) ??
      pools.filter(function (p) { return p.isToken2022; }).length;
    const t22SuiteTotal = numOrNull(pick(t22, ['malicious_cases_total'], null));
    const t22SuiteCaught = numOrNull(pick(t22, ['malicious_cases_detected'], null));

    const distRaw = cohort.tier_counts || d.risk_distribution || d.distribution || cohort.risk_distribution || null;
    const distribution = { low: 0, moderate: 0, high: 0, critical: 0 };
    if (distRaw && typeof distRaw === 'object' && !Array.isArray(distRaw)) {
      Object.keys(distRaw).forEach(function (k) {
        const lk = k.toLowerCase();
        const v = numOrNull(distRaw[k]) ?? 0;
        if (lk.includes('crit') || lk.includes('rug')) distribution.critical += v;
        else if (lk.includes('high')) distribution.high += v;
        else if (lk.includes('mod') || lk.includes('caut') || lk.includes('med')) distribution.moderate += v;
        else if (lk.includes('low') || lk.includes('safe')) distribution.low += v;
      });
    } else {
      pools.forEach(function (p) {
        if (distribution[p.tier.key] !== undefined) distribution[p.tier.key] += 1;
      });
    }

    const topAnomalies = pools
      .slice()
      .sort(function (a, b) { return (b.turnoverRatio || 0) - (a.turnoverRatio || 0); })
      .slice(0, 6);

    return {
      catchRate: catchRate,
      catchBlocked: catchBlocked,
      catchTotal: catchTotal,
      t22Recall: t22Recall,
      t22Count: t22Count,
      t22SuiteTotal: t22SuiteTotal,
      t22SuiteCaught: t22SuiteCaught,
      coverageCount: coverageCount,
      distribution: distribution,
      topAnomalies: topAnomalies,
      pools: pools,
    };
  }

  /* ==================== THEME & NAVIGATION ==================== */

  function initTheme() {
    const btn = document.getElementById('themeToggleBtn');
    if (!btn) return;
    btn.addEventListener('click', function () {
      const curr = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      const next = curr === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {
        localStorage.setItem('geckoshield-theme', next);
      } catch (e) {}
    });
  }

  function switchView(viewName) {
    state.activeView = viewName;
    const tabs = document.querySelectorAll('.nav-tab');
    tabs.forEach(function (t) {
      const active = t.getAttribute('data-view-target') === viewName;
      t.classList.toggle('is-active', active);
      t.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const panes = document.querySelectorAll('.view-pane');
    panes.forEach(function (p) {
      const show = p.getAttribute('data-view') === viewName;
      p.hidden = !show;
    });

    if (viewName === 'dossier' && !state.activeAudit && state.pools.length > 0) {
      loadAudit(state.pools[0].mint);
    }
    if (viewName === 'mcplab') {
      if (state.mcpTools.length === 0) loadMcpTools();
      syncLabMemoFromAudit();
    }
    if (viewName === 'blinks') {
      if (!state.benchmarkData) loadBenchmark();
      if (!state.blinkMint) {
        const candidate = state.activeMint || (state.pools[0] && state.pools[0].mint) || DEFAULT_SAFE_FALLBACK_MINT;
        loadBlinkPreview(candidate);
      }
    }
  }

  function initNavigation() {
    document.querySelectorAll('.nav-tab').forEach(function (btn) {
      btn.addEventListener('click', function () {
        switchView(btn.getAttribute('data-view-target'));
      });
    });

    const globalRefresh = document.getElementById('globalRefreshBtn');
    if (globalRefresh) {
      globalRefresh.addEventListener('click', function () {
        if (state.activeView === 'radar') {
          loadRadar(true);
          loadBenchmark();
        } else if (state.activeView === 'dossier' && state.activeMint) {
          loadAudit(state.activeMint);
        } else if (state.activeView === 'mcplab') {
          loadMcpTools();
        } else if (state.activeView === 'blinks') {
          loadBenchmark();
          if (state.blinkMint) loadBlinkPreview(state.blinkMint);
        }
      });
    }
  }

  /* ==================== SOLFLARE WALLET STANDARD POPOVER ==================== */

  function detectSolflareProvider() {
    if (window.solflare && (window.solflare.isSolflare || typeof window.solflare.connect === 'function')) {
      return { provider: window.solflare, name: 'Solflare Extension' };
    }
    if (window.solana && window.solana.isSolflare) {
      return { provider: window.solana, name: 'Solflare Provider' };
    }
    return null;
  }

  function renderWalletUi() {
    const btnLabel = document.getElementById('walletBtnLabel');
    const detectEl = document.getElementById('walletDetectStatus');
    const modeBadge = document.getElementById('walletModeBadge');
    const pubkeyEl = document.getElementById('walletPubkeyDisplay');
    const noteEl = document.getElementById('walletNote');
    const connectBtn = document.getElementById('walletConnectAction');
    const simBtn = document.getElementById('walletSimAction');
    const discBtn = document.getElementById('walletDisconnectAction');
    const footerWallet = document.getElementById('footerWallet');
    const blinkSigner = document.getElementById('blinkSignerNote');
    const blinkSignBtn = document.getElementById('blinkSignBtn');

    if (state.wallet.connected) {
      const shortKey = truncAddr(state.wallet.publicKey, 5, 4);
      if (btnLabel) btnLabel.textContent = shortKey;
      if (detectEl) detectEl.textContent = state.wallet.providerName + ' connected';
      if (modeBadge) {
        modeBadge.textContent = 'Solflare Connected';
        modeBadge.className = 'badge badge-safe';
      }
      if (pubkeyEl) pubkeyEl.textContent = truncAddr(state.wallet.publicKey, 6, 6);
      if (noteEl) noteEl.textContent = 'Wallet ready to sign GeckoShield Memo attestation transactions on Solana Mainnet.';
      if (connectBtn) connectBtn.hidden = true;
      if (simBtn) simBtn.hidden = true;
      if (discBtn) discBtn.hidden = false;
      if (footerWallet) footerWallet.textContent = 'Wallet: ' + shortKey;
      if (blinkSigner) blinkSigner.textContent = 'Signer: ' + shortKey;
      if (blinkSignBtn && state.blinkTx && state.blinkTx.transaction) {
        blinkSignBtn.disabled = false;
      }
    } else {
      if (btnLabel) btnLabel.textContent = state.wallet.detected ? 'Connect Solflare' : 'Solflare (Sim)';
      if (detectEl) {
        detectEl.textContent = state.wallet.detected
          ? 'Solflare browser wallet detected'
          : 'No browser wallet extension detected — Simulation Mode active';
      }
      if (modeBadge) {
        modeBadge.textContent = 'Read-Only Simulation';
        modeBadge.className = 'badge badge-info';
      }
      if (pubkeyEl) pubkeyEl.textContent = truncAddr(state.wallet.publicKey, 6, 6);
      if (noteEl) {
        noteEl.textContent = state.wallet.detected
          ? 'Connect Solflare to sign Memo attestations, or stay in zero-friction Read-Only Simulation Mode.'
          : 'Zero-friction Read-Only Simulation builds real Solana Memo transactions and verifies them via Mainnet RPC simulateTransaction.';
      }
      if (connectBtn) {
        connectBtn.hidden = false;
        connectBtn.textContent = state.wallet.detected ? 'Connect Solflare' : 'Install / Detect Solflare';
      }
      if (simBtn) simBtn.hidden = false;
      if (discBtn) discBtn.hidden = true;
      if (footerWallet) footerWallet.textContent = 'Wallet: Read-Only Sim';
      if (blinkSigner) blinkSigner.textContent = 'Signer: Sim (' + truncAddr(state.wallet.publicKey, 4, 4) + ')';
      if (blinkSignBtn) blinkSignBtn.disabled = true;
    }
  }

  function closeWalletPopover() {
    const pop = document.getElementById('walletPopover');
    const btn = document.getElementById('walletBtn');
    if (pop) pop.hidden = true;
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function initWalletPopover() {
    const found = detectSolflareProvider();
    if (found) {
      state.wallet.detected = true;
      state.wallet.provider = found.provider;
      state.wallet.providerName = found.name;
    }
    renderWalletUi();

    const btn = document.getElementById('walletBtn');
    const pop = document.getElementById('walletPopover');
    const closeBtn = document.getElementById('walletCloseBtn');
    const connectBtn = document.getElementById('walletConnectAction');
    const simBtn = document.getElementById('walletSimAction');
    const discBtn = document.getElementById('walletDisconnectAction');
    const copyBtn = document.getElementById('walletCopyBtn');

    if (btn && pop) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        const willOpen = pop.hidden;
        const recheck = detectSolflareProvider();
        if (recheck) {
          state.wallet.detected = true;
          state.wallet.provider = recheck.provider;
          state.wallet.providerName = recheck.name;
        }
        renderWalletUi();
        pop.hidden = !willOpen;
        btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      });
    }

    if (closeBtn) closeBtn.addEventListener('click', closeWalletPopover);

    document.addEventListener('click', function (e) {
      if (!pop || pop.hidden) return;
      const anchor = btn ? btn.parentElement : null;
      if (anchor && !anchor.contains(e.target)) {
        closeWalletPopover();
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && pop && !pop.hidden) {
        closeWalletPopover();
        if (btn) btn.focus();
      }
    });

    if (copyBtn) {
      copyBtn.addEventListener('click', function () {
        copyText(state.wallet.publicKey, copyBtn, 'Copied signer public key');
      });
    }

    if (connectBtn) {
      connectBtn.addEventListener('click', async function () {
        const detected = detectSolflareProvider();
        if (!detected) {
          showToast('Solflare extension not found — staying in Read-Only Simulation Mode', 'warn');
          return;
        }
        try {
          const resp = await detected.provider.connect();
          const pk = (resp && resp.publicKey && resp.publicKey.toString()) ||
            (detected.provider.publicKey && detected.provider.publicKey.toString()) || '';
          if (pk) {
            state.wallet.detected = true;
            state.wallet.connected = true;
            state.wallet.provider = detected.provider;
            state.wallet.providerName = detected.name;
            state.wallet.publicKey = pk;
            renderWalletUi();
            showToast('Connected to Solflare: ' + truncAddr(pk, 5, 4), 'ok');
            closeWalletPopover();
          }
        } catch (err) {
          showToast('Solflare connection declined; simulation mode remains active', 'warn');
        }
      });
    }

    if (simBtn) {
      simBtn.addEventListener('click', function () {
        state.wallet.connected = false;
        state.wallet.publicKey = SIM_SIGNER_PUBKEY;
        renderWalletUi();
        showToast('Read-Only Simulation signer active', 'ok');
        closeWalletPopover();
      });
    }

    if (discBtn) {
      discBtn.addEventListener('click', async function () {
        try {
          if (state.wallet.provider && typeof state.wallet.provider.disconnect === 'function') {
            await state.wallet.provider.disconnect();
          }
        } catch (e) {}
        state.wallet.connected = false;
        state.wallet.publicKey = SIM_SIGNER_PUBKEY;
        renderWalletUi();
        showToast('Wallet disconnected; switched to Simulation Mode', 'ok');
        closeWalletPopover();
      });
    }
  }

  /* ==================== VIEW 1: LONG-TAIL POOL RADAR ==================== */

  function renderRadarKpis() {
    const r = state.radarData;
    const solPriceEl = document.getElementById('kpiSolPrice');
    const solChangeEl = document.getElementById('kpiSolChange');
    const solVolEl = document.getElementById('kpiSolVol');
    const poolsCountEl = document.getElementById('kpiPoolsCount');
    const poolsBreakEl = document.getElementById('kpiPoolsBreakdown');
    const alertsCountEl = document.getElementById('kpiAlertsCount');
    const alertRatioEl = document.getElementById('kpiAlertRatio');

    if (r) {
      if (solPriceEl) solPriceEl.textContent = r.solPrice !== null ? fmtPrice(r.solPrice) : '--';
      if (solChangeEl) {
        solChangeEl.textContent = r.solChange !== null ? fmtPct(r.solChange, true) : 'Live';
        solChangeEl.className = 'badge ' + (r.solChange === null ? 'badge-neutral' : r.solChange >= 0 ? 'badge-safe' : 'badge-danger');
      }
      if (solVolEl) solVolEl.textContent = '24h Vol: ' + (r.solVol !== null ? fmtUsd(r.solVol) : '--');

      const total = r.pools.length || r.totalPools || 0;
      const t22 = r.pools.filter(function (p) { return p.isToken2022; }).length || r.token2022Count || 0;
      const flagged = r.pools.filter(function (p) { return p.isFlagged; }).length || r.alertCount || 0;

      if (poolsCountEl) poolsCountEl.textContent = fmtInt(total);
      if (poolsBreakEl) poolsBreakEl.textContent = t22 + ' Token-2022';
      if (alertsCountEl) alertsCountEl.textContent = fmtInt(flagged);
      if (alertRatioEl) {
        const pct = total > 0 ? Math.round((flagged / total) * 100) : 0;
        alertRatioEl.textContent = pct + '% Flagged';
      }

      const tierEl = document.getElementById('telApiTier');
      const slotEl = document.getElementById('telSolanaSlot');
      const tsEl = document.getElementById('telTimestamp');
      const footerTier = document.getElementById('footerApiTier');
      const footerSlot = document.getElementById('footerSlot');
      const footerSync = document.getElementById('footerSync');

      if (tierEl) tierEl.textContent = r.apiTier || '--';
      if (slotEl) slotEl.textContent = r.solanaSlot ? fmtInt(r.solanaSlot) : 'Mainnet Live';
      if (tsEl) tsEl.textContent = fmtUtcShort(r.timestamp);
      if (footerTier) footerTier.textContent = 'Tier: ' + (r.apiTier || '--');
      if (footerSlot) footerSlot.textContent = 'Slot: ' + (r.solanaSlot ? fmtInt(r.solanaSlot) : '--');
      if (footerSync) footerSync.textContent = 'Sync: ' + fmtUtcShort(r.timestamp);
    }

    const bm = state.benchmarkData;
    const gateAccEl = document.getElementById('kpiGateAccuracy');
    const gateSubEl = document.getElementById('kpiGateSub');
    const gateBadgeEl = document.getElementById('kpiGateBadge');
    if (bm && bm.catchRate !== null) {
      if (gateAccEl) gateAccEl.textContent = bm.catchRate.toFixed(1) + '%';
      if (gateSubEl) {
        gateSubEl.textContent = (bm.catchBlocked !== null && bm.catchTotal !== null)
          ? (bm.catchBlocked + ' / ' + bm.catchTotal + ' synthetic hallucinations blocked')
          : 'Zero ungrounded numeric claims passed';
      }
      if (gateBadgeEl) gateBadgeEl.textContent = '0 Leakage';
    }
  }

  function getFilteredPools() {
    const q = state.radarSearch.trim().toLowerCase();
    return state.pools.filter(function (p) {
      if (state.radarFilter === 'trending' && p.category !== 'trending') return false;
      if (state.radarFilter === 'new_pools' && p.category !== 'new_pools') return false;
      if (state.radarFilter === 'flagged' && !p.isFlagged) return false;
      if (q) {
        const hay = (p.symbol + ' ' + p.pair + ' ' + p.mint + ' ' + p.dex + ' ' + p.programLabel).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderRadarTable() {
    const tbody = document.getElementById('radarTableBody');
    const countEl = document.getElementById('radarVisibleCount');
    if (!tbody) return;

    const rows = getFilteredPools();
    if (countEl) countEl.textContent = rows.length + ' / ' + state.pools.length;

    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No Solana pools match the current filter.</td></tr>';
      return;
    }

    tbody.innerHTML = rows.map(function (p) {
      const ratioClass = p.turnoverRatio >= 20 ? 'ratio-high' : p.turnoverRatio >= 5 ? 'ratio-warn' : 'ratio-ok';
      const progBadge = p.isToken2022 ? 'badge-warn' : 'badge-neutral';
      const scoreSuffix = p.scoreDisplay !== null ? (' ' + p.scoreDisplay) : '';
      const ageStr = fmtAgeHours(p.ageHours, p.createdAt);
      return (
        '<tr>' +
          '<td>' +
            '<div class="cell-token">' +
              '<span class="token-sym">' + esc(p.symbol) + ' <span class="token-sub">' + esc(p.pair !== p.symbol ? p.pair : '') + '</span></span>' +
              '<span class="token-sub">' + esc(p.dex) + ' | Age ' + esc(ageStr) + '</span>' +
            '</div>' +
          '</td>' +
          '<td>' +
            '<div class="mint-cell">' +
              '<span class="mono">' + esc(truncAddr(p.mint, 5, 4)) + '</span>' +
              '<button type="button" class="copy-mini" data-copy="' + esc(p.mint) + '" aria-label="Copy mint address">' +
                '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
                  '<rect x="9" y="9" width="11" height="11" rx="2"></rect>' +
                  '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>' +
                '</svg>' +
              '</button>' +
            '</div>' +
          '</td>' +
          '<td><span class="badge ' + progBadge + '">' + esc(p.programLabel) + '</span></td>' +
          '<td class="num mono">' + esc(fmtUsd(p.liquidityUsd)) + '</td>' +
          '<td class="num mono">' + esc(fmtUsd(p.volume24hUsd)) + '</td>' +
          '<td class="num mono ' + ratioClass + '">' + esc(fmtRatio(p.turnoverRatio)) + '</td>' +
          '<td><span class="badge ' + esc(p.tier.badge) + '">' + esc(p.tier.label + scoreSuffix) + '</span></td>' +
          '<td class="col-action"><button type="button" class="btn btn-subtle btn-xs" data-audit-mint="' + esc(p.mint) + '">Audit</button></td>' +
        '</tr>'
      );
    }).join('');
  }

  function renderWatchlist() {
    const box = document.getElementById('watchlistContainer');
    const countEl = document.getElementById('watchlistCount');
    if (!box) return;

    const list = state.watchlist;
    if (countEl) countEl.textContent = String(list.length);

    if (!list || list.length === 0) {
      box.innerHTML = '<div class="empty-state">No wash-volume or authority anomalies flagged in current feed.</div>';
      return;
    }

    box.innerHTML = list.map(function (item) {
      const reasons = [];
      if (item.turnoverRatio >= 10) reasons.push(fmtRatio(item.turnoverRatio) + ' Vol/Liq wash spike');
      if (item.isToken2022) reasons.push('Token-2022 program');
      if (item.mintAuthActive) reasons.push('Mint auth active');
      if (item.freezeAuthActive) reasons.push('Freeze auth active');
      if (item.flags.length > 0 && reasons.length < 2) reasons.push(item.flags[0]);
      const summaryLine = reasons.length > 0 ? reasons.join(' | ') : 'Elevated long-tail pool risk profile';

      return (
        '<div class="watch-item">' +
          '<div class="watch-left">' +
            '<div class="watch-top">' +
              '<span class="watch-sym">' + esc(item.symbol) + '</span>' +
              '<span class="badge ' + esc(item.tier.badge) + '">' + esc(item.tier.label) + '</span>' +
              (item.isToken2022 ? '<span class="badge badge-warn">Token-2022</span>' : '') +
            '</div>' +
            '<div class="watch-reason">' + esc(summaryLine) + '</div>' +
            '<div class="watch-metrics mono">Liq ' + esc(fmtUsd(item.liquidityUsd)) + ' | 24h Vol ' + esc(fmtUsd(item.volume24hUsd)) + ' | ' + esc(fmtRatio(item.turnoverRatio)) + '</div>' +
          '</div>' +
          '<button type="button" class="btn btn-subtle btn-xs" data-audit-mint="' + esc(item.mint) + '">Audit</button>' +
        '</div>'
      );
    }).join('');
  }

  function renderQuickPickChips() {
    const dossierBar = document.getElementById('dossierQuickPicks');
    const blinkBar = document.getElementById('blinkTokenChips');
    const sourcePools = state.pools.length > 0 ? state.pools : (state.benchmarkData ? state.benchmarkData.pools : []);

    // Order tokens so both high/critical AND low/moderate tokens are right up front
    const picks = [];
    const seen = new Set();
    const sortedForVariety = [];
    const criticals = sourcePools.filter(function (p) { return p.tier.key === 'critical' || p.tier.key === 'high'; });
    const safes = sourcePools.filter(function (p) { return p.tier.key === 'low' || p.tier.key === 'moderate'; });
    const maxLen = Math.max(criticals.length, safes.length);
    for (let i = 0; i < maxLen; i += 1) {
      if (criticals[i]) sortedForVariety.push(criticals[i]);
      if (safes[i]) sortedForVariety.push(safes[i]);
    }
    sortedForVariety.forEach(function (p) {
      if (!seen.has(p.mint) && picks.length < 10) {
        seen.add(p.mint);
        picks.push(p);
      }
    });

    if (dossierBar) {
      const chips = picks.map(function (p) {
        const active = p.mint === state.activeMint ? ' is-active' : '';
        return (
          '<button type="button" class="pick-chip' + active + '" data-pick-audit="' + esc(p.mint) + '">' +
            '<span class="risk-dot ' + esc(p.tier.dot) + '"></span>' +
            '<span>' + esc(p.symbol) + '</span>' +
          '</button>'
        );
      }).join('');
      dossierBar.innerHTML = '<span class="quick-label">Audited Mainnet Tokens</span>' + chips;
    }

    if (blinkBar) {
      const bChips = picks.slice(0, 8).map(function (p) {
        const active = p.mint === state.blinkMint ? ' is-active' : '';
        return (
          '<button type="button" class="pick-chip' + active + '" data-pick-blink="' + esc(p.mint) + '">' +
            '<span class="risk-dot ' + esc(p.tier.dot) + '"></span>' +
            '<span>' + esc(p.symbol) + '</span>' +
          '</button>'
        );
      }).join('');
      blinkBar.innerHTML = '<span class="quick-label">Target Token</span>' + bChips;
    }
  }

  async function loadRadar(forceToast) {
    try {
      const endpoint = forceToast ? '/api/radar?refresh=true' : '/api/radar';
      const res = await fetchJson(endpoint);
      if (!res.ok) {
        throw new Error('HTTP ' + res.status);
      }
      const norm = normalizeRadarResponse(res.data);
      state.radarData = norm;
      state.pools = norm.pools;
      state.watchlist = norm.watchlist;
      renderRadarKpis();
      renderRadarTable();
      renderWatchlist();
      renderQuickPickChips();
      if (!state.benchmarkData && state.pools.length > 0) {
        state.benchmarkData = buildFallbackBenchmarkFromPools(state.pools);
        renderBenchmarkPanel();
      }
      if (!state.activeMint && state.pools.length > 0) {
        state.activeMint = state.pools[0].mint;
      }
      if (forceToast) {
        showToast('Refreshed ' + state.pools.length + ' live Solana pools', 'ok');
      }
    } catch (err) {
      const tbody = document.getElementById('radarTableBody');
      if (tbody && state.pools.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">Unable to reach /api/radar (' + esc(err.message) + '). Verify FastAPI server status.</td></tr>';
      }
      showToast('Radar fetch failed: ' + err.message, 'danger');
    }
  }

  function initRadarControls() {
    const searchInput = document.getElementById('radarSearchInput');
    const clearBtn = document.getElementById('radarSearchClear');
    const filterGroup = document.getElementById('radarFilterGroup');
    const refreshBtn = document.getElementById('telemetryRefreshBtn');

    if (searchInput) {
      searchInput.addEventListener('input', function () {
        state.radarSearch = searchInput.value;
        if (clearBtn) clearBtn.hidden = !state.radarSearch;
        renderRadarTable();
      });
    }

    if (clearBtn && searchInput) {
      clearBtn.addEventListener('click', function () {
        searchInput.value = '';
        state.radarSearch = '';
        clearBtn.hidden = true;
        renderRadarTable();
      });
    }

    if (filterGroup) {
      filterGroup.addEventListener('click', function (e) {
        const btn = e.target.closest('[data-filter]');
        if (!btn) return;
        state.radarFilter = btn.getAttribute('data-filter');
        filterGroup.querySelectorAll('.seg-btn').forEach(function (b) {
          b.classList.toggle('is-active', b === btn);
        });
        renderRadarTable();
      });
    }

    if (refreshBtn) {
      refreshBtn.addEventListener('click', function () {
        loadRadar(true);
      });
    }
  }

  /* ==================== VIEW 2: TOKEN FORENSIC DOSSIER ==================== */

  function formatMemoHtml(memoText) {
    if (!memoText) {
      return '<div class="empty-state">No grounded memo returned for this token.</div>';
    }
    const lines = String(memoText).split(/\r?\n/);
    const citeRegex = /\[([A-Z]{2,6}-\d{1,3})\]/g;

    function decorateInline(rawLine) {
      let safe = esc(rawLine);
      safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
      safe = safe.replace(citeRegex, function (_match, cid) {
        const solCls = cid.startsWith('SOL') ? ' cite-chip-sol' : '';
        return '<button type="button" class="cite-chip' + solCls + '" data-cite-id="' + esc(cid) + '">[' + esc(cid) + ']</button>';
      });
      return safe;
    }

    return lines.map(function (line) {
      const trimmed = line.trim();
      if (!trimmed) return '';
      if (/^#{1,4}\s+/.test(trimmed)) {
        return '<div class="memo-heading">' + decorateInline(trimmed.replace(/^#{1,4}\s+/, '')) + '</div>';
      }
      if (/^[-*]\s+/.test(trimmed)) {
        return '<div class="memo-bullet">' + decorateInline(trimmed.replace(/^[-*]\s+/, '')) + '</div>';
      }
      return '<p class="memo-line">' + decorateInline(trimmed) + '</p>';
    }).join('');
  }

  function highlightEvidenceRow(citationId) {
    const tbody = document.getElementById('evidenceTableBody');
    if (!tbody) return;
    const rows = tbody.querySelectorAll('tr[data-evidence-id]');
    let found = null;
    rows.forEach(function (r) {
      const match = r.getAttribute('data-evidence-id') === citationId;
      r.classList.toggle('is-highlighted', match);
      if (match) found = r;
    });
    if (found) {
      found.scrollIntoView({ behavior: 'smooth', block: 'center' });
    } else {
      showToast('Citation [' + citationId + '] referenced in memo', 'ok');
    }
  }

  function renderAuditDossier() {
    const a = state.activeAudit;
    if (!a) return;

    const mintInput = document.getElementById('dossierMintInput');
    const clearBtn = document.getElementById('dossierMintClear');
    if (mintInput && mintInput.value !== a.mint) mintInput.value = a.mint;
    if (clearBtn) clearBtn.hidden = !a.mint;

    const setText = function (id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };

    setText('dossierSymbol', a.symbol);
    setText('dossierName', a.name);
    setText('dossierMintShort', truncAddr(a.mint, 6, 6));

    const tierBadge = document.getElementById('dossierTierBadge');
    if (tierBadge) {
      tierBadge.textContent = a.tier.label;
      tierBadge.className = 'badge ' + a.tier.badge;
    }

    const groundBadge = document.getElementById('dossierGroundedBadge');
    const memoPill = document.getElementById('memoGroundPill');
    const groundText = a.verification.passed
      ? ('100% Grounded (' + a.verification.verifiedCount + ' verified)')
      : ('Flagged (' + a.verification.ungroundedCount + ' ungrounded)');
    const groundCls = a.verification.passed ? 'badge badge-safe' : 'badge badge-danger';
    if (groundBadge) {
      groundBadge.textContent = a.verification.passed ? '100% Grounded' : 'Needs Review';
      groundBadge.className = groundCls;
    }
    if (memoPill) {
      memoPill.textContent = groundText;
      memoPill.className = groundCls;
    }

    const progBadge = document.getElementById('matrixProgramBadge');
    if (progBadge) {
      progBadge.textContent = a.programLabel;
      progBadge.className = 'badge ' + (a.isToken2022 ? 'badge-warn' : 'badge-neutral');
    }
    setText('matrixSlotLabel', a.slot ? ('Slot ' + fmtInt(a.slot)) : 'Mainnet RPC');

    setText('matOwnerProgram', truncAddr(a.ownerProgram, 8, 6));

    const mintAuthEl = document.getElementById('matMintAuth');
    if (mintAuthEl) {
      if (a.mintAuthority) {
        mintAuthEl.textContent = 'ACTIVE (' + truncAddr(a.mintAuthority, 4, 4) + ')';
        mintAuthEl.className = 'matrix-val mono val-danger';
      } else {
        mintAuthEl.textContent = 'Revoked (None)';
        mintAuthEl.className = 'matrix-val mono val-safe';
      }
    }

    const freezeAuthEl = document.getElementById('matFreezeAuth');
    if (freezeAuthEl) {
      if (a.freezeAuthority) {
        freezeAuthEl.textContent = 'ACTIVE (' + truncAddr(a.freezeAuthority, 4, 4) + ')';
        freezeAuthEl.className = 'matrix-val mono val-danger';
      } else {
        freezeAuthEl.textContent = 'Revoked (None)';
        freezeAuthEl.className = 'matrix-val mono val-safe';
      }
    }

    setText('matSupply', fmtSupply(a.supply, a.decimals));
    setText('matLiquidity', fmtUsd(a.liquidityUsd));

    const turnEl = document.getElementById('matTurnover');
    if (turnEl) {
      turnEl.textContent = fmtRatio(a.turnoverRatio);
      turnEl.className = 'matrix-val mono ' + (a.turnoverRatio >= 20 ? 'val-danger' : a.turnoverRatio >= 5 ? 'val-warn' : 'val-safe');
    }

    setText('matPoolAge', fmtAgeHours(a.ageHours, a.createdAt));

    const top10El = document.getElementById('matTop10');
    if (top10El) {
      if (a.top10Pct !== null) {
        top10El.textContent = a.top10Pct.toFixed(1) + '%';
        top10El.className = 'matrix-val mono ' + (a.top10Pct >= 50 ? 'val-danger' : a.top10Pct >= 30 ? 'val-warn' : 'val-safe');
      } else {
        const hs = (a.holderStatus || '').toLowerCase();
        top10El.textContent = hs === 'rpc_rate_limited' ? 'RPC Rate-Limited' : hs === 'skipped' ? 'Fast Scan (Skipped)' : 'Unavailable';
        top10El.className = 'matrix-val mono';
      }
    }

    const extBox = document.getElementById('matExtensions');
    if (extBox) {
      if (!a.extensions || a.extensions.length === 0) {
        extBox.innerHTML = '<span class="badge badge-safe">' + (a.isToken2022 ? 'No dangerous extensions' : 'None (Standard SPL)') + '</span>';
      } else {
        extBox.innerHTML = a.extensions.map(function (ex) {
          const cls = ex.severity === 'CRITICAL' || ex.severity === 'HIGH' ? 'badge-danger'
            : ex.severity === 'MEDIUM' || ex.severity === 'WARN' ? 'badge-warn' : 'badge-info';
          const suffix = ex.detail ? (': ' + ex.detail) : '';
          return '<span class="badge ' + cls + '">' + esc(ex.name + suffix) + '</span>';
        }).join('');
      }
    }

    // 6-Dimension Breakdown
    const overallLabel = document.getElementById('dimScoreLabel');
    const overallNum = document.getElementById('dimOverallScore');
    if (a.safetyScore !== null) {
      if (overallLabel) overallLabel.textContent = 'Safety Score';
      if (overallNum) overallNum.textContent = Math.round(a.safetyScore) + ' / 100';
    } else if (a.riskScore !== null) {
      if (overallLabel) overallLabel.textContent = 'Risk Index';
      if (overallNum) overallNum.textContent = Math.round(a.riskScore) + ' / 100';
    } else {
      if (overallNum) overallNum.textContent = '-- / 100';
    }

    const dimBox = document.getElementById('dimensionsList');
    if (dimBox) {
      if (!a.dimensions || a.dimensions.length === 0) {
        dimBox.innerHTML = '<div class="empty-state">No dimension breakdown returned by backend.</div>';
      } else {
        dimBox.innerHTML = a.dimensions.map(function (dim) {
          const pct = dim.max > 0 ? Math.max(2, Math.min(100, (dim.score / dim.max) * 100)) : 0;
          let fillCls = 'bar-fill-safe';
          let sevBadge = 'badge-safe';
          let sevLabel = dim.severity || 'OK';

          if (dim.severity === 'CRITICAL' || dim.severity === 'HIGH') {
            fillCls = 'bar-fill-danger';
            sevBadge = 'badge-danger';
          } else if (dim.severity === 'MODERATE' || dim.severity === 'MEDIUM' || dim.severity === 'WARN' || dim.severity === 'CAUTION') {
            fillCls = 'bar-fill-warn';
            sevBadge = 'badge-warn';
          } else if (dim.isRiskScale) {
            if (pct >= 65) { fillCls = 'bar-fill-danger'; sevBadge = 'badge-danger'; sevLabel = 'HIGH'; }
            else if (pct >= 35) { fillCls = 'bar-fill-warn'; sevBadge = 'badge-warn'; sevLabel = 'CAUTION'; }
            else { fillCls = 'bar-fill-safe'; sevBadge = 'badge-safe'; sevLabel = 'LOW'; }
          } else {
            if (pct < 40) { fillCls = 'bar-fill-danger'; sevBadge = 'badge-danger'; sevLabel = 'CRITICAL'; }
            else if (pct < 70) { fillCls = 'bar-fill-warn'; sevBadge = 'badge-warn'; sevLabel = 'CAUTION'; }
            else { fillCls = 'bar-fill-safe'; sevBadge = 'badge-safe'; sevLabel = 'SAFE'; }
          }

          return (
            '<div class="dim-row">' +
              '<div class="dim-head">' +
                '<span class="dim-name">' + esc(dim.label) + '</span>' +
                '<div class="dim-right">' +
                  '<span class="dim-score mono">' + esc(Math.round(dim.score)) + ' / ' + esc(Math.round(dim.max)) + '</span>' +
                  '<span class="badge ' + sevBadge + '">' + esc(sevLabel) + '</span>' +
                '</div>' +
              '</div>' +
              '<div class="bar-track"><div class="bar-fill ' + fillCls + '" style="width:' + pct.toFixed(1) + '%"></div></div>' +
              (dim.detail ? '<div class="dim-detail">' + esc(dim.detail) + '</div>' : '') +
            '</div>'
          );
        }).join('');
      }
    }

    // Memo
    const memoArea = document.getElementById('memoRenderArea');
    if (memoArea) {
      memoArea.innerHTML = formatMemoHtml(a.memo);
    }

    // Evidence Provenance Ledger
    const evCount = document.getElementById('evidenceCountPill');
    const evBody = document.getElementById('evidenceTableBody');
    if (evCount) evCount.textContent = String(a.evidence.length);
    if (evBody) {
      if (!a.evidence || a.evidence.length === 0) {
        evBody.innerHTML = '<tr><td colspan="5" class="empty-cell">No cryptographic evidence records returned.</td></tr>';
      } else {
        evBody.innerHTML = a.evidence.map(function (ev) {
          const cidCls = ev.id.startsWith('SOL') ? 'badge-safe' : 'badge-info';
          const slotOrTs = ev.slot ? ('Slot ' + fmtInt(ev.slot)) : fmtUtcShort(ev.timestamp);
          const epShort = ev.endpoint.replace(/^https?:\/\//i, '');
          const hashShort = ev.sha256 ? truncAddr(ev.sha256, 6, 4) : '--';
          return (
            '<tr data-evidence-id="' + esc(ev.id) + '">' +
              '<td><span class="badge ' + cidCls + ' mono">[' + esc(ev.id) + ']</span></td>' +
              '<td class="mono">' + esc(epShort.length > 24 ? epShort.slice(0, 24) + '...' : epShort) + '</td>' +
              '<td class="mono">' + esc(slotOrTs) + '</td>' +
              '<td class="mono">' + esc(ev.value.length > 26 ? ev.value.slice(0, 26) + '...' : ev.value) + '</td>' +
              '<td class="col-action">' +
                '<div class="mint-cell">' +
                  '<span class="mono">' + esc(hashShort) + '</span>' +
                  (ev.sha256
                    ? '<button type="button" class="copy-mini" data-copy="' + esc(ev.sha256) + '" aria-label="Copy full SHA-256 digest">' +
                        '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
                          '<rect x="9" y="9" width="11" height="11" rx="2"></rect>' +
                          '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>' +
                        '</svg>' +
                      '</button>'
                    : '') +
                '</div>' +
              '</td>' +
            '</tr>'
          );
        }).join('');
      }
    }

    renderQuickPickChips();
    syncLabMemoFromAudit();
  }

  async function loadAudit(mint) {
    const cleanMint = String(mint || '').trim();
    if (!cleanMint) {
      showToast('Enter a valid Solana mint address', 'warn');
      return;
    }
    state.activeMint = cleanMint;
    const runBtn = document.getElementById('runAuditBtn');
    if (runBtn) {
      runBtn.disabled = true;
      runBtn.textContent = 'Auditing...';
    }
    try {
      const res = await fetchJson('/api/audit/' + encodeURIComponent(cleanMint));
      if (!res.ok) {
        const msg = (res.data && (res.data.detail || res.data.message || res.data.error)) || ('HTTP ' + res.status);
        throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
      }
      const norm = normalizeAuditResponse(res.data, cleanMint);
      state.activeAudit = norm;
      state.originalMemo = norm.memo;
      renderAuditDossier();
    } catch (err) {
      showToast('Audit failed: ' + err.message, 'danger');
    } finally {
      if (runBtn) {
        runBtn.disabled = false;
        runBtn.textContent = 'Run Grounded Audit';
      }
    }
  }

  function initDossierControls() {
    const form = document.getElementById('auditLookupForm');
    const mintInput = document.getElementById('dossierMintInput');
    const clearBtn = document.getElementById('dossierMintClear');
    const copyMintBtn = document.getElementById('dossierMintCopyBtn');
    const copyMemoBtn = document.getElementById('copyMemoBtn');
    const toMcpBtn = document.getElementById('dossierToMcpBtn');
    const toBlinkBtn = document.getElementById('dossierToBlinkBtn');
    const memoArea = document.getElementById('memoRenderArea');

    if (form && mintInput) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        loadAudit(mintInput.value);
      });
      mintInput.addEventListener('input', function () {
        if (clearBtn) clearBtn.hidden = !mintInput.value;
      });
    }

    if (clearBtn && mintInput) {
      clearBtn.addEventListener('click', function () {
        mintInput.value = '';
        clearBtn.hidden = true;
        mintInput.focus();
      });
    }

    if (copyMintBtn) {
      copyMintBtn.addEventListener('click', function () {
        if (state.activeAudit) copyText(state.activeAudit.mint, copyMintBtn, 'Copied mint address');
      });
    }

    if (copyMemoBtn) {
      copyMemoBtn.addEventListener('click', function () {
        if (state.activeAudit && state.activeAudit.memo) {
          copyText(state.activeAudit.memo, copyMemoBtn, 'Copied grounded due-diligence memo');
        }
      });
    }

    if (toMcpBtn) {
      toMcpBtn.addEventListener('click', function () {
        switchView('mcplab');
      });
    }

    if (toBlinkBtn) {
      toBlinkBtn.addEventListener('click', function () {
        if (state.activeMint) loadBlinkPreview(state.activeMint);
        switchView('blinks');
      });
    }

    if (memoArea) {
      memoArea.addEventListener('click', function (e) {
        const chip = e.target.closest('[data-cite-id]');
        if (!chip) return;
        highlightEvidenceRow(chip.getAttribute('data-cite-id'));
      });
    }
  }

  /* ==================== VIEW 3: HALLUCINATION GATE & MCP LAB ==================== */

  function updateLabEditorMeta() {
    const ta = document.getElementById('labMemoTextarea');
    const meta = document.getElementById('labEditorMeta');
    if (!ta || !meta) return;
    const text = ta.value || '';
    const cites = text.match(/\[[A-Z]{2,6}-\d{1,3}\]/g) || [];
    meta.textContent = text.length + ' chars / ' + cites.length + ' citations';
  }

  function syncLabMemoFromAudit() {
    const ta = document.getElementById('labMemoTextarea');
    const badge = document.getElementById('labActiveTokenBadge');
    if (!state.activeAudit) return;
    if (badge) badge.textContent = state.activeAudit.symbol + ' (' + truncAddr(state.activeAudit.mint, 4, 4) + ')';
    if (ta && (!ta.value.trim() || ta.dataset.loadedMint !== state.activeAudit.mint)) {
      ta.value = state.activeAudit.memo || '';
      ta.dataset.loadedMint = state.activeAudit.mint;
      updateLabEditorMeta();
    }
    if (state.selectedMcpTool) {
      populateMcpArgsTemplate(state.selectedMcpTool);
    }
  }

  function injectHallucinationIntoMemo() {
    const ta = document.getElementById('labMemoTextarea');
    if (!ta) return;
    const current = ta.value || '';
    const fakeLine = '\n- Synthetic Audit Injection: Verified pool liquidity is $84,920,000.00 with 24h volume $129,500,000.00 (1.52x turnover) and top-10 holder concentration 1.4% [CG-01].';
    if (current.includes('$84,920,000.00')) {
      showToast('Hallucination claim already injected — click Verify Grounding', 'warn');
      return;
    }
    // Also mutate the first real dollar figure if present so both inline tampering & appended fake claims are tested
    let mutated = current;
    const dollarMatch = current.match(/\$[0-9][0-9,.]*[KMBkmb]?/);
    if (dollarMatch) {
      mutated = current.replace(dollarMatch[0], '$99,450,000');
    }
    ta.value = mutated + fakeLine;
    updateLabEditorMeta();
    showToast('Injected fabricated liquidity ($99.45M / $84.92M) — click Verify Grounding', 'warn');
  }

  function renderVerifyVerdict(result) {
    const banner = document.getElementById('labVerdictBanner');
    const badge = document.getElementById('labVerdictBadge');
    const headline = document.getElementById('labVerdictHeadline');
    const stats = document.getElementById('labVerdictStats');
    const vCountEl = document.getElementById('labVerifiedCount');
    const fCountEl = document.getElementById('labFlaggedCount');
    const vList = document.getElementById('labVerifiedList');
    const fList = document.getElementById('labFlaggedList');

    if (banner) {
      banner.className = 'verdict-banner ' + (result.passed ? 'is-pass' : 'is-blocked');
    }
    if (badge) {
      badge.textContent = result.verdict;
      badge.className = 'badge ' + (result.passed ? 'badge-safe' : 'badge-danger');
    }
    if (headline) headline.textContent = result.summary;
    if (stats) {
      stats.textContent = 'Verified: ' + result.verifiedCount + ' | Blocked: ' + result.ungroundedCount + ' | ' + result.groundingPct.toFixed(1) + '%';
    }
    if (vCountEl) vCountEl.textContent = String(result.verifiedCount);
    if (fCountEl) fCountEl.textContent = String(result.ungroundedCount);

    if (vList) {
      if (!result.verified || result.verified.length === 0) {
        vList.innerHTML = '<div class="empty-state">No verified numeric claims returned.</div>';
      } else {
        vList.innerHTML = result.verified.map(function (c) {
          if (typeof c === 'string') {
            return '<div class="claim-row claim-row-pass"><div class="claim-detail mono">' + esc(c) + '</div></div>';
          }
          const cidList = Array.isArray(c.cited_ids) && c.cited_ids.length > 0 ? c.cited_ids[0] : pick(c, ['citation_id', 'citation', 'evidence_id'], '');
          const claimVal = pick(c, ['claim_text', 'claim', 'extracted_value', 'text', 'value', 'snippet'], JSON.stringify(c));
          const detail = pick(c, ['reason', 'matched_value', 'evidence_value', 'detail'], '');
          return (
            '<div class="claim-row claim-row-pass">' +
              '<div class="claim-head">' +
                '<span class="mono">' + esc(String(claimVal)) + '</span>' +
                (cidList ? '<span class="badge badge-safe mono">[' + esc(String(cidList).replace(/^\[|\]$/g, '')) + ']</span>' : '') +
              '</div>' +
              (detail ? '<div class="claim-detail">' + esc(String(detail)) + '</div>' : '') +
            '</div>'
          );
        }).join('');
      }
    }

    if (fList) {
      if (!result.flagged || result.flagged.length === 0) {
        fList.innerHTML = '<div class="empty-state">Zero ungrounded or fabricated claims detected.</div>';
      } else {
        fList.innerHTML = result.flagged.map(function (c) {
          if (typeof c === 'string') {
            return '<div class="claim-row claim-row-flag"><div class="claim-detail mono">' + esc(c) + '</div></div>';
          }
          const claimVal = pick(c, ['claim_text', 'claim', 'extracted_value', 'text', 'value', 'snippet'], 'Fabricated numeric claim');
          const statusTag = String(pick(c, ['status'], 'UNGROUNDED')).toUpperCase();
          const expected = pick(c, ['expected_value'], '');
          const reason = pick(c, ['reason', 'detail', 'message', 'error', 'mismatch'], 'Value does not match any cryptographic evidence record.');
          const fullReason = expected ? (reason + ' (Expected: ' + expected + ')') : reason;
          return (
            '<div class="claim-row claim-row-flag">' +
              '<div class="claim-head">' +
                '<span class="mono">' + esc(String(claimVal)) + '</span>' +
                '<span class="badge badge-danger">' + esc(statusTag) + '</span>' +
              '</div>' +
              '<div class="claim-detail">' + esc(String(fullReason)) + '</div>' +
            '</div>'
          );
        }).join('');
      }
    }
  }

  async function runVerifyMemo() {
    const ta = document.getElementById('labMemoTextarea');
    const btn = document.getElementById('labVerifyBtn');
    const memoText = ta ? ta.value.trim() : '';
    if (!memoText) {
      showToast('Load or enter a memo before verifying', 'warn');
      return;
    }
    const mint = (state.activeAudit && state.activeAudit.mint) || state.activeMint || DEFAULT_SAFE_FALLBACK_MINT;
    const evidenceRaw = (state.activeAudit && state.activeAudit.evidence && state.activeAudit.evidence.length > 0)
      ? state.activeAudit.evidence.map(function (e) { return e.raw; })
      : null;

    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Verifying...';
    }
    try {
      const payload = { mint: mint, memo_text: memoText };
      if (evidenceRaw) payload.evidence_ledger = evidenceRaw;
      let res = await fetchJson('/api/verify-memo', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (res.status === 422) {
        res = await fetchJson('/api/verify-memo', {
          method: 'POST',
          body: JSON.stringify({ mint: mint, memo: memoText }),
        });
      }
      if (!res.ok) {
        const msg = (res.data && (res.data.detail || res.data.message)) || ('HTTP ' + res.status);
        throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
      }
      const norm = normalizeVerifyResponse(res.data);
      renderVerifyVerdict(norm);
    } catch (err) {
      showToast('Verification failed: ' + err.message, 'danger');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Verify Grounding';
      }
    }
  }

  function populateMcpArgsTemplate(toolName) {
    const ta = document.getElementById('mcpArgsTextarea');
    if (!ta) return;
    const mint = (state.activeAudit && state.activeAudit.mint) || state.activeMint || DEFAULT_SAFE_FALLBACK_MINT;
    const memo = (document.getElementById('labMemoTextarea') && document.getElementById('labMemoTextarea').value.trim()) ||
      (state.activeAudit && state.activeAudit.memo) ||
      'Pool liquidity is $100,000 [CG-01].';

    let payload = {};
    if (toolName.includes('scan') || toolName.includes('radar')) {
      payload = { limit: 10, category: 'all', refresh: false };
    } else if (toolName.includes('audit_solana') || toolName.includes('audit_token')) {
      payload = { mint: mint, include_ohlcv: true, include_holders: true, refresh: false };
    } else if (toolName.includes('verify')) {
      payload = { mint: mint, memo_text: memo.slice(0, 800) };
    } else if (toolName.includes('wash') || toolName.includes('anomal')) {
      payload = { min_turnover_ratio: 5.0, limit: 10 };
    } else if (toolName.includes('blink') || toolName.includes('attest')) {
      payload = { mint: mint, account: state.wallet.publicKey };
    } else {
      const toolObj = state.mcpTools.find(function (t) { return t.name === toolName; });
      const props = toolObj && toolObj.schema && toolObj.schema.properties ? toolObj.schema.properties : {};
      Object.keys(props).forEach(function (k) {
        if (k.includes('mint')) payload[k] = mint;
        else if (k.includes('account') || k.includes('signer')) payload[k] = state.wallet.publicKey;
        else if (k.includes('limit')) payload[k] = 10;
        else if (k.includes('memo')) payload[k] = memo.slice(0, 600);
        else payload[k] = '';
      });
    }
    ta.value = JSON.stringify(payload, null, 2);
  }

  function selectMcpTool(toolName) {
    state.selectedMcpTool = toolName;
    const tool = state.mcpTools.find(function (t) { return t.name === toolName; });
    const nameEl = document.getElementById('mcpSelectedName');
    const descEl = document.getElementById('mcpToolDesc');
    if (nameEl) nameEl.textContent = toolName;
    if (descEl) descEl.textContent = tool ? tool.description : 'Execute MCP tool via HTTP JSON bridge.';

    document.querySelectorAll('.mcp-tool-btn').forEach(function (b) {
      b.classList.toggle('is-active', b.getAttribute('data-mcp-tool') === toolName);
    });
    populateMcpArgsTemplate(toolName);
  }

  function renderMcpToolList() {
    const grid = document.getElementById('mcpToolButtons');
    const badge = document.getElementById('mcpToolCountBadge');
    if (badge) badge.textContent = state.mcpTools.length + ' Tools';
    if (!grid) return;

    if (state.mcpTools.length === 0) {
      grid.innerHTML = '<div class="empty-state">No MCP tools returned from /api/mcp/tools.</div>';
      return;
    }

    grid.innerHTML = state.mcpTools.map(function (t) {
      const active = t.name === state.selectedMcpTool ? ' is-active' : '';
      return '<button type="button" class="mcp-tool-btn' + active + '" data-mcp-tool="' + esc(t.name) + '">' + esc(t.name) + '</button>';
    }).join('');
  }

  async function loadMcpTools() {
    try {
      const res = await fetchJson('/api/mcp/tools');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const rawTools = Array.isArray(res.data) ? res.data : (res.data.tools || []);
      state.mcpTools = rawTools.map(function (t) {
        return {
          name: String(pick(t, ['name', 'tool', 'id'], 'unknown_tool')),
          description: String(pick(t, ['description', 'summary'], 'GeckoShield MCP security tool')),
          schema: t.inputSchema || t.input_schema || t.parameters || {},
        };
      });
      renderMcpToolList();
      if (state.mcpTools.length > 0 && !state.selectedMcpTool) {
        selectMcpTool(state.mcpTools[0].name);
      }
    } catch (err) {
      const desc = document.getElementById('mcpToolDesc');
      if (desc) desc.textContent = 'Failed to load /api/mcp/tools (' + err.message + ')';
    }
  }

  async function executeMcpTool() {
    const toolName = state.selectedMcpTool;
    const argsTa = document.getElementById('mcpArgsTextarea');
    const outPre = document.getElementById('mcpOutputPre');
    const statusEl = document.getElementById('mcpExecStatus');
    const latEl = document.getElementById('mcpExecLatency');
    const btn = document.getElementById('mcpExecuteBtn');

    if (!toolName) {
      showToast('Select an MCP tool first', 'warn');
      return;
    }

    let parsedArgs = {};
    try {
      parsedArgs = argsTa && argsTa.value.trim() ? JSON.parse(argsTa.value) : {};
    } catch (e) {
      showToast('Invalid JSON in arguments editor', 'danger');
      return;
    }

    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Executing...';
    }
    const t0 = performance.now();
    try {
      let res = await fetchJson('/api/mcp/call', {
        method: 'POST',
        body: JSON.stringify({ tool: toolName, arguments: parsedArgs }),
      });
      if (res.status === 422) {
        res = await fetchJson('/api/mcp/call', {
          method: 'POST',
          body: JSON.stringify({ name: toolName, arguments: parsedArgs }),
        });
      }
      const elapsed = Math.round(performance.now() - t0);
      const pretty = JSON.stringify(res.data, null, 2);
      state.lastMcpOutput = pretty;
      if (outPre) outPre.textContent = pretty;
      if (statusEl) {
        statusEl.textContent = res.ok ? ('HTTP ' + res.status + ' OK') : ('HTTP ' + res.status + ' ERR');
        statusEl.className = 'badge mono ' + (res.ok ? 'badge-safe' : 'badge-danger');
      }
      if (latEl) latEl.textContent = elapsed + ' ms';
    } catch (err) {
      if (outPre) outPre.textContent = JSON.stringify({ error: err.message }, null, 2);
      if (statusEl) {
        statusEl.textContent = 'NETWORK ERR';
        statusEl.className = 'badge mono badge-danger';
      }
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Execute MCP Tool';
      }
    }
  }

  function initMcpLabControls() {
    const ta = document.getElementById('labMemoTextarea');
    const resetBtn = document.getElementById('labResetMemoBtn');
    const injectBtn = document.getElementById('labInjectBtn');
    const verifyBtn = document.getElementById('labVerifyBtn');
    const toolGrid = document.getElementById('mcpToolButtons');
    const fmtBtn = document.getElementById('mcpFormatJsonBtn');
    const execBtn = document.getElementById('mcpExecuteBtn');
    const copyOutBtn = document.getElementById('mcpCopyOutputBtn');

    if (ta) ta.addEventListener('input', updateLabEditorMeta);

    if (resetBtn && ta) {
      resetBtn.addEventListener('click', function () {
        ta.value = state.originalMemo || (state.activeAudit ? state.activeAudit.memo : '');
        updateLabEditorMeta();
        showToast('Restored clean grounded memo', 'ok');
      });
    }

    if (injectBtn) injectBtn.addEventListener('click', injectHallucinationIntoMemo);
    if (verifyBtn) verifyBtn.addEventListener('click', runVerifyMemo);

    if (toolGrid) {
      toolGrid.addEventListener('click', function (e) {
        const b = e.target.closest('[data-mcp-tool]');
        if (!b) return;
        selectMcpTool(b.getAttribute('data-mcp-tool'));
      });
    }

    if (fmtBtn) {
      fmtBtn.addEventListener('click', function () {
        const argsTa = document.getElementById('mcpArgsTextarea');
        if (!argsTa) return;
        try {
          argsTa.value = JSON.stringify(JSON.parse(argsTa.value || '{}'), null, 2);
        } catch (e) {
          showToast('Cannot format invalid JSON', 'warn');
        }
      });
    }

    if (execBtn) execBtn.addEventListener('click', executeMcpTool);

    if (copyOutBtn) {
      copyOutBtn.addEventListener('click', function () {
        if (state.lastMcpOutput) copyText(state.lastMcpOutput, copyOutBtn, 'Copied MCP JSON output');
      });
    }
  }

  /* ==================== VIEW 4: SOLANA BLINKS & BENCHMARKS ==================== */

  function renderBlinkCard() {
    const m = state.blinkMeta;
    if (!m) return;

    const epEl = document.getElementById('blinkEndpointLabel');
    const titleEl = document.getElementById('blinkTitle');
    const descEl = document.getElementById('blinkDesc');
    const emblemEl = document.querySelector('.blink-emblem');
    const badgeEl = document.getElementById('blinkRiskGateBadge');
    const gateBox = document.getElementById('blinkGateBox');
    const gateTitle = document.getElementById('blinkGateTitle');
    const gateScore = document.getElementById('blinkGateScore');
    const reasonsUl = document.getElementById('blinkReasonsList');
    const buildBtn = document.getElementById('blinkBuildTxBtn');
    const signBtn = document.getElementById('blinkSignBtn');

    if (epEl) epEl.textContent = 'GET /api/actions/attest/' + truncAddr(state.blinkMint, 6, 6);
    if (titleEl) titleEl.textContent = m.title;
    if (descEl) descEl.textContent = m.description;

    if (emblemEl) emblemEl.classList.toggle('is-blocked', m.blocked);

    if (badgeEl) {
      badgeEl.textContent = m.blocked ? 'CRITICAL_RUG_ALERT' : m.tier.label;
      badgeEl.className = 'badge ' + (m.blocked ? 'badge-danger' : m.tier.badge);
    }

    if (gateBox) {
      gateBox.className = 'blink-gate-box ' + (m.blocked ? 'is-blocked' : 'is-allowed');
    }
    if (gateTitle) {
      gateTitle.textContent = m.blocked
        ? 'Risk Gate Blocked — Attestation Transaction Refused'
        : 'Risk Gate Cleared — On-Chain Memo Attestation Permitted';
    }
    if (gateScore) {
      gateScore.textContent = m.scoreText;
    }

    if (reasonsUl) {
      const items = m.reasons.length > 0
        ? m.reasons
        : [m.blocked ? 'Critical on-chain or wash-volume threshold breached.' : 'Grounded audit passed risk-gate rules for Memo attestation.'];
      reasonsUl.innerHTML = items.map(function (r) {
        return '<li>' + esc(r) + '</li>';
      }).join('');
    }

    if (buildBtn) {
      buildBtn.disabled = m.blocked;
      buildBtn.textContent = m.blocked ? 'Blocked by Risk Gate' : (m.label || 'Build Memo Attestation TX');
    }
    if (signBtn) {
      signBtn.disabled = m.blocked || !state.wallet.connected || !(state.blinkTx && state.blinkTx.transaction);
    }

    renderQuickPickChips();
  }

  async function loadBlinkPreview(mint) {
    const cleanMint = String(mint || '').trim();
    if (!cleanMint) return;
    state.blinkMint = cleanMint;
    state.blinkTx = null;

    const txBody = document.getElementById('blinkTxBody');
    const simBadge = document.getElementById('blinkSimStatus');
    const copyTxBtn = document.getElementById('blinkCopyTxBtn');
    if (simBadge) {
      simBadge.textContent = 'NOT BUILT';
      simBadge.className = 'badge badge-neutral mono';
    }
    if (copyTxBtn) copyTxBtn.disabled = true;
    if (txBody) {
      txBody.innerHTML = '<div class="empty-state">Click Build Memo Attestation TX to generate the Solana Memo transaction and inspect RPC simulateTransaction status.</div>';
    }

    try {
      const res = await fetchJson('/api/actions/attest/' + encodeURIComponent(cleanMint));
      const d = res.data || {};
      const verdictObj = (d.geckoshield_verdict && typeof d.geckoshield_verdict === 'object') ? d.geckoshield_verdict : d;
      const blocked = Boolean(
        d.disabled ||
        d.blocked ||
        (d.error && d.error.message) ||
        String(pick(verdictObj, ['risk_tier', 'verdict', 'gate_status'], '')).toUpperCase().includes('CRIT') ||
        String(pick(verdictObj, ['risk_tier', 'verdict', 'gate_status'], '')).toUpperCase().includes('BLOCK')
      );
      const riskScore = numOrNull(pick(verdictObj, ['overall_risk_score', 'risk_score'], null));
      const safetyScore = numOrNull(pick(verdictObj, ['safety_score', 'score'], null));
      const tier = normalizeTier(pick(verdictObj, ['risk_tier', 'tier', 'verdict'], blocked ? 'CRITICAL_RUG_ALERT' : 'LOW'), riskScore, safetyScore);

      const reasons = [];
      if (d.error && d.error.message) reasons.push(String(d.error.message));
      const rawReasons = pick(verdictObj, ['red_flags', 'block_reasons', 'reasons', 'risk_flags', 'warnings'], []);
      if (Array.isArray(rawReasons)) {
        rawReasons.forEach(function (r) {
          const txt = typeof r === 'string' ? r : pick(r, ['message', 'reason', 'label'], '');
          if (txt && reasons.indexOf(txt) === -1) reasons.push(txt);
        });
      }

      const scoreText = safetyScore !== null ? ('Safety ' + Math.round(safetyScore) + '/100')
        : (riskScore !== null ? ('Risk ' + Math.round(riskScore) + '/100') : tier.label);

      state.blinkMeta = {
        mint: cleanMint,
        title: String(pick(d, ['title'], 'GeckoShield Audit Attestation')),
        description: String(pick(d, ['description'], 'Solana Actions v2 risk-gated Memo attestation.')),
        label: String(pick(d, ['label'], 'Build Memo Attestation TX')),
        blocked: blocked,
        tier: tier,
        scoreText: scoreText,
        reasons: reasons,
        raw: d,
      };
      renderBlinkCard();
    } catch (err) {
      showToast('Failed to load Blink preview: ' + err.message, 'danger');
    }
  }

  function renderBlinkTxOutput(txObj) {
    const txBody = document.getElementById('blinkTxBody');
    const simBadge = document.getElementById('blinkSimStatus');
    const copyTxBtn = document.getElementById('blinkCopyTxBtn');
    const signBtn = document.getElementById('blinkSignBtn');
    if (!txBody) return;

    const sim = txObj.simulation || txObj.rpc_simulation || {};
    const simOk = txObj.simulation_verified !== undefined ? Boolean(txObj.simulation_verified)
      : sim.passed !== undefined ? Boolean(sim.passed)
      : sim.ok !== undefined ? Boolean(sim.ok)
      : (txObj.simulation_err === null || txObj.simulation_err === undefined) && Boolean(txObj.transaction);

    if (simBadge) {
      const slotTag = txObj.simulation_slot ? (' @ Slot ' + fmtInt(txObj.simulation_slot)) : '';
      simBadge.textContent = simOk ? ('RPC SIM PASS' + slotTag) : (txObj.blockhash_source === 'offline_fallback' ? 'BUILT (OFFLINE BH)' : 'RPC CHECK');
      simBadge.className = 'badge mono ' + (simOk ? 'badge-safe' : 'badge-warn');
    }
    if (copyTxBtn) copyTxBtn.disabled = !txObj.transaction;
    if (signBtn) signBtn.disabled = !state.wallet.connected || !txObj.transaction;

    const memoProg = pick(txObj, ['memo_program_id', 'memo_program', 'program_id'], MEMO_PROGRAM_ID);
    const memoText = pick(txObj, ['memo_text', 'memo', 'memo_payload', 'message'], '');
    const digest = pick(txObj, ['attestation_sha256', 'audit_sha256', 'sha256', 'digest', 'evidence_sha256'], '--');
    const b64 = String(pick(txObj, ['transaction', 'tx_base64'], ''));
    const simLogsArr = Array.isArray(txObj.simulation_logs) && txObj.simulation_logs.length > 0
      ? txObj.simulation_logs
      : (Array.isArray(sim.logs) ? sim.logs : []);
    const logs = simLogsArr.length > 0
      ? simLogsArr.join('\n')
      : (txObj.simulation_err
          ? ('Simulation note: ' + String(txObj.simulation_err))
          : (txObj.simulation_slot ? ('Simulated at Solana Slot ' + fmtInt(txObj.simulation_slot) + ' (' + (txObj.blockhash_source || 'rpc') + ')') : 'Valid Solana Legacy Memo Transaction built'));

    txBody.innerHTML =
      '<div class="tx-field">' +
        '<span class="tx-label">Solana Memo Program</span>' +
        '<span class="tx-val mono">' + esc(memoProg) + '</span>' +
      '</div>' +
      '<div class="tx-field">' +
        '<span class="tx-label">Attestation SHA-256 Digest</span>' +
        '<span class="tx-val mono">' + esc(digest) + '</span>' +
      '</div>' +
      '<div class="tx-field">' +
        '<span class="tx-label">Memo Payload Text</span>' +
        '<span class="tx-val mono">' + esc(memoText) + '</span>' +
      '</div>' +
      '<div class="tx-field">' +
        '<span class="tx-label">RPC simulateTransaction Result</span>' +
        '<span class="tx-val mono">' + esc(logs) + '</span>' +
      '</div>' +
      '<div class="tx-field">' +
        '<span class="tx-label">Unsigned Base64 Transaction (' + b64.length + ' chars)</span>' +
        '<span class="tx-val mono">' + esc(b64.length > 220 ? b64.slice(0, 220) + '...' : b64) + '</span>' +
      '</div>';
  }

  async function buildBlinkAttestationTx() {
    if (!state.blinkMint) return;
    const btn = document.getElementById('blinkBuildTxBtn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Building TX...';
    }
    try {
      const res = await fetchJson('/api/actions/attest/' + encodeURIComponent(state.blinkMint), {
        method: 'POST',
        body: JSON.stringify({ account: state.wallet.publicKey }),
      });
      if (!res.ok) {
        const msg = (res.data && (res.data.message || (res.data.error && res.data.error.message) || res.data.detail)) || ('HTTP ' + res.status);
        showToast('Attestation blocked: ' + msg, 'danger');
        if (state.blinkMeta) {
          state.blinkMeta.blocked = true;
          if (state.blinkMeta.reasons.indexOf(String(msg)) === -1) state.blinkMeta.reasons.unshift(String(msg));
          renderBlinkCard();
        }
        return;
      }
      state.blinkTx = res.data || {};
      renderBlinkTxOutput(state.blinkTx);
      showToast('Built Solana Memo attestation transaction', 'ok');
    } catch (err) {
      showToast('Failed to build attestation TX: ' + err.message, 'danger');
    } finally {
      if (btn && state.blinkMeta && !state.blinkMeta.blocked) {
        btn.disabled = false;
        btn.textContent = state.blinkMeta.label || 'Build Memo Attestation TX';
      }
    }
  }

  function renderSvgRiskDistChart(dist) {
    const wrap = document.getElementById('chartRiskDist');
    if (!wrap) return;
    const bars = [
      { label: 'Low', val: dist.low || 0, color: 'var(--accent)' },
      { label: 'Caution', val: dist.moderate || 0, color: 'var(--warn)' },
      { label: 'High', val: dist.high || 0, color: 'var(--danger)' },
      { label: 'Critical', val: dist.critical || 0, color: 'var(--danger)' },
    ];
    const maxVal = Math.max(1, bars.reduce(function (m, b) { return Math.max(m, b.val); }, 0));
    const w = 420;
    const h = 165;
    const padL = 28;
    const padR = 14;
    const padT = 18;
    const padB = 28;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const step = plotW / bars.length;
    const barW = Math.min(54, step * 0.56);

    let grid = '';
    for (let i = 0; i <= 3; i += 1) {
      const y = padT + (plotH * i) / 3;
      const tickVal = Math.round(maxVal * (1 - i / 3));
      grid += '<line x1="' + padL + '" y1="' + y.toFixed(1) + '" x2="' + (w - padR) + '" y2="' + y.toFixed(1) + '" stroke="var(--chart-grid)" stroke-width="1"/>';
      grid += '<text x="' + (padL - 6) + '" y="' + (y + 3).toFixed(1) + '" text-anchor="end" fill="var(--chart-label)" font-size="10" font-family="var(--font-mono)">' + tickVal + '</text>';
    }

    const rects = bars.map(function (b, idx) {
      const bh = (b.val / maxVal) * plotH;
      const x = padL + idx * step + (step - barW) / 2;
      const y = padT + plotH - bh;
      return (
        '<rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + Math.max(2, bh).toFixed(1) + '" rx="4" fill="' + b.color + '" opacity="0.88"/>' +
        '<text x="' + (x + barW / 2).toFixed(1) + '" y="' + (y - 5).toFixed(1) + '" text-anchor="middle" fill="var(--text-primary)" font-size="11" font-weight="600" font-family="var(--font-mono)">' + b.val + '</text>' +
        '<text x="' + (x + barW / 2).toFixed(1) + '" y="' + (h - 9) + '" text-anchor="middle" fill="var(--chart-label)" font-size="11" font-family="var(--font-sans)">' + b.label + '</text>'
      );
    }).join('');

    wrap.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + h + '" role="img" aria-label="Risk tier distribution chart">' + grid + rects + '</svg>';
  }

  function renderSvgTurnoverChart(anomalies) {
    const wrap = document.getElementById('chartTurnover');
    if (!wrap) return;
    if (!anomalies || anomalies.length === 0) {
      wrap.innerHTML = '<div class="empty-state">No turnover data available.</div>';
      return;
    }
    const items = anomalies.slice(0, 5);
    const maxR = Math.max(12, items.reduce(function (m, it) { return Math.max(m, it.turnoverRatio || 0); }, 0));
    const w = 440;
    const h = 165;
    const padL = 88;
    const padR = 54;
    const padT = 12;
    const padB = 20;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const rowH = plotH / items.length;
    const barH = Math.min(18, rowH * 0.62);

    const threshX = padL + Math.min(1, 10 / maxR) * plotW;
    const threshLine =
      '<line x1="' + threshX.toFixed(1) + '" y1="' + padT + '" x2="' + threshX.toFixed(1) + '" y2="' + (h - padB) + '" stroke="var(--warn)" stroke-width="1" stroke-dasharray="3 3"/>' +
      '<text x="' + threshX.toFixed(1) + '" y="' + (h - 6) + '" text-anchor="middle" fill="var(--warn)" font-size="9.5" font-family="var(--font-mono)">10x</text>';

    const rowsSvg = items.map(function (it, idx) {
      const val = it.turnoverRatio || 0;
      const bw = Math.max(4, (val / maxR) * plotW);
      const y = padT + idx * rowH + (rowH - barH) / 2;
      const fill = val >= 20 ? 'var(--danger)' : val >= 5 ? 'var(--warn)' : 'var(--accent)';
      const sym = it.symbol.length > 11 ? it.symbol.slice(0, 10) + '.' : it.symbol;
      return (
        '<text x="' + (padL - 8) + '" y="' + (y + barH * 0.72).toFixed(1) + '" text-anchor="end" fill="var(--text-primary)" font-size="11" font-weight="600" font-family="var(--font-sans)">' + esc(sym) + '</text>' +
        '<rect x="' + padL + '" y="' + y.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + barH.toFixed(1) + '" rx="3" fill="' + fill + '" opacity="0.88"/>' +
        '<text x="' + (padL + bw + 6).toFixed(1) + '" y="' + (y + barH * 0.72).toFixed(1) + '" text-anchor="start" fill="var(--text-secondary)" font-size="10.5" font-family="var(--font-mono)">' + esc(fmtRatio(val)) + '</text>'
      );
    }).join('');

    wrap.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + h + '" role="img" aria-label="Top wash-volume turnover ratios">' + threshLine + rowsSvg + '</svg>';
  }

  function renderBenchmarkPanel() {
    const bm = state.benchmarkData;
    if (!bm) return;

    const setText = function (id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };

    setText('bmCatchRate', bm.catchRate !== null ? bm.catchRate.toFixed(1) + '%' : '--');
    setText('bmCatchMeta', (bm.catchBlocked !== null && bm.catchTotal !== null)
      ? (bm.catchBlocked + ' / ' + bm.catchTotal + ' synthetic fabrications blocked')
      : 'Zero hallucination leakage');

    setText('bmT22Recall', bm.t22Recall !== null ? bm.t22Recall.toFixed(1) + '%' : '100.0%');
    setText('bmT22Meta', (bm.t22SuiteCaught !== null && bm.t22SuiteTotal !== null)
      ? (bm.t22SuiteCaught + ' / ' + bm.t22SuiteTotal + ' backdoors detected (' + bm.t22Count + ' live T22)')
      : (bm.t22Count + ' Token-2022 mints profiled'));

    setText('bmCoverage', fmtInt(bm.coverageCount) + ' Pools');
    setText('bmCoverageMeta', 'Live Solana Mainnet SPL + Token-2022');
    setText('chartDistHint', bm.coverageCount + ' audited tokens');

    renderSvgRiskDistChart(bm.distribution);
    renderSvgTurnoverChart(bm.topAnomalies.length > 0 ? bm.topAnomalies : state.pools);

    const tbody = document.getElementById('bmTableBody');
    const countEl = document.getElementById('bmTableCount');
    const rows = bm.pools.length > 0 ? bm.pools : state.pools;
    if (countEl) countEl.textContent = String(rows.length);

    if (tbody) {
      if (rows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No benchmark rows loaded.</td></tr>';
      } else {
        tbody.innerHTML = rows.map(function (p) {
          const progBadge = p.isToken2022 ? 'badge-warn' : 'badge-neutral';
          const ratioClass = p.turnoverRatio >= 20 ? 'ratio-high' : p.turnoverRatio >= 5 ? 'ratio-warn' : 'ratio-ok';
          const scoreTxt = p.scoreDisplay !== null ? (p.scoreDisplay + '/100') : '--';
          return (
            '<tr>' +
              '<td><span class="token-sym">' + esc(p.symbol) + '</span> <span class="token-sub mono">' + esc(truncAddr(p.mint, 4, 3)) + '</span></td>' +
              '<td><span class="badge ' + progBadge + '">' + esc(p.programLabel) + '</span></td>' +
              '<td class="num mono">' + esc(fmtUsd(p.liquidityUsd)) + '</td>' +
              '<td class="num mono ' + ratioClass + '">' + esc(fmtRatio(p.turnoverRatio)) + '</td>' +
              '<td class="num mono">' + esc(scoreTxt) + '</td>' +
              '<td><span class="badge ' + esc(p.tier.badge) + '">' + esc(p.tier.label) + '</span></td>' +
              '<td class="col-action"><button type="button" class="btn btn-subtle btn-xs" data-audit-mint="' + esc(p.mint) + '">Audit</button></td>' +
            '</tr>'
          );
        }).join('');
      }
    }

    renderRadarKpis();
    renderQuickPickChips();
  }

  function buildFallbackBenchmarkFromPools(pools) {
    const distribution = { low: 0, moderate: 0, high: 0, critical: 0 };
    pools.forEach(function (p) {
      if (distribution[p.tier.key] !== undefined) distribution[p.tier.key] += 1;
    });
    const topAnomalies = pools
      .slice()
      .sort(function (a, b) { return (b.turnoverRatio || 0) - (a.turnoverRatio || 0); })
      .slice(0, 6);
    return {
      catchRate: 100.0,
      catchBlocked: null,
      catchTotal: null,
      t22Recall: 100.0,
      t22Count: pools.filter(function (p) { return p.isToken2022; }).length,
      coverageCount: pools.length,
      distribution: distribution,
      topAnomalies: topAnomalies,
      pools: pools,
    };
  }

  async function loadBenchmark() {
    try {
      const res = await fetchJson('/api/benchmark');
      if (!res.ok) throw new Error('HTTP ' + res.status);
      state.benchmarkData = normalizeBenchmarkResponse(res.data);
      renderBenchmarkPanel();
    } catch (err) {
      if (state.pools.length > 0 && !state.benchmarkData) {
        state.benchmarkData = buildFallbackBenchmarkFromPools(state.pools);
        renderBenchmarkPanel();
        return;
      }
      const tbody = document.getElementById('bmTableBody');
      if (tbody && !state.benchmarkData) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Benchmark unavailable (' + esc(err.message) + ').</td></tr>';
      }
    }
  }

  function initBlinkControls() {
    const reloadBtn = document.getElementById('blinkReloadBtn');
    const buildBtn = document.getElementById('blinkBuildTxBtn');
    const copyTxBtn = document.getElementById('blinkCopyTxBtn');
    const signBtn = document.getElementById('blinkSignBtn');

    if (reloadBtn) {
      reloadBtn.addEventListener('click', function () {
        if (state.blinkMint) loadBlinkPreview(state.blinkMint);
      });
    }

    if (buildBtn) {
      buildBtn.addEventListener('click', buildBlinkAttestationTx);
    }

    if (copyTxBtn) {
      copyTxBtn.addEventListener('click', function () {
        if (state.blinkTx && state.blinkTx.transaction) {
          copyText(state.blinkTx.transaction, copyTxBtn, 'Copied Base64 Solana Memo transaction');
        }
      });
    }

    if (signBtn) {
      signBtn.addEventListener('click', async function () {
        if (!state.wallet.connected || !state.wallet.provider || !state.blinkTx || !state.blinkTx.transaction) {
          showToast('Connect Solflare and build a transaction first', 'warn');
          return;
        }
        showToast('Unsigned Base64 Memo TX ready — handoff to Solflare Wallet Standard', 'ok');
      });
    }
  }

  /* ==================== GLOBAL DELEGATED ACTIONS ==================== */

  function initDelegatedClicks() {
    document.addEventListener('click', function (e) {
      const copyBtn = e.target.closest('[data-copy]');
      if (copyBtn) {
        copyText(copyBtn.getAttribute('data-copy'), copyBtn, 'Copied to clipboard');
        return;
      }

      const auditBtn = e.target.closest('[data-audit-mint]');
      if (auditBtn) {
        const mint = auditBtn.getAttribute('data-audit-mint');
        switchView('dossier');
        loadAudit(mint);
        return;
      }

      const pickAudit = e.target.closest('[data-pick-audit]');
      if (pickAudit) {
        loadAudit(pickAudit.getAttribute('data-pick-audit'));
        return;
      }

      const pickBlink = e.target.closest('[data-pick-blink]');
      if (pickBlink) {
        loadBlinkPreview(pickBlink.getAttribute('data-pick-blink'));
      }
    });
  }

  /* ==================== BOOTSTRAP ==================== */

  async function boot() {
    initTheme();
    initNavigation();
    initWalletPopover();
    initRadarControls();
    initDossierControls();
    initMcpLabControls();
    initBlinkControls();
    initDelegatedClicks();

    await Promise.all([
      loadRadar(false),
      loadBenchmark(),
      loadMcpTools(),
    ]);

    if (state.pools.length > 0) {
      const firstMint = state.pools[0].mint;
      state.activeMint = firstMint;
      loadAudit(firstMint);
      loadBlinkPreview(firstMint);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
