// Clippy the Flippy — client-only secret sharing and clipboard
(function () {
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  // Elements
  const elInput = $('#txt-input');
  const elEncrypt = $('#btn-encrypt');
  const elClear = $('#btn-clear');
  const elPaste = $('#btn-paste');
  const elResult = $('#result');
  const elOutLink = $('#out-link');
  const elOutKey = $('#out-key');
  const elKeyRow = $('#key-row');
  const elOutCT = $('#out-ct');
  const elQR = $('#qr');
  const elQRRow = $('#qr-row');
  const elBtnQR = $('#btn-qr');
  const elUrlLenBar = $('#url-len-bar');
  const elUrlLenLabel = $('#url-len-label');
  const elComposePanel = $('#compose-panel');
  const elReceivePanel = $('#receive-panel');
  const elPasswordPanel = $('#password-panel');
  const elBtnDecrypt = $('#btn-decrypt');
  const elBtnBurn = $('#btn-burn');
  const elBtnCopyDec = $('#btn-copy-dec');
  const elOutText = $('#txt-output');
  const elKeyInputRow = $('#key-input-row');
  const elTxtKey = $('#txt-key');
  const elPassphraseRow = $('#passphrase-row');
  const elPassphrase = $('#passphrase');
  const elPassphraseInputRow = $('#passphrase-input-row');
  const elTxtPass = $('#txt-pass');
  const elSplitLink = $('#split-link');
  const elCompress = $('#opt-compress');
  const elTheme = $('#btn-theme');
  const elHome = $('#link-home');

  // Password generator elements
  const elPwLen = $('#pw-len');
  const elPwUpper = $('#pw-upper');
  const elPwLower = $('#pw-lower');
  const elPwDigits = $('#pw-digits');
  const elPwSymbols = $('#pw-symbols');
  const elPwReadable = $('#pw-readable');
  const elPwAmbig = $('#pw-ambig');
  const elPwSeg = $('#pw-seg');
  const elPwPattern = $('#pw-pattern');
  const elPwPatternRow = $('#pw-pattern-row');
  const elPwWords = $('#pw-words');
  const elBtnGen = $('#btn-gen');
  const elBtnCopyPw = $('#btn-copy-pw');
  const elPwOut = $('#pw-out');

  // Helpers
  const te = new TextEncoder();
  const td = new TextDecoder();

  const b64u = {
    enc: (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
    dec: (str) => {
      const pad = str.length % 4 === 2 ? '==' : str.length % 4 === 3 ? '=' : '';
      const s = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
      const bin = atob(s);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    },
  };

  function bytes(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; }

  async function aesKeyGenerate() {
    return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }

  async function aesKeyFromRaw(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  // NOTE: Fix typo in algorithm name used in deriveKeyPBKDF2 target
  async function deriveKeyPBKDF2Fixed(pass, salt, iters = 210000) {
    const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iters, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  async function encryptText(plain, mode, opts) {
    const iv = bytes(12);
    let key, keyRaw, salt, iters = 210000, meta = {};

    if (mode.kind === 'passphrase') {
      salt = bytes(16);
      key = await deriveKeyPBKDF2Fixed(mode.passphrase, salt, iters);
      meta = { s: b64u.enc(salt), it: String(iters), ph: '1' };
    } else {
      key = await aesKeyGenerate();
      keyRaw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    }

    let ptBytes = te.encode(plain);
    if (opts?.compress && window.LZ) {
      try { ptBytes = LZ.compressToUint8Array(plain); meta = { ...meta, z: '1' }; } catch {}
    }
    const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, ptBytes);
    const ct = new Uint8Array(ctBuf);
    const base = {
      v: '1',
      alg: 'A256GCM',
      iv: b64u.enc(iv),
      ct: b64u.enc(ct),
      ...meta,
    };

    let link, keyOut = '';
    const url = new URL(location.href);
    url.hash = '';
    const params = new URLSearchParams(base);
    if (mode.kind === 'linkkey') {
      if (mode.split) {
        keyOut = b64u.enc(keyRaw);
      } else {
        params.set('k', b64u.enc(keyRaw));
      }
    }
    link = url.origin + url.pathname + '#' + params.toString();

    return { link, key: keyOut, ct: params.get('ct') };
  }

  async function decryptFromHash({ keyOverride, passOverride } = {}) {
    const hash = location.hash.replace(/^#/, '');
    if (!hash) throw new Error('No secret in URL.');
    const q = new URLSearchParams(hash);
    const v = q.get('v');
    if (v !== '1') throw new Error('Unsupported format.');
    const iv = b64u.dec(q.get('iv') || '');
    const ct = b64u.dec(q.get('ct') || '');
    const hasPh = q.get('ph') === '1';

    let key;
    if (hasPh) {
      const salt = b64u.dec(q.get('s') || '');
      const it = parseInt(q.get('it') || '210000', 10);
      const pass = passOverride || elTxtPass.value || '';
      if (!pass) { throw new Error('Passphrase required'); }
      key = await deriveKeyPBKDF2Fixed(pass, salt, it);
    } else {
      const k = keyOverride || elTxtKey.value || q.get('k') || '';
      if (!k) { throw new Error('Key required'); }
      key = await aesKeyFromRaw(b64u.dec(k));
    }

    const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    const z = q.get('z') === '1';
    if (z && window.LZ) {
      try { return LZ.decompressFromUint8Array(new Uint8Array(ptBuf)) || ''; } catch { return td.decode(ptBuf); }
    }
    return td.decode(ptBuf);
  }

  function updateUIForHash() {
    const has = !!location.hash;
    elReceivePanel.style.outline = has ? '1px solid var(--accent-2)' : 'none';
    // Show appropriate input rows
    if (!has) {
      elKeyInputRow.style.display = 'none';
      elPassphraseInputRow.style.display = 'none';
      return;
    }
    const q = new URLSearchParams(location.hash.slice(1));
    const hasPh = q.get('ph') === '1';
    elKeyInputRow.style.display = hasPh ? 'none' : (q.get('k') ? 'none' : 'block');
    elPassphraseInputRow.style.display = hasPh ? 'block' : 'none';
  }

  function clearHashFromHistory() {
    history.replaceState(null, document.title, location.pathname + location.search);
  }

  function setModeVisibility() {
    const mode = getMode();
    elPassphraseRow.style.display = mode.kind === 'passphrase' ? 'grid' : 'none';
  }

  function getMode() {
    const m = /** @type {HTMLInputElement} */ ($('input[name="mode"]:checked')).value;
    if (m === 'passphrase') return { kind: 'passphrase', passphrase: elPassphrase.value };
    return { kind: 'linkkey', split: elSplitLink.checked };
  }

  function notify(text) {
    try { navigator.clipboard && navigator.clipboard.writeText; }
    catch (_) {}
    // lightweight toast via title swap
    const t = document.title;
    document.title = '✔ ' + text;
    setTimeout(() => { document.title = t; }, 900);
  }

  // Events
  elEncrypt?.addEventListener('click', async () => {
    const text = elInput.value || '';
    if (!text) { elInput.focus(); return; }
    const mode = getMode();
    if (mode.kind === 'passphrase' && !mode.passphrase) {
      elPassphrase.focus();
      return;
    }
    elEncrypt.disabled = true;
    try {
      const { link, key, ct } = await encryptText(text, mode, { compress: elCompress?.checked });
      elOutLink.value = link;
      elOutCT.value = ct;
      elKeyRow.style.display = key ? 'grid' : 'none';
      elOutKey.value = key || '';
      elResult.style.display = 'flex';
      elQRRow.style.display = 'none';
      elQR.style.display = 'none';
      updateUrlMeter(link);
    } catch (e) {
      alert('Encrypt error: ' + (e?.message || e));
    } finally {
      elEncrypt.disabled = false;
    }
  });

  function updateUrlMeter(link) {
    if (!elUrlLenBar || !elUrlLenLabel) return;
    const max = 2000; // conservative comfort limit
    const len = (link || '').length;
    const pct = Math.min(100, Math.round((len / max) * 100));
    elUrlLenBar.style.width = pct + '%';
    elUrlLenBar.classList.remove('warn', 'danger');
    if (pct > 90) elUrlLenBar.classList.add('danger');
    else if (pct > 70) elUrlLenBar.classList.add('warn');
    elUrlLenLabel.textContent = `${len} / ${max}`;
  }

  elClear?.addEventListener('click', () => {
    elInput.value = '';
    elResult.style.display = 'none';
  });

  elPaste?.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      elInput.value = text;
    } catch (e) {
      alert('Clipboard read blocked by browser');
    }
  });

  $$('#result [data-copy]')?.forEach((btn) => {
    btn.addEventListener('click', async () => {
      const target = btn.getAttribute('data-copy');
      const el = target ? document.querySelector(target) : null;
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.value || '');
        notify('Copied');
      } catch {
        (el).select(); document.execCommand('copy'); notify('Copied');
      }
    });
  });

  elBtnQR?.addEventListener('click', () => {
    if (!elOutLink.value) return;
    const ok = window.generateQR && window.generateQR(elQR, elOutLink.value);
    if (ok) {
      elQR.style.display = 'block';
      elQRRow.style.display = 'grid';
    } else {
      alert('QR disabled to avoid leaking link to a third-party service.');
    }
  });

  elBtnDecrypt?.addEventListener('click', async () => {
    elBtnDecrypt.disabled = true;
    try {
      const text = await decryptFromHash({});
      elOutText.value = text;
      notify('Decrypted');
    } catch (e) {
      alert('Decrypt error: ' + (e?.message || e));
    } finally {
      elBtnDecrypt.disabled = false;
    }
  });

  elBtnCopyDec?.addEventListener('click', async () => {
    const text = elOutText.value || '';
    if (!text) return;
    try { await navigator.clipboard.writeText(text); notify('Copied'); } catch {}
  });

  elBtnBurn?.addEventListener('click', () => {
    clearHashFromHistory();
    notify('Link cleared');
    updateUIForHash();
  });

  $$('input[name="mode"]').forEach((r) => r.addEventListener('change', setModeVisibility));
  elPassphrase.addEventListener('input', setModeVisibility);
  setModeVisibility();

  // Password generator
  function prngIndex(n) {
    // uniform index in [0, n)
    const u = crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32;
    return Math.floor(u * n);
  }

  function genPassword(opts) {
    // Ambiguity set: visually confusable
    const ambiguous = new Set(['O','0','o','I','1','l','S','5','B','8','Z','2']);

    // Charsets
    const CS = {
      upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      lower: 'abcdefghijklmnopqrstuvwxyz',
      digits: '0123456789',
      symbols: '!@#$%^&*()-_=+[]{};:,.<>/?',
    };

    function applyAmbiguity(s) {
      return opts.excludeAmbig ? [...s].filter(ch => !ambiguous.has(ch)).join('') : s;
    }

    // Segmented pattern mode
    if (opts.segmented && opts.pattern) {
      // Pattern example: "5l-1d6l-6d-6l" => 5 lower, hyphen, 1 digit + 6 lower, hyphen, 6 digits, hyphen, 6 lower
      // Tokens: (\d+)([ludsan]) where l=lower, u=upper, d=digits, s=symbols, a=letters (lower+upper), n=alnum (lower+upper+digits)
      const typeMap = {
        l: () => applyAmbiguity(CS.lower),
        u: () => applyAmbiguity(CS.upper),
        d: () => applyAmbiguity(CS.digits),
        s: () => CS.symbols, // symbols are not filtered for ambiguity by default
        a: () => applyAmbiguity(CS.lower + CS.upper),
        n: () => applyAmbiguity(CS.lower + CS.upper + CS.digits),
      };

      const segs = opts.pattern.split('-').map(seg => seg.trim()).filter(Boolean);
      const words = Array.isArray(window.CTF_WORDS) ? window.CTF_WORDS : [];
      function pickWord(targetLen, capitalize, excludeAmbig) {
        let pool = words;
        if (excludeAmbig) pool = pool.filter(w => ![...w].some(ch => ambiguous.has(ch)));
        if (targetLen && targetLen > 0) {
          const near = pool.filter(w => w.length === targetLen)
            || pool.filter(w => w.length >= Math.max(3, targetLen - 1) && w.length <= targetLen + 1);
          if (near.length) pool = near;
        }
        if (pool.length === 0) pool = words.length ? words : ['secure','puzzle','alpha'];
        let w = pool[prngIndex(pool.length)];
        if (capitalize) w = w[0].toUpperCase() + w.slice(1);
        return w;
      }

      const outParts = [];
      for (const seg of segs) {
        let part = '';
        const rx = /(\d+)([ludsanwW])|([wW])/g;
        let m;
        let matched = false;
        while ((m = rx.exec(seg))) {
          matched = true;
          if (m[3]) {
            // Single word token without explicit length
            const cap = m[3] === 'W';
            if (opts.useWords && Array.isArray(window.CTF_WORDS)) {
              part += pickWord(undefined, cap, opts.excludeAmbig);
            } else {
              const charset = applyAmbiguity(CS.lower);
              const len = 5; // fallback length
              for (let i = 0; i < len; i++) part += charset[prngIndex(charset.length)];
            }
          } else {
            const len = parseInt(m[1], 10);
            const type = m[2].toLowerCase();
            if (type === 'w' || type === 'W') {
              const cap = m[2] === 'W';
              if (opts.useWords && Array.isArray(window.CTF_WORDS)) {
                part += pickWord(len, cap, opts.excludeAmbig);
              } else {
                const charset = applyAmbiguity(CS.lower);
                for (let i = 0; i < len; i++) part += charset[prngIndex(charset.length)];
              }
            } else {
              const charset = (typeMap[type] ? typeMap[type]() : applyAmbiguity(CS.lower)) || applyAmbiguity(CS.lower);
              for (let i = 0; i < len; i++) part += charset[prngIndex(charset.length)];
            }
          }
        }
        if (!matched) {
          // If segment didn't match pattern, default to lower of length equal to seg length
          const charset = applyAmbiguity(CS.lower);
          const len = Math.max(1, seg.length);
          for (let i = 0; i < len; i++) part += charset[prngIndex(charset.length)];
        }
        outParts.push(part);
      }
      return outParts.join('-');
    }

    if (opts.readable) {
      // Pronounceable: alternate consonant/vowel, optional simple rules
      let vowels = 'aeiou';
      let consonants = 'bcdfghjkmnpqrstvwxyz'; // exclude confusable like 'l'
      if (!opts.excludeAmbig) {
        consonants += 'l';
        vowels += '';
      }
      const syllable = () => {
        const c = consonants[prngIndex(consonants.length)];
        const v = vowels[prngIndex(vowels.length)];
        // Occasionally add a second consonant for variety
        const addC = prngIndex(4) === 0 ? consonants[prngIndex(consonants.length)] : '';
        return c + v + addC;
      };
      let s = '';
      while (s.length < opts.length) s += syllable();
      s = s.slice(0, opts.length);
      // Optional uppercase: capitalize first letter for readability
      if (opts.upper) s = s[0].toUpperCase() + s.slice(1);
      // Optional digits: append 1–2 digits at end without breaking readability
      if (opts.digits) {
        const count = opts.length > 10 ? 2 : 1;
        const digits = '34679'; // avoid 0,1,2,5,8 if excluding ambiguous
        let tail = '';
        for (let i = 0; i < count; i++) tail += digits[prngIndex(digits.length)];
        s = s.slice(0, Math.max(0, s.length - count)) + tail;
      }
      return s;
    }

    // Classic random from selected sets
    let upper = CS.upper;
    let lower = CS.lower;
    let digits = CS.digits;
    let symbols = CS.symbols;
    if (opts.excludeAmbig) {
      upper = [...upper].filter(ch => !ambiguous.has(ch)).join('');
      lower = [...lower].filter(ch => !ambiguous.has(ch)).join('');
      digits = [...digits].filter(ch => !ambiguous.has(ch)).join('');
    }

    const sets = [];
    if (opts.upper) sets.push(upper);
    if (opts.lower) sets.push(lower);
    if (opts.digits) sets.push(digits);
    if (opts.symbols) sets.push(symbols);
    if (sets.length === 0) sets.push(lower);
    const all = sets.join('');

    // ensure at least one char from each selected set
    const out = [];
    for (const s of sets) out.push(s[prngIndex(s.length)]);
    while (out.length < opts.length) out.push(all[prngIndex(all.length)]);
    // shuffle
    for (let i = out.length - 1; i > 0; i--) {
      const j = prngIndex(i + 1);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join('');
  }

  elBtnGen?.addEventListener('click', () => {
    const pw = genPassword({
      length: Math.max(8, Math.min(128, parseInt(elPwLen.value || '20', 10))),
      readable: elPwReadable.checked,
      excludeAmbig: elPwAmbig.checked,
      segmented: elPwSeg.checked,
      pattern: (elPwPattern.value || '5l-1d6l-6d-6l').trim(),
      useWords: elPwWords.checked,
      upper: elPwUpper.checked,
      lower: elPwLower.checked,
      digits: elPwDigits.checked,
      symbols: elPwSymbols.checked,
    });
    elPwOut.value = pw;
    updateEntropyMeter(pw);
  });

  // Segmented pattern UI behavior
  function updatePatternVisibility() {
    elPwPatternRow.style.display = elPwSeg.checked ? 'grid' : 'none';
    if (elPwSeg.checked && !elPwPattern.value) elPwPattern.value = 'w-6d-w';
  }
  elPwSeg?.addEventListener('change', updatePatternVisibility);
  updatePatternVisibility();
  elBtnCopyPw?.addEventListener('click', async () => {
    if (!elPwOut.value) return;
    try { await navigator.clipboard.writeText(elPwOut.value); notify('Copied'); } catch {}
  });

  // Theme toggle (light/dark via data attribute)
  // Initialize theme based on system preference, then allow toggle
  (function initTheme() {
    const root = document.documentElement;
    const stored = localStorage.getItem('ctf-theme');
    if (stored === 'light' || stored === 'dark') {
      root.setAttribute('data-theme', stored);
    } else {
      const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      root.setAttribute('data-theme', prefersDark ? 'dark' : 'light');
    }
  })();

  elTheme?.addEventListener('click', () => {
    const root = document.documentElement;
    const cur = root.getAttribute('data-theme') || 'light';
    const next = cur === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    localStorage.setItem('ctf-theme', next);
  });

  elHome?.addEventListener('click', (e) => {
    e.preventDefault(); clearHashFromHistory(); elOutText.value=''; updateUIForHash();
  });

  // Show correct inputs when arriving with a hash
  window.addEventListener('hashchange', updateUIForHash);
  updateUIForHash();

  // If hash exists, attempt soft-decrypt to prompt for inputs
  if (location.hash) {
    // No auto-decrypt by default; user can press decrypt.
  }

  // Entropy estimation
  const elEntropyBar = $('#entropy-bar');
  const elEntropyLabel = $('#entropy-label');
  function log2(n){ return Math.log(n) / Math.log(2); }
  function estimateEntropy(pw, opts){
    if (!pw) return 0;
    if (opts.segmented && opts.pattern) {
      let bits = 0;
      const ambiguous = new Set(['O','0','o','I','1','l','S','5','B','8','Z','2']);
      const CS = {
        upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        lower: 'abcdefghijklmnopqrstuvwxyz',
        digits: '0123456789',
        symbols: '!@#$%^&*()-_=+[]{};:,.<>/?',
      };
      function size(s){ return opts.excludeAmbig ? [...s].filter(ch=>!ambiguous.has(ch)).length : s.length; }
      const typeBits = {
        l: log2(size(CS.lower)), u: log2(size(CS.upper)), d: log2(size(CS.digits)), s: log2(CS.symbols),
        a: log2(size(CS.lower+CS.upper)), n: log2(size(CS.lower+CS.upper+CS.digits))
      };
      const words = Array.isArray(window.CTF_WORDS) ? window.CTF_WORDS : [];
      const pool = opts.excludeAmbig ? words.filter(w=>![...w].some(ch=>ambiguous.has(ch))) : words;
      const segs = opts.pattern.split('-').map(s=>s.trim()).filter(Boolean);
      for (const seg of segs){
        const rx=/(\d+)([ludsanwW])|([wW])/g; let m; let segbits=0; let matched=false;
        while((m=rx.exec(seg))){ matched=true; if(m[3]){ segbits += log2(pool.length || 1); } else {
            const len=parseInt(m[1],10); const t=m[2].toLowerCase(); if(t==='w'){ segbits += log2(pool.length || 1); }
            else segbits += (typeBits[t]||log2(size(CS.lower))) * len; }
        }
        if(!matched){ segbits += log2(size(CS.lower)) * seg.length; }
        bits += segbits;
      }
      return Math.max(0, Math.round(bits));
    }
    let charset = '';
    if (document.querySelector('#pw-upper')?.checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (document.querySelector('#pw-lower')?.checked) charset += 'abcdefghijklmnopqrstuvwxyz';
    if (document.querySelector('#pw-digits')?.checked) charset += '0123456789';
    if (document.querySelector('#pw-symbols')?.checked) charset += '!@#$%^&*()-_=+[]{};:,.<>/?';
    if (document.querySelector('#pw-ambig')?.checked){
      const ambiguous = new Set(['O','0','o','I','1','l','S','5','B','8','Z','2']);
      charset = [...new Set(charset)].filter(ch=>!ambiguous.has(ch)).join('');
    } else charset = [...new Set(charset)].join('');
    const size = Math.max(1, charset.length);
    return Math.max(0, Math.round((pw || '').length * log2(size)));
  }
  function updateEntropyMeter(pw){
    if (!elEntropyBar || !elEntropyLabel) return;
    const opts = {
      segmented: document.querySelector('#pw-seg')?.checked,
      pattern: (document.querySelector('#pw-pattern')?.value || '').trim(),
      excludeAmbig: document.querySelector('#pw-ambig')?.checked,
    };
    const bits = estimateEntropy(pw, opts);
    elEntropyLabel.textContent = bits + ' bits';
    const pct = Math.max(0, Math.min(100, Math.round((bits / 120) * 100)));
    elEntropyBar.style.width = pct + '%';
    elEntropyBar.classList.remove('warn','danger');
    if (bits < 60) elEntropyBar.classList.add('danger');
    else if (bits < 80) elEntropyBar.classList.add('warn');
  }
})();
