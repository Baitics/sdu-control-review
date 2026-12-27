(() => {
  'use strict';
  const scriptEl = document.currentScript;
  const page = scriptEl ? scriptEl.dataset.page : 'home';
  const STORE = 'sdu-control-review-v1';
  const THEME_KEY = 'sdu_review_theme_v1';
  const SALT_B64 = 'U0PYficVWo75siLIR3amhg==';
  const BUILD_V = '3a1f5050';

  const form = document.getElementById('gate-form');
  const passInput = document.getElementById('gate-pass');
  const remCheck = document.getElementById('gate-rem');
  const submitBtn = document.getElementById('gate-btn');
  const msg = document.getElementById('gate-msg');
  const backLink = document.getElementById('gate-back');
  const badge = document.getElementById('gate-badge');
  const themeBtn = document.getElementById('gate-theme-toggle');

  if (backLink && page && page !== 'home') {
    backLink.hidden = false;
    if (badge) badge.hidden = true;
  }

  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      const root = document.documentElement;
      const nextDark = root.getAttribute('data-theme') !== 'dark';
      if (nextDark) {
        root.setAttribute('data-theme', 'dark');
        root.style.background = '#12171a';
        root.style.colorScheme = 'dark';
        try { localStorage.setItem(THEME_KEY, 'dark'); } catch (e) {}
      } else {
        root.removeAttribute('data-theme');
        root.style.background = '';
        root.style.colorScheme = '';
        try { localStorage.setItem(THEME_KEY, 'light'); } catch (e) {}
      }
    });
  }

  const fromB64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));

  function setStatus(text, isError) {
    if (!msg) return;
    msg.textContent = text;
    msg.classList.toggle('is-error', Boolean(isError));
  }

  function clearVault(reload) {
    try { localStorage.removeItem(STORE); } catch (e) {}
    try { sessionStorage.removeItem(STORE); } catch (e) {}
    if (reload) {
      window.location.href = './';
    }
  }

  function withVersion(url) {
    if (!BUILD_V || BUILD_V.indexOf('__') === 0) return url;
    return url + (url.indexOf('?') === -1 ? '?v=' : '&v=') + BUILD_V;
  }

  async function init(rawB64, remember, fromCache) {
    form.hidden = true;
    submitBtn.disabled = true;
    setStatus('正在解密内容…', false);
    try {
      const rawBytes = fromB64(rawB64);
      const key = await crypto.subtle.importKey('raw', rawBytes, 'AES-GCM', false, ['decrypt']);
      const unpack = async url => {
        const res = await fetch(withVersion(url));
        if (!res.ok) throw new Error('无法读取资源，请检查网络后刷新重试。');
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.byteLength < 29) throw new Error('密文数据不完整。');
        return crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: buf.slice(0, 12) },
          key,
          buf.slice(12)
        );
      };

      const plainGz = await unpack(page + '.bin');
      try { sessionStorage.setItem(STORE, rawB64); } catch (e) {}
      if (remember) {
        try { localStorage.setItem(STORE, rawB64); } catch (e) {}
      }

      const html = await new Response(
        new Blob([plainGz]).stream().pipeThrough(new DecompressionStream('gzip'))
      ).text();

      document.open();
      window.getReviewAsset = unpack;
      window.clearReviewVault = clearVault;
      document.write(html);
      document.close();
    } catch (err) {
      submitBtn.disabled = false;
      form.hidden = false;
      const isAuthErr = err && (err.name === 'OperationError' || err.name === 'InvalidCharacterError' || err.name === 'DataError');
      if (fromCache && isAuthErr) {
        clearVault(false);
        setStatus('本地缓存的凭据已失效，请重新输入访问口令。', true);
      } else if (isAuthErr) {
        setStatus('口令不正确，请重新输入。', true);
        if (passInput) {
          passInput.focus();
          passInput.select();
        }
      } else {
        setStatus((err && err.message) ? err.message : '加载失败，请刷新重试。', true);
      }
    }
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const pwd = (passInput.value || '').trim();
    if (!pwd) return;
    submitBtn.disabled = true;
    setStatus('正在本地验证口令…', false);
    try {
      const material = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(pwd),
        'PBKDF2',
        false,
        ['deriveBits']
      );
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          salt: fromB64(SALT_B64),
          iterations: 600000,
          hash: 'SHA-256'
        },
        material,
        256
      );
      const rawB64 = btoa(String.fromCharCode(...new Uint8Array(bits)));
      await init(rawB64, remCheck.checked, false);
    } catch (err) {
      submitBtn.disabled = false;
      setStatus('当前浏览器环境不支持本地加密验证（需 HTTPS 或 localhost）。', true);
    }
  });

  let saved = null;
  try {
    saved = sessionStorage.getItem(STORE) || localStorage.getItem(STORE);
  } catch (e) {}

  if (saved) {
    init(saved, false, true);
  } else {
    form.hidden = false;
    setStatus('口令仅用于本机解密，不会上传至任何服务器。', false);
    if (passInput) passInput.focus();
  }
})();
