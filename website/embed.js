/*! RB Interbank 1-Line Drop-In Hosted Checkout Popup Widget */
(function () {
  var scriptEl = document.currentScript;
  var ORIGIN = (function () {
    try {
      return scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : 'https://interbank.rbsoft.dev';
    } catch (e) {
      return 'https://interbank.rbsoft.dev';
    }
  })();

  var activeCallback = null;
  var activePopup = null;

  window.addEventListener('message', function (ev) {
    if (ev.origin !== ORIGIN) return;
    var data = ev.data || {};
    if (data.type === 'rb_interbank.paid') {
      window.dispatchEvent(new CustomEvent('rb-interbank:paid', { detail: data }));
      if (typeof activeCallback === 'function') {
        try { activeCallback(data); } catch (e) {}
      }
    }
  });

  function openCheckout(opts) {
    opts = opts || {};
    var path = opts.payCode
      ? '/pay/code/' + encodeURIComponent(opts.payCode)
      : '/pay/' + encodeURIComponent(opts.intentId || '');
    if (!opts.payCode && !opts.intentId) {
      throw new Error('RBInterbank.checkout requires intentId or payCode');
    }
    var url = ORIGIN + path + '?popup=1';
    var w = 470;
    var h = 700;
    var left = Math.max(0, Math.round((window.screen.width - w) / 2));
    var top = Math.max(0, Math.round((window.screen.height - h) / 2));
    activeCallback = opts.onPaid || null;
    activePopup = window.open(
      url,
      'rb_interbank_checkout',
      'width=' + w + ',height=' + h + ',left=' + left + ',top=' + top + ',noopener=no,resizable=yes,scrollbars=yes'
    );
    if (!activePopup) {
      window.location.href = ORIGIN + path;
      return null;
    }
    if (typeof opts.onClose === 'function') {
      var timer = setInterval(function () {
        if (!activePopup || activePopup.closed) {
          clearInterval(timer);
          opts.onClose();
        }
      }, 600);
    }
    return activePopup;
  }

  window.RBInterbank = {
    origin: ORIGIN,
    checkout: openCheckout
  };

  // Auto-render a clean branded button if script tag has data-intent or data-code
  if (scriptEl && (scriptEl.dataset.intent || scriptEl.dataset.code)) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = scriptEl.dataset.label || 'Pay with RB Interbank';
    btn.style.cssText = [
      'display:inline-flex',
      'align-items:center',
      'gap:8px',
      'background:#231B16',
      'color:#F5EFE6',
      'border:2px solid #F26419',
      'border-radius:6px',
      'padding:11px 20px',
      'font-family:Archivo,Inter,-apple-system,sans-serif',
      'font-weight:700',
      'font-size:15px',
      'cursor:pointer',
      'transition:background .15s ease'
    ].join(';');
    btn.onmouseenter = function () { btn.style.background = '#16325C'; };
    btn.onmouseleave = function () { btn.style.background = '#231B16'; };
    btn.onclick = function () {
      openCheckout({
        intentId: scriptEl.dataset.intent || '',
        payCode: scriptEl.dataset.code || '',
        onPaid: function (receipt) {
          btn.disabled = true;
          btn.style.background = '#15803D';
          btn.style.borderColor = '#15803D';
          btn.textContent = 'Paid · Ref ' + (receipt.tx_ref || 'confirmed');
        }
      });
    };
    scriptEl.parentNode.insertBefore(btn, scriptEl.nextSibling);
  }
})();
