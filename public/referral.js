
/* जय इंटरप्राइजेस रेफरल ट्रैकिंग */
(function () {
  'use strict';

  var params = new URLSearchParams(window.location.search);
  var incomingCode = (params.get('ref') || '').trim().toUpperCase();
  var storageKey = 'jay_enterprises_referral_code';

  if (/^[A-Z0-9]{4,40}$/.test(incomingCode)) {
    try {
      localStorage.setItem(storageKey, incomingCode);
    } catch (e) {}
  }

  var referralCode = '';
  try {
    referralCode = (localStorage.getItem(storageKey) || '')
      .trim().toUpperCase();
  } catch (e) {}

  if (!referralCode) return;

  var originalFetch = window.fetch;
  if (typeof originalFetch !== 'function' ||
      originalFetch.__jayReferralPatched) return;

  function patchedFetch(input, init) {
    try {
      var url = typeof input === 'string'
        ? input
        : (input && input.url) || '';

      var method = String(
        (init && init.method) ||
        (input && input.method) ||
        'GET'
      ).toUpperCase();

      if (/\/api\/orders(?:\?|$)/.test(url) && method === 'POST') {
        var nextInit = Object.assign({}, init || {});
        var headers = new Headers(
          (init && init.headers) ||
          (input && input.headers) || {}
        );

        var contentType = headers.get('content-type') || '';

        if (
          contentType.indexOf('application/json') !== -1 &&
          typeof nextInit.body === 'string'
        ) {
          var payload = JSON.parse(nextInit.body);

          if (payload && typeof payload === 'object' &&
              !Array.isArray(payload)) {
            if (!payload.referral_code) {
              payload.referral_code = referralCode;
            }

            nextInit.body = JSON.stringify(payload);
            nextInit.headers = headers;

            return originalFetch.call(this, input, nextInit);
          }
        }
      }
    } catch (err) {
      console.warn('Referral code error:', err);
    }

    return originalFetch.apply(this, arguments);
  }

  patchedFetch.__jayReferralPatched = true;
  window.fetch = patchedFetch;
})();
