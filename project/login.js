/**
 * js/login.js — Client-side behaviour for the login form
 */

'use strict';

(function () {
    const form       = document.getElementById('loginForm');
    if (!form) return;

    const identEl   = document.getElementById('identifier');
    const passwordEl = document.getElementById('password');
    const submitBtn  = document.getElementById('submitBtn');
    const btnText    = submitBtn?.querySelector('.btn-text');
    const btnLoader  = submitBtn?.querySelector('.btn-loader');

    const identErr   = document.getElementById('identifier-error');
    const passwordErr = document.getElementById('password-error');

    initPasswordToggles();

    identEl?.addEventListener('blur', () =>
        validateIdentifier(identEl.value.trim(), identEl, identErr));

    passwordEl?.addEventListener('blur', () => {
        if (!passwordEl.value)
            setInvalid(passwordEl, passwordErr, 'Password is required.');
        else
            setValid(passwordEl, passwordErr);
    });

    form.addEventListener('submit', function (e) {
        const i = validateIdentifier(identEl.value.trim(), identEl, identErr);
        let p = true;
        if (!passwordEl.value) {
            p = setInvalid(passwordEl, passwordErr, 'Password is required.');
        } else {
            setValid(passwordEl, passwordErr);
        }

        if (!i || !p) {
            e.preventDefault();
            document.querySelector('.input-error')?.focus();
            return;
        }

        if (submitBtn) {
            submitBtn.disabled = true;
            if (btnText)   btnText.hidden   = true;
            if (btnLoader) btnLoader.hidden = false;
        }
    });
})();
