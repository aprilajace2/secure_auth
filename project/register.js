/**
 * js/register.js — Client-side behaviour for the registration form
 *
 * Validates inputs in real-time and before submission.
 * IMPORTANT: This is UX-only.  The PHP backend validates again.
 */

'use strict';

(function () {
    // Grab DOM elements
    const form      = document.getElementById('registerForm');
    if (!form) return; // Guard: only run on the register page

    const usernameEl = document.getElementById('username');
    const emailEl    = document.getElementById('email');
    const passwordEl = document.getElementById('password');
    const confirmEl  = document.getElementById('confirm_password');
    const submitBtn  = document.getElementById('submitBtn');
    const btnText    = submitBtn?.querySelector('.btn-text');
    const btnLoader  = submitBtn?.querySelector('.btn-loader');

    const usernameErr = document.getElementById('username-error');
    const emailErr    = document.getElementById('email-error');
    const passwordErr = document.getElementById('password-error');
    const confirmErr  = document.getElementById('confirm-error');

    const strengthBar   = document.getElementById('strength-bar');
    const strengthLabel = document.getElementById('strength-label');

    // --------------------------------------------------------
    // Initialise shared utilities
    // --------------------------------------------------------
    initPasswordToggles();

    // --------------------------------------------------------
    // Real-time validation on blur (when user leaves a field)
    // --------------------------------------------------------
    usernameEl?.addEventListener('blur', () =>
        validateUsername(usernameEl.value.trim(), usernameEl, usernameErr));

    emailEl?.addEventListener('blur', () =>
        validateEmail(emailEl.value.trim(), emailEl, emailErr));

    passwordEl?.addEventListener('input', () => {
        updateStrengthMeter(passwordEl.value, strengthBar, strengthLabel);
        if (passwordEl.value) validatePassword(passwordEl.value, passwordEl, passwordErr);
        // Re-check confirm if already filled
        if (confirmEl.value)
            validateConfirmPassword(confirmEl.value, passwordEl.value, confirmEl, confirmErr);
    });

    passwordEl?.addEventListener('blur', () =>
        validatePassword(passwordEl.value, passwordEl, passwordErr));

    confirmEl?.addEventListener('input', () => {
        if (confirmEl.value)
            validateConfirmPassword(confirmEl.value, passwordEl.value, confirmEl, confirmErr);
    });

    confirmEl?.addEventListener('blur', () =>
        validateConfirmPassword(confirmEl.value, passwordEl.value, confirmEl, confirmErr));

    // --------------------------------------------------------
    // Pre-submit validation — block invalid forms immediately
    // --------------------------------------------------------
    form.addEventListener('submit', function (e) {
        const u = validateUsername(usernameEl.value.trim(),          usernameEl, usernameErr);
        const em = validateEmail  (emailEl.value.trim(),             emailEl,    emailErr);
        const p  = validatePassword(passwordEl.value,                passwordEl, passwordErr);
        const c  = validateConfirmPassword(confirmEl.value, passwordEl.value, confirmEl, confirmErr);

        if (!u || !em || !p || !c) {
            e.preventDefault(); // Stop form submission
            // Scroll to first error
            document.querySelector('.input-error')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
            return;
        }

        // Show loading state to prevent double-submission
        if (submitBtn) {
            submitBtn.disabled = true;
            if (btnText)   btnText.hidden   = true;
            if (btnLoader) btnLoader.hidden = false;
        }
    });
})();
