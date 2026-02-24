/**
 * js/validation.js — Shared client-side validation helpers
 *
 * PURPOSE: Provide immediate, helpful feedback to users BEFORE
 * a form is submitted.  This does NOT replace server-side
 * validation — the server always re-validates everything.
 */

'use strict';

// ============================================================
// Field helpers
// ============================================================

/**
 * Mark a field as valid: green border, clear error span.
 */
function setValid(input, errorEl) {
    input.classList.remove('input-error');
    input.classList.add('input-valid');
    if (errorEl) errorEl.textContent = '';
}

/**
 * Mark a field as invalid: red border, show error message.
 * Returns false so callers can do: return setInvalid(...)
 */
function setInvalid(input, errorEl, message) {
    input.classList.remove('input-valid');
    input.classList.add('input-error');
    if (errorEl) errorEl.textContent = message;
    return false;
}

/**
 * Reset a field to neutral state.
 */
function setNeutral(input, errorEl) {
    input.classList.remove('input-error', 'input-valid');
    if (errorEl) errorEl.textContent = '';
}

// ============================================================
// Password strength scorer
// ============================================================

/**
 * Returns 0–4 score based on length and character diversity.
 * Used to drive the strength meter UI.
 */
function scorePassword(pw) {
    let score = 0;
    if (pw.length >= 8)  score++;
    if (pw.length >= 12) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
    if (/[0-9]/.test(pw)) score++;
    if (/[^a-zA-Z0-9]/.test(pw)) score++;
    return Math.min(score, 4);
}

const STRENGTH_LABELS  = ['', 'Weak', 'Fair', 'Good', 'Strong'];
const STRENGTH_COLORS  = ['', '#e05c5c', '#e09c3c', '#c9a84c', '#4cae8a'];

/**
 * Update the visual strength meter and label.
 */
function updateStrengthMeter(password, barEl, labelEl) {
    const score = password.length ? scorePassword(password) : 0;
    barEl.style.width     = score ? `${score * 25}%` : '0';
    barEl.style.background = STRENGTH_COLORS[score] || '';
    if (labelEl) {
        labelEl.textContent = score ? `Password strength: ${STRENGTH_LABELS[score]}` : '';
        labelEl.style.color = STRENGTH_COLORS[score] || '';
    }
}

// ============================================================
// Toggle password visibility
// ============================================================

/**
 * Attach click handlers to all .toggle-pw buttons.
 * Each button toggles the sibling <input type="password">.
 */
function initPasswordToggles() {
    document.querySelectorAll('.toggle-pw').forEach(btn => {
        btn.addEventListener('click', () => {
            const input = btn.previousElementSibling;
            if (!input) return;
            const isHidden = input.type === 'password';
            input.type = isHidden ? 'text' : 'password';
            btn.textContent = isHidden ? '🙈' : '👁';
            btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
        });
    });
}

// ============================================================
// Validators
// ============================================================

function validateUsername(value, inputEl, errorEl) {
    if (!value)
        return setInvalid(inputEl, errorEl, 'Username is required.');
    if (!/^[a-zA-Z0-9_]{3,30}$/.test(value))
        return setInvalid(inputEl, errorEl, '3–30 chars: letters, numbers, underscores only.');
    setValid(inputEl, errorEl);
    return true;
}

function validateEmail(value, inputEl, errorEl) {
    if (!value)
        return setInvalid(inputEl, errorEl, 'Email is required.');
    // RFC-5322 simplified regex
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value))
        return setInvalid(inputEl, errorEl, 'Please enter a valid email address.');
    setValid(inputEl, errorEl);
    return true;
}

function validatePassword(value, inputEl, errorEl) {
    if (!value)
        return setInvalid(inputEl, errorEl, 'Password is required.');
    if (value.length < 8)
        return setInvalid(inputEl, errorEl, 'At least 8 characters required.');
    if (!/[A-Z]/.test(value))
        return setInvalid(inputEl, errorEl, 'Include at least one uppercase letter.');
    if (!/[0-9]/.test(value))
        return setInvalid(inputEl, errorEl, 'Include at least one number.');
    if (!/[^a-zA-Z0-9]/.test(value))
        return setInvalid(inputEl, errorEl, 'Include at least one special character (!@#$…).');
    setValid(inputEl, errorEl);
    return true;
}

function validateConfirmPassword(value, original, inputEl, errorEl) {
    if (!value)
        return setInvalid(inputEl, errorEl, 'Please confirm your password.');
    if (value !== original)
        return setInvalid(inputEl, errorEl, 'Passwords do not match.');
    setValid(inputEl, errorEl);
    return true;
}

function validateIdentifier(value, inputEl, errorEl) {
    if (!value)
        return setInvalid(inputEl, errorEl, 'Username or email is required.');
    setValid(inputEl, errorEl);
    return true;
}
