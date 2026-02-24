<?php
// ============================================================
// logout.php — Securely destroys the session
// ============================================================

require_once __DIR__ . '/config.php';

configure_session();
session_start();

// Validate CSRF even for logout to prevent forced logout attacks
// (a malicious page embedding <img src="logout.php"> would trigger
// a GET-based logout; POST + CSRF prevents this)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submitted_csrf = $_POST['csrf_token'] ?? '';
    if (validate_csrf_token($submitted_csrf)) {
        // 1. Clear all session variables
        $_SESSION = [];

        // 2. Delete the session cookie from the browser
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                time() - 42000,   // Expire in the past
                $params['path'],
                $params['domain'],
                $params['secure'],
                $params['httponly']
            );
        }

        // 3. Destroy the session data on the server
        session_destroy();

        // 4. Clear the "Remember Me" cookie if it exists
        if (isset($_COOKIE['remember_token'])) {
            // Delete token from database
            $token = $_COOKIE['remember_token'];
            delete_remember_token($token);
            
            // Clear cookie from browser
            setcookie('remember_token', '', time() - 3600, '/');
        }
    }
}

redirect('login.php');
