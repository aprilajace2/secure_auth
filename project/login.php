<?php
// ============================================================
// login.php — Handles user authentication
// ============================================================

require_once __DIR__ . '/config.php';

configure_session();
session_start();

// Redirect already-authenticated users
if (!empty($_SESSION['user_id'])) {
    redirect('dashboard.php');
}

// Check for "Remember Me" cookie
$remember_token = $_COOKIE['remember_token'] ?? '';
if ($remember_token) {
    $user = validate_remember_token($remember_token);
    if ($user) {
        // Auto-login via remember token
        session_regenerate_id(true);
        $_SESSION['user_id']       = $user['id'];
        $_SESSION['username']      = $user['username'];
        $_SESSION['login_time']    = time();
        $_SESSION['last_activity'] = time();
        $_SESSION['user_agent']    = $_SERVER['HTTP_USER_AGENT'] ?? '';
        $_SESSION['ip_address']    = get_client_ip();
        
        // Rotate CSRF token for the new session
        unset($_SESSION['csrf_token']);
        
        redirect('dashboard.php');
    } else {
        // Invalid token, clear cookie
        setcookie('remember_token', '', time() - 3600, '/');
    }
}

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ----------------------------------------------------------
    // 1. CSRF validation
    // ----------------------------------------------------------
    $submitted_csrf = $_POST['csrf_token'] ?? '';
    if (!validate_csrf_token($submitted_csrf)) {
        $errors[] = 'Invalid request. Please refresh the page and try again.';
    }

    // ----------------------------------------------------------
    // 2. Collect inputs
    // ----------------------------------------------------------
    $identifier = trim(filter_input(INPUT_POST, 'identifier', FILTER_SANITIZE_SPECIAL_CHARS) ?? '');
    $password   = $_POST['password'] ?? '';
    $client_ip  = get_client_ip();

    if (empty($identifier) || empty($password)) {
        $errors[] = 'Username/email and password are required.';
    }

    if (empty($errors)) {
        $pdo = get_pdo();

        // ----------------------------------------------------------
        // 3. BRUTE-FORCE PROTECTION
        //    Count failed attempts for this identifier OR IP in the
        //    last LOCKOUT_WINDOW_SECS seconds.
        //    We check BOTH so an attacker can't rotate identifiers
        //    to bypass the per-identifier limit.
        // ----------------------------------------------------------
        $window_start = date('Y-m-d H:i:s', time() - LOCKOUT_WINDOW_SECS);

        $stmt = $pdo->prepare(
            'SELECT COUNT(*) FROM login_attempts
              WHERE (identifier = :id OR ip_address = :ip)
                AND attempted_at > :window'
        );
        $stmt->execute([':id' => $identifier, ':ip' => $client_ip, ':window' => $window_start]);
        $attempt_count = (int) $stmt->fetchColumn();

        if ($attempt_count >= MAX_LOGIN_ATTEMPTS) {
            $errors[] = 'Too many failed login attempts. Please wait 15 minutes before trying again.';
        }
    }

    if (empty($errors)) {
        $pdo = get_pdo();

        // ----------------------------------------------------------
        // 4. Fetch user — prepared statement prevents SQL injection
        //    We accept both username and email as identifier.
        // ----------------------------------------------------------
        $stmt = $pdo->prepare(
            'SELECT id, username, email, password
               FROM users
              WHERE username = :id OR email = :id
              LIMIT 1'
        );
        $stmt->execute([':id' => $identifier]);
        $user = $stmt->fetch();

        // ----------------------------------------------------------
        // 5. Password verification
        //    password_verify() computes bcrypt on the submitted
        //    plaintext and compares it to the stored hash in
        //    constant time (prevents timing attacks).
        //    We deliberately give a generic "invalid credentials"
        //    message regardless of which part was wrong — this
        //    prevents user-enumeration attacks.
        // ----------------------------------------------------------
        $password_correct = $user && password_verify($password, $user['password']);

        if (!$password_correct) {
            // Record the failed attempt
            $stmt = $pdo->prepare(
                'INSERT INTO login_attempts (identifier, ip_address) VALUES (:id, :ip)'
            );
            $stmt->execute([':id' => $identifier, ':ip' => get_client_ip()]);

            // Add a small delay to slow down brute-force scripts
            sleep(LOCKOUT_DELAY_SECS);

            $errors[] = 'Invalid credentials. Please try again.';
        } else {
            // --------------------------------------------------
            // 6. Successful login — establish a secure session
            //
            // session_regenerate_id(true) creates a NEW session ID
            // and deletes the old one.  Without this, an attacker
            // who obtained the pre-auth session cookie (e.g. via
            // network sniffing) could continue to use it after
            // the victim logs in (Session Fixation attack).
            // --------------------------------------------------
            session_regenerate_id(true);

            $_SESSION['user_id']       = $user['id'];
            $_SESSION['username']      = $user['username'];
            $_SESSION['login_time']    = time();
            $_SESSION['last_activity'] = time();
            $_SESSION['user_agent']    = $_SERVER['HTTP_USER_AGENT'] ?? '';
            $_SESSION['ip_address']    = get_client_ip();

            // Rotate CSRF token for the new session
            unset($_SESSION['csrf_token']);

            // Clear old failed attempts for this identifier
            $stmt = $pdo->prepare('DELETE FROM login_attempts WHERE identifier = :id');
            $stmt->execute([':id' => $identifier]);

            // Handle "Remember Me" checkbox
            $remember_me = isset($_POST['remember_me']);
            if ($remember_me) {
                $token = create_remember_token($user['id']);
                // Set secure cookie for 30 days
                $cookie_options = [
                    'expires' => time() + (REMEMBER_ME_DAYS * 86400),
                    'path' => '/',
                    'secure' => isset($_SERVER['HTTPS']),
                    'httponly' => true,
                    'samesite' => 'Strict'
                ];
                setcookie('remember_token', $token, $cookie_options);
            }

            redirect('dashboard.php');
        }
    }
}

$csrf_token = generate_csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In — SecureAuth</title>
    <link rel="stylesheet" href="auth.css">
</head>
<body>
<div class="auth-container">
    <div class="auth-card">
        <div class="auth-brand">
            <div class="brand-icon">🔒</div>
            <h1>Welcome Back</h1>
            <p class="brand-tagline">Sign in to your account</p>
        </div>

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error">
                <?php foreach ($errors as $err): ?>
                    <div class="error-item">⚠ <?= h($err) ?></div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <form id="loginForm" method="POST" action="login.php" novalidate>
            <input type="hidden" name="csrf_token" value="<?= h($csrf_token) ?>">

            <div class="form-group">
                <label for="identifier">Username or Email</label>
                <input type="text"
                       id="identifier"
                       name="identifier"
                       value="<?= h($_POST['identifier'] ?? '') ?>"
                       placeholder="Enter username or email"
                       autocomplete="username"
                       required>
                <span class="field-error" id="identifier-error"></span>
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <div class="password-wrapper">
                    <input type="password"
                           id="password"
                           name="password"
                           placeholder="Your password"
                           autocomplete="current-password"
                           required>
                    <button type="button" class="toggle-pw" aria-label="Toggle password">👁</button>
                </div>
                <span class="field-error" id="password-error"></span>
            </div>

            <div class="form-group">
                <label class="checkbox-label">
                    <input type="checkbox" name="remember_me" id="remember_me">
                    <span>Remember me for 30 days</span>
                </label>
            </div>

            <button type="submit" class="btn-primary" id="submitBtn">
                <span class="btn-text">Sign In</span>
                <span class="btn-loader" hidden>⏳</span>
            </button>
        </form>

        <p class="auth-switch">Don't have an account? <a href="register.php">Create one</a></p>
    </div>
</div>

<script src="validation.js"></script>
<script src="login.js"></script>
</body>
</html>
