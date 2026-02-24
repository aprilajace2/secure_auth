<?php
// ============================================================
// register.php — Handles new user registration
// ============================================================

require_once __DIR__ . '/config.php';

configure_session();
session_start();

$errors  = [];
$success = false;

// Only process POST requests
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ----------------------------------------------------------
    // 1. CSRF token validation
    //    Prevents Cross-Site Request Forgery: an attacker's page
    //    cannot forge a registration on behalf of the victim
    //    because it cannot know the session-bound CSRF token.
    // ----------------------------------------------------------
    $submitted_csrf = $_POST['csrf_token'] ?? '';
    if (!validate_csrf_token($submitted_csrf)) {
        $errors[] = 'Invalid request. Please refresh the page and try again.';
    }

    // ----------------------------------------------------------
    // 2. Collect & sanitize raw inputs
    //    filter_input strips null bytes and enforces type;
    //    trim removes accidental whitespace.
    //    We do NOT rely solely on client-side validation.
    // ----------------------------------------------------------
    $username = trim(filter_input(INPUT_POST, 'username', FILTER_SANITIZE_SPECIAL_CHARS) ?? '');
    $email    = trim(filter_input(INPUT_POST, 'email',    FILTER_SANITIZE_EMAIL)         ?? '');
    $password =      $_POST['password']         ?? '';  // Do NOT sanitize passwords — hashing handles it
    $confirm  =      $_POST['confirm_password'] ?? '';

    // ----------------------------------------------------------
    // 3. Server-side validation
    // ----------------------------------------------------------
    if (empty($username)) {
        $errors[] = 'Username is required.';
    } elseif (!preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username)) {
        $errors[] = 'Username must be 3–30 characters: letters, numbers, underscores only.';
    }

    if (empty($email)) {
        $errors[] = 'Email is required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    }

    if (strlen($password) < 8) {
        $errors[] = 'Password must be at least 8 characters.';
    } elseif (!preg_match('/[A-Z]/', $password)) {
        $errors[] = 'Password must contain at least one uppercase letter.';
    } elseif (!preg_match('/[0-9]/', $password)) {
        $errors[] = 'Password must contain at least one number.';
    } elseif (!preg_match('/[^a-zA-Z0-9]/', $password)) {
        $errors[] = 'Password must contain at least one special character.';
    }

    if ($password !== $confirm) {
        $errors[] = 'Passwords do not match.';
    }

    // ----------------------------------------------------------
    // 4. If no validation errors, attempt to register
    // ----------------------------------------------------------
    if (empty($errors)) {
        $pdo = get_pdo();

        // Check uniqueness — prepared statement prevents SQL injection
        $stmt = $pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
        $stmt->execute([':u' => $username, ':e' => $email]);
        if ($stmt->fetch()) {
            $errors[] = 'Username or email is already taken.';
        } else {
            // --------------------------------------------------
            // PASSWORD HASHING with bcrypt (PASSWORD_BCRYPT)
            // 
            // bcrypt is a deliberately slow adaptive hash:
            // - It incorporates a random 22-char salt automatically
            // - The 'cost' factor (default 10) makes each hash
            //   take ~100ms — fast enough for legit users but
            //   billions of times harder for attackers to brute-force
            // - Even if the DB is stolen, plain-text passwords
            //   cannot be recovered (one-way function)
            // - password_verify() safely compares at login time
            // --------------------------------------------------
            $hashed_password = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);

            // INSERT via prepared statement — :username, :email, :password
            // are bound as data parameters, NEVER interpolated into SQL.
            // Even if $username were "'; DROP TABLE users;--", it would
            // be stored as a literal string, not executed as SQL.
            try {
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, email, password) VALUES (:u, :e, :p)'
                );
                $result = $stmt->execute([
                    ':u' => $username,
                    ':e' => $email,
                    ':p' => $hashed_password,
                ]);
                
                // Debug: Log the result
                error_log("INSERT result: " . ($result ? 'success' : 'failed'));
                error_log("Rows affected: " . $stmt->rowCount());
                
                if ($result && $stmt->rowCount() > 0) {
                    $success = true;
                    // Rotate CSRF token after successful use
                    unset($_SESSION['csrf_token']);
                } else {
                    $errors[] = 'Registration failed. Please try again.';
                    error_log("Registration failed - no rows inserted for user: " . $username);
                }
            } catch (PDOException $e) {
                error_log("Database error during registration: " . $e->getMessage());
                $errors[] = 'Registration failed due to a database error. Please try again.';
            }
        }
    }
}

// Generate (or reuse) CSRF token for the form
$csrf_token = generate_csrf_token();

// Encode errors as JSON for the front-end to display
$errors_json = json_encode($errors);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Create Account — SecureAuth</title>
    <link rel="stylesheet" href="auth.css">
</head>
<body>
<div class="auth-container">
    <div class="auth-card">
        <div class="auth-brand">
            <div class="brand-icon">🔐</div>
            <h1>Create Account</h1>
            <p class="brand-tagline">Join SecureAuth today</p>
        </div>

        <?php if ($success): ?>
            <div class="alert alert-success">
                <span class="alert-icon">✓</span>
                Account created successfully! <a href="login.php">Sign in now →</a>
            </div>
        <?php else: ?>

        <!-- Server-side errors rendered safely with h() / htmlspecialchars -->
        <?php if (!empty($errors)): ?>
            <div class="alert alert-error" id="server-errors">
                <?php foreach ($errors as $err): ?>
                    <div class="error-item">⚠ <?= h($err) ?></div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>

        <form id="registerForm" method="POST" action="register.php" novalidate>
            <!-- CSRF hidden field — must match session value -->
            <input type="hidden" name="csrf_token" value="<?= h($csrf_token) ?>">

            <div class="form-group">
                <label for="username">Username</label>
                <input type="text"
                       id="username"
                       name="username"
                       value="<?= h($_POST['username'] ?? '') ?>"
                       placeholder="e.g. john_doe"
                       autocomplete="username"
                       maxlength="30"
                       required>
                <span class="field-hint">3–30 chars, letters/numbers/underscores</span>
                <span class="field-error" id="username-error"></span>
            </div>

            <div class="form-group">
                <label for="email">Email Address</label>
                <input type="email"
                       id="email"
                       name="email"
                       value="<?= h($_POST['email'] ?? '') ?>"
                       placeholder="you@example.com"
                       autocomplete="email"
                       required>
                <span class="field-error" id="email-error"></span>
            </div>

            <div class="form-group">
                <label for="password">Password</label>
                <div class="password-wrapper">
                    <input type="password"
                           id="password"
                           name="password"
                           placeholder="Min 8 chars, uppercase, number, symbol"
                           autocomplete="new-password"
                           required>
                    <button type="button" class="toggle-pw" aria-label="Toggle password visibility">👁</button>
                </div>
                <div class="strength-meter" id="strength-meter">
                    <div class="strength-bar" id="strength-bar"></div>
                </div>
                <span class="field-hint" id="strength-label"></span>
                <span class="field-error" id="password-error"></span>
            </div>

            <div class="form-group">
                <label for="confirm_password">Confirm Password</label>
                <div class="password-wrapper">
                    <input type="password"
                           id="confirm_password"
                           name="confirm_password"
                           placeholder="Repeat your password"
                           autocomplete="new-password"
                           required>
                    <button type="button" class="toggle-pw" aria-label="Toggle confirm password">👁</button>
                </div>
                <span class="field-error" id="confirm-error"></span>
            </div>

            <button type="submit" class="btn-primary" id="submitBtn">
                <span class="btn-text">Create Account</span>
                <span class="btn-loader" hidden>⏳</span>
            </button>
        </form>

<p class="auth-switch">Already have an account? <a href="login.php">Sign in</a></p>
        <?php endif; ?>
    </div>
</div>

<script src="validation.js"></script>
<script src="register.js"></script>
</body>
</html>
