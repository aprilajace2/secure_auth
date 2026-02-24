# SecureAuth — Complete Secure Authentication System

A production-ready user registration and login system using
**PHP + MySQL + PDO**, with a Python security audit tool.

---

## File Structure

```
/project
├── .htaccess            ← Apache security headers & access rules
├── config.php           ← DB connection (PDO) + session config
├── register.php         ← Registration form + handler
├── login.php            ← Login form + handler
├── logout.php           ← Secure session destruction
├── dashboard.php        ← Protected page (requires login)
├── database.sql         ← Schema: users + login_attempts
├── security_logger.py   ← Python audit tool (optional)
├── css/
│   ├── auth.css         ← Styles for login/register
│   └── dashboard.css    ← Styles for dashboard
└── js/
    ├── validation.js    ← Shared validators + helpers
    ├── register.js      ← Registration form behaviour
    └── login.js         ← Login form behaviour
```

---

## Local Deployment with XAMPP

### 1. Install XAMPP
Download from https://www.apachefriends.org and install.

### 2. Start services
Open the XAMPP Control Panel and start:
- **Apache**
- **MySQL**

### 3. Copy project files
```
C:\xampp\htdocs\project\   (Windows)
/Applications/XAMPP/htdocs/project/   (macOS)
```

### 4. Create the database
1. Open http://localhost/phpmyadmin
2. Click **SQL** tab
3. Paste the contents of `database.sql` and click **Go**

### 5. Configure credentials
Edit `config.php`:
```php
define('DB_USER', 'root');
define('DB_PASS', '');        // XAMPP default is blank
define('DB_NAME', 'secure_auth');
```

### 6. Open in browser
```
http://localhost/project/register.php   ← Create an account
http://localhost/project/login.php      ← Sign in
http://localhost/project/dashboard.php  ← Protected page
```

---

## Security Features Explained

### 🔑 Password Hashing (bcrypt)
```php
$hash = password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 12]);
```
- **bcrypt** is a one-way adaptive hash — it can never be reversed
- A unique random **salt** is embedded in every hash automatically
- The **cost factor (12)** makes each hash take ~250ms on modern hardware.
  For legitimate users this is imperceptible; for attackers trying billions
  of combinations it's crippling.
- At login: `password_verify($submitted, $storedHash)` compares in
  **constant time**, preventing timing-based oracles.

### 🛡 SQL Injection Prevention (PDO prepared statements)
```php
// ✅ SAFE — parameter is bound separately, never concatenated
$stmt = $pdo->prepare('SELECT * FROM users WHERE email = :e');
$stmt->execute([':e' => $email]);

// ❌ NEVER do this
$result = $pdo->query("SELECT * FROM users WHERE email = '$email'");
```
PDO with `ATTR_EMULATE_PREPARES = false` sends the query skeleton
and user data to the database as **separate packets**.  The DB engine
treats the parameter as pure data — it cannot be interpreted as SQL.

### 🍪 Session Security
| Setting | Value | Reason |
|---|---|---|
| `session.use_strict_mode` | 1 | Rejects attacker-supplied session IDs |
| `session.use_only_cookies` | 1 | No session ID in URLs |
| `session.cookie_httponly` | 1 | JavaScript cannot read the cookie |
| `session.cookie_samesite` | Strict | Prevents CSRF via cookie |
| `session_regenerate_id(true)` | on login | Defeats Session Fixation |

**Idle timeout**: `last_activity` is updated on each request;
if > 30 minutes have passed the session is destroyed.

**IP + User-Agent fingerprint**: if either changes mid-session,
the session is destroyed (guards against cookie theft).

### 🔒 CSRF Protection
Every form includes a hidden token:
```php
<input type="hidden" name="csrf_token" value="<?= h(generate_csrf_token()) ?>">
```
The token is a 64-char random hex string stored in the session.
On POST, `hash_equals($stored, $submitted)` validates it in constant
time.  A forged request from another origin cannot know the token.

### 🐌 Brute-Force Protection
- **Per-identifier + per-IP** attempt counting in the `login_attempts` table
- After **5 failures** within 15 minutes → locked out with a clear message
- **`sleep(2)`** on every failure — makes scripted attacks ~2 seconds/guess
- Cleared automatically on successful login

### 🚫 XSS Prevention
```php
function h(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
// Every echo of user data goes through h()
echo h($user['username']);
```
`htmlspecialchars` converts `<script>` → `&lt;script&gt;` so injected
markup is rendered as visible text, not executed.

---

## Python Security Audit Tool

Requires MySQL connector:
```bash
pip install mysql-connector-python
```

Run a report:
```bash
python3 security_logger.py --host 127.0.0.1 --db secure_auth \
    --user root --password '' --report
```

Output as JSON (for SIEM / monitoring systems):
```bash
python3 security_logger.py ... --json
```

Purge old records (cron job):
```bash
python3 security_logger.py ... --purge
```

---

## Production Hardening Checklist

- [ ] Change DB credentials (not root/blank)
- [ ] Store credentials in environment variables, not `config.php`
- [ ] Enable HTTPS and uncomment the redirect in `.htaccess`
- [ ] Set `session.cookie_secure = 1` (auto-enabled over HTTPS in `config.php`)
- [ ] Move `config.php` above the web root
- [ ] Set `display_errors = Off` in `php.ini`
- [ ] Set `log_errors = On` and configure an error log path
- [ ] Review and tighten the Content-Security-Policy header
- [ ] Run the Python security logger as a daily cron job
