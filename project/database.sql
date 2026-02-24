-- ============================================================
-- SECURE USER AUTHENTICATION SYSTEM - DATABASE SCHEMA
-- ============================================================

CREATE DATABASE IF NOT EXISTS secure_auth
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE secure_auth;

-- ============================================================
-- USERS TABLE
-- Stores registered users with hashed passwords
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id          INT          NOT NULL AUTO_INCREMENT,
    username    VARCHAR(50)  NOT NULL,
    email       VARCHAR(150) NOT NULL,
    password    VARCHAR(255) NOT NULL,   -- bcrypt hash (always 60 chars, padded to 255)
    created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_username (username),
    UNIQUE KEY uq_email    (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================
-- LOGIN ATTEMPTS TABLE
-- Brute-force protection: tracks failed logins per identifier
-- ============================================================
CREATE TABLE IF NOT EXISTS login_attempts (
    id          INT          NOT NULL AUTO_INCREMENT,
    identifier  VARCHAR(150) NOT NULL,  -- email or username tried
    ip_address  VARCHAR(45)  NOT NULL,  -- supports IPv6
    attempted_at TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    INDEX idx_identifier (identifier),
    INDEX idx_ip (ip_address),
    INDEX idx_attempted_at (attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================
-- CSRF TOKENS TABLE  (optional — we use session-based below,
-- but this table supports stateless / multi-server setups)
-- ============================================================
CREATE TABLE IF NOT EXISTS csrf_tokens (
    id         INT          NOT NULL AUTO_INCREMENT,
    user_id    INT          DEFAULT NULL,
    token      VARCHAR(64)  NOT NULL,
    expires_at DATETIME     NOT NULL,
    used       TINYINT(1)   NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token (token),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
