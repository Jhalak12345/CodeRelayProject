require("dotenv").config();
const bcrypt = require("bcrypt");

// Idempotent: safe to run repeatedly, and safe on a database created by an
// older version of this app (missing columns are added, never assumed).
async function setupDatabase(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      login_id VARCHAR(100) UNIQUE NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      role VARCHAR(20) NOT NULL,
      full_name VARCHAR(100)
    );
    CREATE TABLE IF NOT EXISTS certificates (
      cert_id VARCHAR(50) PRIMARY KEY,
      student_name VARCHAR(100) NOT NULL,
      roll_no VARCHAR(50) NOT NULL,
      degree VARCHAR(50) NOT NULL,
      branch VARCHAR(100) NOT NULL,
      grad_year VARCHAR(10) NOT NULL,
      document_hash VARCHAR(255) NOT NULL,
      status VARCHAR(20) DEFAULT 'valid',
      revocation_reason TEXT,
      revoked_date DATE,
      issue_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      doc_type VARCHAR(50),
      signature TEXT
    );
    CREATE TABLE IF NOT EXISTS ledger_blocks (
      block_index SERIAL PRIMARY KEY,
      cert_id VARCHAR(50) REFERENCES certificates(cert_id) ON DELETE CASCADE,
      data_hash VARCHAR(255) NOT NULL,
      previous_block_hash VARCHAR(255) NOT NULL,
      block_hash VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS revocations (
      cert_id VARCHAR(50) PRIMARY KEY REFERENCES certificates(cert_id) ON DELETE CASCADE,
      reason TEXT,
      revoked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS claims (
      id SERIAL PRIMARY KEY,
      owner VARCHAR(100) NOT NULL,
      title VARCHAR(100) NOT NULL,
      work TEXT NOT NULL,
      links JSONB NOT NULL,
      approvals JSONB NOT NULL,
      signature TEXT,
      revoked BOOLEAN DEFAULT FALSE,
      skills JSONB NOT NULL DEFAULT '[]',
      repo VARCHAR(200),
      evidence_check JSONB,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS anchors (
      id SERIAL PRIMARY KEY,
      kind VARCHAR(50) NOT NULL,
      ref VARCHAR(200) NOT NULL,
      hash VARCHAR(255) NOT NULL,
      tx_hash VARCHAR(255),
      chain VARCHAR(50),
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);
  // Migrations for databases created by older versions (this was the
  // /register bug: users existed without full_name, so registration 500'd).
  await pool.query(`
    ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(100);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS public_key TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS private_key_enc TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS github_username VARCHAR(100);
    ALTER TABLE certificates ADD COLUMN IF NOT EXISTS doc_type VARCHAR(50);
    ALTER TABLE certificates ADD COLUMN IF NOT EXISTS signature TEXT;
    ALTER TABLE claims ADD COLUMN IF NOT EXISTS skills JSONB NOT NULL DEFAULT '[]';
    ALTER TABLE claims ADD COLUMN IF NOT EXISTS repo VARCHAR(200);
    ALTER TABLE claims ADD COLUMN IF NOT EXISTS evidence_check JSONB;
    ALTER TABLE claims ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
  `);
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (!adminPassword) throw new Error("ADMIN_PASSWORD is not set in .env");
  const hashed = await bcrypt.hash(adminPassword, 10);
  await pool.query(
    `INSERT INTO users (login_id, password_hash, role, full_name) VALUES ($1,$2,$3,$4)
     ON CONFLICT (login_id) DO NOTHING`,
    ["admin", hashed, "admin", "Administrator"],
  );
}

if (require.main === module) {
  const pool = require("./lib/db");
  setupDatabase(pool)
    .then(() => { console.log("✅ Database setup complete."); process.exit(0); })
    .catch((err) => { console.error("❌ Setup failed:", err.message); process.exit(1); });
}
module.exports = { setupDatabase };
