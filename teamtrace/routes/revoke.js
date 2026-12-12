const express = require("express");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const path = require("path");
const PDFDocument = require("pdfkit");
const QRCode = require("qrcode"); // Added QR Code Engine
const multer = require("multer");
const csv = require("csv-parser");
const fs = require("fs");
const { signPayload, verifyPayload, getPublicKeyPem } = require("../signing"); // Cryptographic Module
const inviteFor = require("../inviteCode");
const upload = multer({ dest: "uploads/" });
const pool = require("../lib/db");
const requireRole = require("../lib/auth");
const { addBlockToLedger, verifyChainIntegrity } = require("../lib/ledger");
const ROOT = path.join(__dirname, "..");
const router = express.Router();

// ==========================================
// 6. ADMIN REVOCATION REGISTRY
// ==========================================

router.get("/dashboard/revoke", requireRole("admin"), async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT c.*, r.reason as revocation_reason, r.revoked_at as revoked_date 
       FROM certificates c 
       JOIN revocations r ON c.cert_id = r.cert_id 
       ORDER BY r.revoked_at DESC`,
    );
    res.render("revoke", { activePage: "revoke", revokedList: result.rows });
  } catch (err) {
    console.error("Error loading registry:", err);
    res.status(500).send("Error loading registry.");
  }
});

router.post("/revoke-action", requireRole("admin"), async (req, res) => {
  const { certId, reason } = req.body;
  try {
    await pool.query(
      "INSERT INTO revocations (cert_id, reason) VALUES ($1, $2)",
      [certId, reason || "Academic misconduct discovered"],
    );
    res.redirect("/dashboard/revoke");
  } catch (err) {
    if (err.code === "23505") {
      return res.status(400).send("This certificate has already been revoked.");
    }
    console.error("Error revoking certificate:", err);
    res.status(500).send("Error revoking certificate.");
  }
});

module.exports = router;
