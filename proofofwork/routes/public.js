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
// 2. PUBLIC & LANDING ROUTES
// ==========================================
router.get("/", (req, res) => {
  res.render("index");
});

module.exports = router;
