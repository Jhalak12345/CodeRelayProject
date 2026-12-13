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
// 5. PUBLIC VERIFICATION PORTAL
// ==========================================

router.get("/dashboard/verify", (req, res) => {
  const prefillId = req.query.id || null;
  res.render("verify", { verifiedData: null, prefillId: prefillId });
});

router.post("/verify-action", async (req, res) => {
  const selectedCertId = req.body.certId;

  try {
    const result = await pool.query(
      "SELECT * FROM certificates WHERE cert_id = $1",
      [selectedCertId],
    );

    if (result.rows.length === 0) {
      return res.render("verify", {
        verifiedData: { notFound: true, id: selectedCertId },
        prefillId: selectedCertId,
      });
    }

    const cert = result.rows[0];
    const branchToVerify = cert.branch;

    const rawData = `${cert.student_name}|${cert.roll_no}|${cert.degree}|${branchToVerify}|${cert.grad_year}|${cert.doc_type}`;
    const recomputedHash = crypto
      .createHash("sha256")
      .update(rawData)
      .digest("hex");

    const block = await pool.query(
      "SELECT data_hash FROM ledger_blocks WHERE cert_id = $1",
      [selectedCertId],
    );
    // Data must match both the stored hash and the ledger
    const isMatch =
      recomputedHash === cert.document_hash &&
      block.rows.some((b) => b.data_hash === recomputedHash);
    const chainStatus = await verifyChainIntegrity();

    const revocationQuery = await pool.query(
      "SELECT * FROM revocations WHERE cert_id = $1",
      [selectedCertId],
    );
    const isRevoked = revocationQuery.rows.length > 0;
    const revocationReason = isRevoked ? revocationQuery.rows[0].reason : null;

    const isTampered = !isMatch;

    // ==========================================
    // NEW: DIGITAL SIGNATURE VERIFICATION
    // ==========================================
    const isSigned = cert.signature !== null && cert.signature !== undefined;

    // CRITICAL: Verify against the RECOMPUTED hash, not the database hash!
    const signatureValid = isSigned
      ? verifyPayload(recomputedHash, cert.signature)
      : false;

    // A certificate is valid if it's untampered, unrevoked, chain is valid, AND (if it has a signature) the signature is valid.
    const isValid =
      !isTampered &&
      !isRevoked &&
      chainStatus.valid &&
      signatureValid;

    res.render("verify", {
      verifiedData: {
        notFound: false,
        id: cert.cert_id,
        studentName: cert.student_name,
        rollNo: cert.roll_no,
        degree: cert.degree,
        branch: branchToVerify,
        gradYear: cert.grad_year,
        docType: cert.doc_type,
        originalHash: cert.document_hash,
        recomputedHash: recomputedHash,
        isMatch: isMatch,
        isTampered: isTampered,
        isRevoked: isRevoked,
        chainValid: chainStatus.valid,
        isSigned: isSigned, // New pass-through
        signatureValid: signatureValid, // New pass-through
        signature: cert.signature, // New pass-through
        isValid: isValid,
        revocationReason: revocationReason,
      },
      prefillId: selectedCertId,
    });
  } catch (err) {
    console.error("Database error during verification:", err);
    res.status(500).send("Error verifying certificate.");
  }
});

module.exports = router;
