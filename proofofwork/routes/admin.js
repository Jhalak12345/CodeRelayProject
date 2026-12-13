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
const { escapeHtml } = require("../lib/security");
const ROOT = path.join(__dirname, "..");
const router = express.Router();

// ==========================================
// 3. SECURE ADMINISTRATION LOGIN
// ==========================================
router.get("/administration_login", (req, res) => {
  const showError = req.query.error === "true";
  res.render("administration_login", { error: showError });
});

router.post("/administration_login", async (req, res) => {
  const { password } = req.body;

  try {
    const query = "SELECT * FROM users WHERE role = $1";
    const result = await pool.query(query, ["admin"]);

    if (result.rows.length === 0) {
      return res.redirect("/administration_login?error=true");
    }

    const admin = result.rows[0];
    const match = await bcrypt.compare(password, admin.password_hash);

    if (!match) {
      return res.redirect("/administration_login?error=true");
    }

    // Secure Login Success!
    req.session.regenerate((err) => {
      if (err) return res.status(500).send("Server error.");
      req.session.user = {
        id: admin.id,
        loginId: admin.login_id,
        role: admin.role,
      };

      req.session.save((err) => {
        if (err) return res.status(500).send("Server error.");
        res.redirect("/dashboard");
      });
    });
  } catch (err) {
    console.error("Database error during admin login:", err);
    res.redirect("/administration_login?error=true");
  }
});

// ==========================================
// 4. PROTECTED ADMIN DASHBOARD ROUTES
// ==========================================
router.get("/dashboard", requireRole("admin"), (req, res) => {
  res.render("overview", { activePage: "overview" });
});

router.get("/dashboard/issue", requireRole("admin"), (req, res) => {
  res.render("issue", { activePage: "issue", credentialData: null });
});

router.post(
  ["/generate-hash", "/dashboard/issue"],
  requireRole("admin"),
  async (req, res) => {
    const { studentName, rollNo, gradYear, degree, branch, docType } = req.body;

    const rawData = `${studentName}|${rollNo}|${degree}|${branch}|${gradYear}|${docType}`;
    const documentHash = crypto
      .createHash("sha256")
      .update(rawData)
      .digest("hex");

    // NEW: Sign the document hash with the institution's private key
    const signature = signPayload(documentHash);

    const randomHex = crypto.randomBytes(6).toString("hex").toUpperCase();
    const certificateID = `CERT-${randomHex}`;

    try {
      // NEW: Added 'signature' to the INSERT columns and values
      await pool.query(
        `INSERT INTO certificates (cert_id, student_name, roll_no, degree, branch, grad_year, document_hash, doc_type, signature) 
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          certificateID,
          studentName,
          rollNo,
          degree,
          branch,
          gradYear,
          documentHash,
          docType,
          signature,
        ],
      );

      await addBlockToLedger(certificateID, documentHash);

      // UPDATED: Dynamically generate the verification URL based on the environment variable
      const baseUrl = process.env.APP_BASE_URL || 'http://localhost:3000';
      const verificationUrl = `${baseUrl}/dashboard/verify?id=${certificateID}`;
      const qrCodeImage = await QRCode.toDataURL(verificationUrl);

      res.render("issue", {
        activePage: "issue",
        credentialData: {
          id: certificateID,
          studentName: studentName,
          rollNo: rollNo,
          degree: degree,
          branch: branch,
          gradYear: gradYear,
          docType: docType,
          hash: documentHash,
          signature: signature, // Passed to the view
          qrCode: qrCodeImage,
        },
      });
    } catch (err) {
      console.error("Database error during certificate issuance:", err);
      res.status(500).send("Error saving certificate to the database.");
    }
  },
);

// ============================================
// CSV BULK UPLOAD ROUTE
// ============================================
router.post(
  "/dashboard/issue/bulk",
  requireRole("admin"),
  upload.single("csvFile"),
  (req, res) => {
    if (!req.file) return res.status(400).send("No file uploaded.");

    const rows = [];

    fs.createReadStream(req.file.path)
      .pipe(
        csv({
          mapHeaders: ({ header }) => header.trim().replace(/^\uFEFF/, ""),
        }),
      )
      .on("data", (row) => {
        rows.push(row);
      })
      .on("end", async () => {
        const issued = [];
        const failed = [];

        for (const row of rows) {
          const { studentName, rollNo, degree, branch, gradYear, docType } =
            row;

          if (
            !studentName ||
            !rollNo ||
            !degree ||
            !branch ||
            !gradYear ||
            !docType
          ) {
            failed.push({
              rollNo: rollNo || "(unknown)",
              reason: "Missing required column(s)",
            });
            continue;
          }

          try {
            const rawData = `${studentName}|${rollNo}|${degree}|${branch}|${gradYear}|${docType}`;
            const documentHash = crypto
              .createHash("sha256")
              .update(rawData)
              .digest("hex");

            // NEW: Sign the document hash during bulk uploads too
            const signature = signPayload(documentHash);

            const randomHex = crypto
              .randomBytes(6)
              .toString("hex")
              .toUpperCase();
            const certificateID = `CERT-${randomHex}`;

            // NEW: Added 'signature' to the INSERT columns and values
            await pool.query(
              `INSERT INTO certificates (cert_id, student_name, roll_no, degree, branch, grad_year, document_hash, doc_type, signature)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
              [
                certificateID,
                studentName,
                rollNo,
                degree,
                branch,
                gradYear,
                documentHash,
                docType,
                signature,
              ],
            );

            await addBlockToLedger(certificateID, documentHash);
            issued.push({ studentName, rollNo, certificateID });
          } catch (err) {
            console.error("Bulk issue error for row:", row, err);
            failed.push({
              rollNo,
              reason: "Database error while saving this row",
            });
          }
        }

        fs.unlink(req.file.path, (err) => {
          if (err) console.error("Failed to delete temp CSV upload:", err);
        });

        const issuedRows = issued
          .map(
            (i) =>
              `<tr><td>${escapeHtml(i.studentName)}</td><td>${escapeHtml(i.rollNo)}</td><td>${escapeHtml(i.certificateID)}</td></tr>`,
          )
          .join("");
        const failedRows = failed
          .map((f) => `<tr><td>${escapeHtml(f.rollNo)}</td><td>${escapeHtml(f.reason)}</td></tr>`)
          .join("");

        res.send(`
          <html>
            <head>
              <title>Bulk Issue Results</title>
              <link rel="stylesheet" href="/css/pages/issue.css">
            </head>
            <body style="padding: 2rem;">
              <h1>Bulk Upload Complete</h1>
              <p>${issued.length} certificate(s) issued successfully. ${failed.length} row(s) failed.</p>
              ${issued.length ? `<h2>Issued</h2><table border="1" cellpadding="8"><tr><th>Student</th><th>Roll No</th><th>Cert ID</th></tr>${issuedRows}</table>` : ""}
              ${failed.length ? `<h2>Failed</h2><table border="1" cellpadding="8"><tr><th>Roll No</th><th>Reason</th></tr>${failedRows}</table>` : ""}
              <p style="margin-top: 1.5rem;"><a href="/dashboard/issue">&larr; Back to Issue & Verify</a></p>
            </body>
          </html>
        `);
      })
      .on("error", (err) => {
        console.error("CSV parsing error:", err);
        fs.unlink(req.file.path, (cleanupErr) => {
          if (cleanupErr)
            console.error("Failed to delete temp file on error:", cleanupErr);
        });
        res.status(500).send("Error parsing CSV file.");
      });
  },
);

// ADMIN LEDGER DASHBOARD ROUTE
router.get("/dashboard/ledger", requireRole("admin"), async (req, res) => {
  const { rows: blocks } = await pool.query(
    "SELECT * FROM ledger_blocks ORDER BY block_index ASC",
  );
  const chainStatus = await verifyChainIntegrity();
  const mappedBlocks = blocks.map((block) => ({
    ...block,
    credential_id: block.cert_id,
  }));
  res.render("ledger", {
    activePage: "ledger",
    blocks: mappedBlocks,
    chainStatus,
  });
});

module.exports = router;
