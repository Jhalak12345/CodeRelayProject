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
const { generateUserKeys } = require("../lib/keys");
const upload = multer({ dest: "uploads/" });
const pool = require("../lib/db");
const requireRole = require("../lib/auth");
const { addBlockToLedger, verifyChainIntegrity } = require("../lib/ledger");
const ROOT = path.join(__dirname, "..");
const router = express.Router();

// ==========================================
// 7. REGISTRATION & STUDENT PORTAL
// ==========================================

router.get("/register", (req, res) => {
  res.render("register");
});

router.post("/register", async (req, res) => {
  const fullName = String(req.body.fullName || "").trim().slice(0, 100);
  const rollNumber = String(req.body.rollNumber || "").trim().slice(0, 100);
  const password = String(req.body.password || "");
  const confirmPassword = String(req.body.confirmPassword || "");
  const inviteCode = String(req.body.inviteCode || "").trim();
  const githubUsername = String(req.body.githubUsername || "").trim().slice(0, 100) || null;
  if (!fullName || !rollNumber || !password)
    return res.status(400).json({ success: false, message: "Fill in name, roll number and password." });
  if (password.length < 8)
    return res.status(400).json({ success: false, message: "Password must be at least 8 characters." });
  if (inviteCode !== inviteFor(rollNumber))
    return res.status(403).json({ success: false, message: "Invalid invite code." });
  if (password !== confirmPassword)
    return res.status(400).json({ success: false, message: "Passwords do not match!" });
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const keys = generateUserKeys();
    await pool.query(
      `INSERT INTO users (login_id, password_hash, role, full_name, public_key, private_key_enc, github_username)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [rollNumber, hashedPassword, "student", fullName, keys.publicKeyPem, keys.privateKeyEnc, githubUsername],
    );
    res.status(200).json({ success: true, redirectUrl: "/login" });
  } catch (err) {
    if (err.code === "23505")
      return res.status(400).json({ success: false, message: "This Roll Number is already registered!" });
    console.error("Registration error:", err);
    res.status(500).json({ success: false, message: "Server error during registration. Please try again." });
  }
});

router.get("/login", (req, res) => {
  res.render("login", { activePage: "login", error: null });
});

router.post("/login", async (req, res) => {
  const { loginId, password } = req.body;

  try {
    const query = "SELECT * FROM users WHERE login_id = $1 AND role = $2";
    const result = await pool.query(query, [loginId, "student"]);

    if (result.rows.length === 0) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid Student ID or password." });
    }

    const user = result.rows[0];
    const match = await bcrypt.compare(password, user.password_hash);

    if (!match) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid Student ID or password." });
    }

    req.session.regenerate((err) => {
      if (err)
        return res
          .status(500)
          .json({ success: false, message: "Server error." });

      req.session.user = {
        id: user.id,
        loginId: user.login_id,
        role: user.role,
      };

      req.session.save((err) => {
        if (err)
          return res
            .status(500)
            .json({ success: false, message: "Server error." });
        res.status(200).json({ success: true, redirectUrl: "/student-portal" });
      });
    });
  } catch (err) {
    console.error("Database error during student login:", err);
    res.status(500).json({ success: false, message: "Internal Server Error" });
  }
});

router.get("/student-portal", requireRole("student"), async (req, res) => {
  const currentRollNo = req.session.user.loginId;

  try {
    const userResult = await pool.query(
      "SELECT full_name FROM users WHERE login_id = $1",
      [currentRollNo],
    );
    const fullName =
      userResult.rows.length > 0 ? userResult.rows[0].full_name : currentRollNo;

    const latestCert = await pool.query(
      "SELECT * FROM certificates WHERE roll_no = $1 AND doc_type != 'Semester Marksheet' ORDER BY issue_date DESC LIMIT 1",
      [currentRollNo],
    );

    const latestMarksheet = await pool.query(
      "SELECT * FROM certificates WHERE roll_no = $1 AND doc_type = 'Semester Marksheet' ORDER BY issue_date DESC LIMIT 1",
      [currentRollNo],
    );

    const displayCertificates = [];
    if (latestCert.rows.length > 0)
      displayCertificates.push(latestCert.rows[0]);
    if (latestMarksheet.rows.length > 0)
      displayCertificates.push(latestMarksheet.rows[0]);

    for (let i = 0; i < displayCertificates.length; i++) {
      const cert = displayCertificates[i];
      
      // UPDATED: Dynamically generate the verification URL based on the environment variable
      const baseUrl = process.env.APP_BASE_URL || 'http://localhost:3000';
      const verificationUrl = `${baseUrl}/dashboard/verify?id=${cert.cert_id}`;
      cert.qrCode = await QRCode.toDataURL(verificationUrl);
    }

    const studentData = {
      name: fullName,
      rollNo: currentRollNo,
      branch: "",
      gradYear: "",
    };

    res.render("student-portal", {
      student: studentData,
      certificates: displayCertificates,
    });
  } catch (err) {
    console.error("Database error loading portal:", err);
    res.status(500).send("Error loading your dashboard.");
  }
});

router.get("/download/:cert_id", requireRole("student"), async (req, res) => {
  const certId = req.params.cert_id;
  const currentRollNo = req.session.user.loginId;

  try {
    const certQuery = await pool.query(
      "SELECT * FROM certificates WHERE cert_id = $1 AND roll_no = $2",
      [certId, currentRollNo],
    );

    if (certQuery.rows.length === 0) {
      return res.status(403).send("Unauthorized Access or Document Not Found");
    }

    const cert = certQuery.rows[0];

    const doc = new PDFDocument({ layout: "landscape", size: "A4" });

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename=${cert.cert_id}.pdf`,
    );
    doc.pipe(res);

    doc.rect(20, 20, doc.page.width - 40, doc.page.height - 40).stroke();
    doc.moveDown(1.5);

    doc
      .fontSize(32)
      .text("National Institute of Technology", { align: "center" });
    doc.moveDown(0.5);

    const docTitle = cert.doc_type ? `${cert.doc_type}` : "Official Degree";
    doc.fontSize(20).fillColor("#2563eb").text(docTitle, { align: "center" });
    doc.fillColor("black");
    doc.moveDown(1.5);

    if (cert.doc_type === "Semester Marksheet") {
      doc.fontSize(11);
      const startY = doc.y;

      doc.text(`Student Name: ${cert.student_name}`, 50, startY);
      doc.text(`Branch: ${cert.branch}`, 50, startY + 18);
      doc.text(`Degree: ${cert.degree}`, 50, startY + 36);

      doc.text(`Roll Number: ${cert.roll_no}`, 50, startY, {
        align: "right",
        width: 740,
      });
      doc.text(`Graduation Year: ${cert.grad_year}`, 50, startY + 18, {
        align: "right",
        width: 740,
      });

      doc.y = startY + 65;

      doc
        .fontSize(13)
        .text("Semester Grade Report (Demo)", { align: "center" });
      doc.moveDown(0.8);

      const tableTop = doc.y;
      doc.rect(50, tableTop, 740, 20).fill("#f1f5f9");
      doc.fillColor("black").fontSize(10);

      doc.text("Course Code", 60, tableTop + 5, { width: 100 });
      doc.text("Course Name", 180, tableTop + 5, { width: 280 });
      doc.text("Credits", 480, tableTop + 5, { width: 80 });
      doc.text("Letter Grade", 580, tableTop + 5, { width: 100 });
      doc.text("Grade Points", 680, tableTop + 5, { width: 80 });

      let rowY = tableTop + 25;
      const subjects = [
        {
          code: "CH-101",
          name: "Advanced Chemical Engineering Thermodynamics",
          credits: 4,
          grade: "A",
          points: 36,
        },
        {
          code: "CH-103",
          name: "Fluid Mechanics & Particle Dynamics",
          credits: 4,
          grade: "EX",
          points: 40,
        },
        {
          code: "MA-201",
          name: "Numerical Methods & Partial Differential Equations",
          credits: 3,
          grade: "B",
          points: 24,
        },
        {
          code: "CY-102",
          name: "Engineering Chemistry & Polymer Science",
          credits: 3,
          grade: "A",
          points: 27,
        },
        {
          code: "HS-104",
          name: "Professional Communication & Ethics",
          credits: 2,
          grade: "EX",
          points: 20,
        },
      ];

      subjects.forEach((sub) => {
        doc.text(sub.code, 60, rowY, { width: 100 });
        doc.text(sub.name, 180, rowY, { width: 280 });
        doc.text(sub.credits.toString(), 480, rowY, { width: 80 });
        doc.text(sub.grade, 580, rowY, { width: 100 });
        doc.text(sub.points.toString(), 680, rowY, { width: 80 });
        rowY += 20;
      });

      doc.moveDown(1.5);
      doc
        .fontSize(12)
        .text("SGPA: 9.15 / 10.0", 50, doc.y + 5, { align: "right" });
    } else {
      doc.moveDown(1);
      doc
        .fontSize(16)
        .text(`This certifies that ${cert.student_name}`, { align: "center" });
      doc.text(`Roll Number: ${cert.roll_no}`, { align: "center" });
      doc.moveDown(1);
      doc.text(
        `Has successfully completed the requirements for the degree of`,
        { align: "center" },
      );
      doc
        .fontSize(18)
        .text(`${cert.degree} in ${cert.branch}`, { align: "center" });
      doc.moveDown(3);
    }

    doc.fontSize(9).fillColor("gray");
    doc.text(`Document Hash: ${cert.document_hash}`, 50, 520, {
      align: "center",
      width: 740,
    });
    doc.text(`Digital Verification ID: ${cert.cert_id}`, 50, 535, {
      align: "center",
      width: 740,
    });

    doc.end();
  } catch (err) {
    console.error("PDF generation error:", err);
    res.status(500).send("Error generating document.");
  }
});

router.get("/download-qr/:cert_id", requireRole("student"), async (req, res) => {
  const certId = req.params.cert_id;
  const currentRollNo = req.session.user.loginId;

  try {
    const certQuery = await pool.query(
      "SELECT * FROM certificates WHERE cert_id = $1 AND roll_no = $2",
      [certId, currentRollNo],
    );

    if (certQuery.rows.length === 0) {
      return res.status(403).send("Unauthorized Access or Document Not Found");
    }

    const cert = certQuery.rows[0];
    const doc = new PDFDocument({ size: [300, 350], margin: 30 });

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename=${cert.cert_id}-QR.pdf`,
    );
    doc.pipe(res);

    // UPDATED: Dynamically generate the verification URL based on the environment variable
    const baseUrl = process.env.APP_BASE_URL || 'http://localhost:3000';
    const verificationUrl = `${baseUrl}/dashboard/verify?id=${cert.cert_id}`;
    const qrCodeDataUrl = await QRCode.toDataURL(verificationUrl, {
      width: 180,
      margin: 1,
    });

    doc
      .fontSize(14)
      .fillColor("#0f172a")
      .text("Certificate QR Code", { align: "center" });
    doc.moveDown(0.2);
    doc
      .fontSize(10)
      .fillColor("#2563eb")
      .text(`ID: ${cert.cert_id}`, { align: "center" });

    doc.image(qrCodeDataUrl, 60, 80, { width: 180 });

    doc
      .fontSize(8)
      .fillColor("#64748b")
      .text(
        "Scan with any phone camera to trigger cryptographic verification.",
        30,
        280,
        {
          align: "center",
          width: 240,
        },
      );

    doc.end();
  } catch (err) {
    console.error("QR PDF generation error:", err);
    res.status(500).send("Error generating QR document.");
  }
});

// ==========================================
// NEW: PUBLIC KEY ENDPOINT
// ==========================================
router.get("/public-key", (req, res) => {
  res.type("text/plain").send(getPublicKeyPem());
});

module.exports = router;
