require("dotenv").config();
const crypto = require("crypto");

// Invite code tied to one roll number. Only the college can make it.
const inviteFor = (rollNo) =>
  crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(`invite:${rollNo}`)
    .digest("hex")
    .slice(0, 12);

module.exports = inviteFor;

// Admin use: node inviteCode.js <rollNo>
if (require.main === module) console.log(inviteFor(process.argv[2]));
