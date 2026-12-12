require("dotenv").config();
const { Pool } = require("pg");
const url = process.env.DATABASE_URL || "";
// Neon (and most hosted Postgres) require SSL; local Postgres usually does not.
const needsSsl = /neon\.tech|sslmode=require|sslmode=verify/.test(url);
module.exports = new Pool({
  connectionString: url,
  ssl: needsSsl ? { rejectUnauthorized: false } : undefined,
});
