const crypto = require("crypto");
const pool = require("./db");

// ==========================================
// NEW: BLOCKCHAIN LEDGER FUNCTIONS
// ==========================================

// Function to weld a new block to the chain
async function addBlockToLedger(certId, dataHash) {
  const lastBlockResult = await pool.query(
    "SELECT block_hash FROM ledger_blocks ORDER BY block_index DESC LIMIT 1",
  );

  // If it's the first certificate ever, use a genesis hash
  const previousBlockHash =
    lastBlockResult.rows.length > 0
      ? lastBlockResult.rows[0].block_hash
      : "0".repeat(64);

  // Create the new Block Hash by combining the data and the previous hash
  const blockHash = crypto
    .createHash("sha256")
    .update(`${certId}|${dataHash}|${previousBlockHash}`)
    .digest("hex");

  // Save the block to the ledger table
  await pool.query(
    `INSERT INTO ledger_blocks (cert_id, data_hash, previous_block_hash, block_hash)
     VALUES ($1, $2, $3, $4)`,
    [certId, dataHash, previousBlockHash, blockHash],
  );

  return blockHash;
}

// Function to scan the entire chain for broken links
async function verifyChainIntegrity() {
  const { rows: blocks } = await pool.query(
    "SELECT * FROM ledger_blocks ORDER BY block_index ASC",
  );

  let expectedPrevious = "0".repeat(64);

  for (const block of blocks) {
    const recomputed = crypto
      .createHash("sha256")
      .update(
        `${block.cert_id}|${block.data_hash}|${block.previous_block_hash}`,
      )
      .digest("hex");

    if (
      recomputed !== block.block_hash ||
      block.previous_block_hash !== expectedPrevious
    ) {
      return { valid: false, brokenAtBlock: block.block_index };
    }
    expectedPrevious = block.block_hash;
  }
  return { valid: true };
}

module.exports = { addBlockToLedger, verifyChainIntegrity };
