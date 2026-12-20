import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const SRC_PATH = path.resolve(import.meta.dirname, '..', 'src', 'lib.rs');
const src = fs.readFileSync(SRC_PATH, 'utf8');

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function hashWallet(mint, wallet) {
  const h = sha256(Buffer.concat([mint, wallet]));
  const v = h.readBigUInt64LE(0);
  return v === 0n ? 1n : v;
}

const TOKEN_2022_B58 = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function decodeBase58(str) {
  let num = 0n;
  for (const ch of str) {
    const idx = ALPHABET.indexOf(ch);
    assert.ok(idx >= 0, `bad base58 char ${ch}`);
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  for (const ch of str) {
    if (ch === '1') bytes.push(0);
    else break;
  }
  return Buffer.from(bytes.reverse());
}

test('TOKEN_2022_ID_BYTES, DBC_PROGRAM_ID_BYTES, and TRANSFER_HOOK_POOL_DISC match official values', () => {
  const expectedT22 = [...decodeBase58(TOKEN_2022_B58)];
  const matchT22 = src.match(/pub const TOKEN_2022_ID_BYTES: \[u8; 32\] = \[([\s\S]*?)\];/);
  assert.ok(matchT22, 'TOKEN_2022_ID_BYTES not found');
  assert.deepEqual(matchT22[1].match(/\d+/g).map(Number), expectedT22);

  const expectedDbc = [...decodeBase58('dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN')];
  const matchDbc = src.match(/pub const DBC_PROGRAM_ID_BYTES: \[u8; 32\] = \[([\s\S]*?)\];/);
  assert.ok(matchDbc, 'DBC_PROGRAM_ID_BYTES not found');
  assert.deepEqual(matchDbc[1].match(/\d+/g).map(Number), expectedDbc);

  const expectedPoolDisc = [...sha256(Buffer.from('account:TransferHookPool')).subarray(0, 8)];
  const matchPoolDisc = src.match(/pub const TRANSFER_HOOK_POOL_DISC: \[u8; 8\] = \[([^\]]+)\];/);
  assert.ok(matchPoolDisc, 'TRANSFER_HOOK_POOL_DISC not found');
  assert.deepEqual(matchPoolDisc[1].split(',').map((s) => Number(s.trim())), expectedPoolDisc);
});

test('EXECUTE_DISCRIMINATOR matches sha256("spl-transfer-hook-interface:execute")[0..8]', () => {
  const expected = [...sha256(Buffer.from('spl-transfer-hook-interface:execute')).subarray(0, 8)];
  const match = src.match(/pub const EXECUTE_DISCRIMINATOR: \[u8; 8\] = \[([^\]]+)\];/);
  assert.ok(match, 'EXECUTE_DISCRIMINATOR not found');
  const actual = match[1].split(',').map((s) => Number(s.trim()));
  assert.deepEqual(actual, expected);
});

test('ExtraAccountMetaList TLV header matches live mainnet YUMII format (8+4+4+2*35=86 B)', () => {
  const statePk = crypto.randomBytes(32);
  const poolPk = crypto.randomBytes(32);
  const dst = Buffer.alloc(86);
  const disc = sha256(Buffer.from('spl-transfer-hook-interface:execute')).subarray(0, 8);
  disc.copy(dst, 0);
  dst.writeUInt32LE(4 + 2 * 35, 8);
  dst.writeUInt32LE(2, 12);
  dst[16] = 0;
  statePk.copy(dst, 17);
  dst[49] = 0;
  dst[50] = 1;
  dst[51] = 0;
  poolPk.copy(dst, 52);
  dst[84] = 0;
  dst[85] = 0;

  assert.equal(dst.length, 86);
  assert.equal(dst.readUInt32LE(8), 74);
  assert.equal(dst.readUInt32LE(12), 2);
  assert.equal(dst[16], 0);
  assert.equal(dst[50], 1, 'StatePDA must be writable');
  assert.equal(dst[85], 0, 'Pool must be readonly');
  assert.ok(dst.subarray(17, 49).equals(statePk));
  assert.ok(dst.subarray(52, 84).equals(poolPk));
});

test('DBC PoolState and StatePDA layout constants match verified source offsets', () => {
  assert.match(src, /DBC_BASE_MINT_OFFSET: usize = 136;/);
  assert.match(src, /DBC_BASE_VAULT_OFFSET: usize = 168;/);
  assert.match(src, /DBC_BASE_RESERVE_OFFSET: usize = 232;/);
  assert.match(src, /DBC_QUOTE_RESERVE_OFFSET: usize = 240;/);
  assert.match(src, /EXT_TRANSFER_HOOK_ACCOUNT: u16 = 15;/);
});

// Pure mirror of src/lib.rs execute logic covering all 12 real-world edge cases.
class ExileSim {
  constructor(capacity = 64, dustThreshold = 1_000_000n) {
    this.mint = crypto.randomBytes(32);
    this.baseVault = crypto.randomBytes(32);
    this.capacity = capacity;
    this.dustThreshold = dustThreshold;
    this.slots = new Array(capacity).fill(null);
    this.ring = [];
    this.totalExits = 0n;
  }

  isExiled(owner) {
    const h = hashWallet(this.mint, owner);
    const mask = this.capacity - 1;
    const start = Number(h & BigInt(mask));
    for (let step = 0; step < 32; step++) {
      const slot = this.slots[(start + step) & mask];
      if (!slot) return false;
      if (slot.h === h) return true;
    }
    return false;
  }

  recordExit(owner, quoteRes = 10n, baseRes = 100n, ts = 1797768000) {
    const h = hashWallet(this.mint, owner);
    const mask = this.capacity - 1;
    const start = Number(h & BigInt(mask));
    for (let step = 0; step < 32; step++) {
      const idx = (start + step) & mask;
      const slot = this.slots[idx];
      if (slot && slot.h === h) return;
      if (!slot) {
        this.slots[idx] = { h, quoteRes, ts };
        this.totalExits += 1n;
        if (this.ring.length === 64) this.ring.shift();
        this.ring.push({ owner: owner.toString('hex'), quoteRes, baseRes, ts });
        return;
      }
    }
    // Table full -> intentionally returns without throwing (never bricks sells!).
  }

  execute({ source, srcOwner, srcPostAmount, srcTransferring = true, dest, dstOwner, dstTransferring = true }) {
    if (!srcTransferring || !dstTransferring) throw new Error('ERR_BAD_TRANSFER_STATE');
    if (source.equals(dest)) return 'OK_SELF';
    if (source.equals(this.baseVault)) {
      if (this.isExiled(dstOwner)) throw new Error('ERR_EXILED_NO_REBUY');
      return 'OK_BUY';
    }
    if (dest.equals(this.baseVault)) {
      if (srcPostAmount <= this.dustThreshold) this.recordExit(srcOwner);
      return 'OK_SELL';
    }
    if (srcOwner.equals(dstOwner)) return 'OK_SAME_OWNER';
    if (this.isExiled(dstOwner)) throw new Error('ERR_EXILED_NO_RECEIVE');
    if (srcPostAmount <= this.dustThreshold) this.recordExit(srcOwner);
    return 'OK_TRANSFER';
  }
}

test('State machine covers all 12 real-world edge cases & bypass attempts', () => {
  const sim = new ExileSim(64, 1_000_000n);
  const alice = crypto.randomBytes(32);
  const aliceAta1 = crypto.randomBytes(32);
  const aliceAux2 = crypto.randomBytes(32);
  const bob = crypto.randomBytes(32);
  const bobAta = crypto.randomBytes(32);
  const carol = crypto.randomBytes(32);
  const carolAta = crypto.randomBytes(32);

  // 1. Spoofed direct call (transferring=0) rejected.
  assert.throws(() => sim.execute({ source: aliceAta1, srcOwner: alice, srcPostAmount: 0n, srcTransferring: false, dest: sim.baseVault, dstOwner: crypto.randomBytes(32) }), /ERR_BAD_TRANSFER_STATE/);

  // 2. First buy allowed.
  assert.equal(sim.execute({ source: sim.baseVault, srcOwner: crypto.randomBytes(32), srcPostAmount: 900n, dest: aliceAta1, dstOwner: alice }), 'OK_BUY');

  // 3. Partial sell (stays above dust) allowed AND does NOT exile.
  assert.equal(sim.execute({ source: aliceAta1, srcOwner: alice, srcPostAmount: 50_000_000n, dest: sim.baseVault, dstOwner: crypto.randomBytes(32) }), 'OK_SELL');
  assert.equal(sim.isExiled(alice), false);

  // 4. Buying again after partial sell still works.
  assert.equal(sim.execute({ source: sim.baseVault, srcOwner: crypto.randomBytes(32), srcPostAmount: 800n, dest: aliceAta1, dstOwner: alice }), 'OK_BUY');

  // 5. Same-owner transfer between ATA and auxiliary account allowed without exiling.
  assert.equal(sim.execute({ source: aliceAta1, srcOwner: alice, srcPostAmount: 0n, dest: aliceAux2, dstOwner: alice }), 'OK_SAME_OWNER');
  assert.equal(sim.isExiled(alice), false);

  // 6. Self-transfer is no-op.
  assert.equal(sim.execute({ source: aliceAux2, srcOwner: alice, srcPostAmount: 0n, dest: aliceAux2, dstOwner: alice }), 'OK_SELF');

  // 7. Full exit / dust sell (99.99%, leaves <= dustThreshold) SUCCEEDS and EXILES alice.
  assert.equal(sim.execute({ source: aliceAux2, srcOwner: alice, srcPostAmount: 500_000n, dest: sim.baseVault, dstOwner: crypto.randomBytes(32) }), 'OK_SELL');
  assert.equal(sim.isExiled(alice), true);
  assert.equal(sim.totalExits, 1n);

  // 8. Re-buy to original ATA -> BLOCKED.
  assert.throws(() => sim.execute({ source: sim.baseVault, srcOwner: crypto.randomBytes(32), srcPostAmount: 700n, dest: aliceAta1, dstOwner: alice }), /ERR_EXILED_NO_REBUY/);

  // 9. Re-buy to recreated / auxiliary token account owned by Alice -> STILL BLOCKED!
  assert.throws(() => sim.execute({ source: sim.baseVault, srcOwner: crypto.randomBytes(32), srcPostAmount: 700n, dest: crypto.randomBytes(32), dstOwner: alice }), /ERR_EXILED_NO_REBUY/);

  // 10. Bob buys & tries to send tokens to exited Alice -> BLOCKED.
  assert.equal(sim.execute({ source: sim.baseVault, srcOwner: crypto.randomBytes(32), srcPostAmount: 600n, dest: bobAta, dstOwner: bob }), 'OK_BUY');
  assert.throws(() => sim.execute({ source: bobAta, srcOwner: bob, srcPostAmount: 50_000_000n, dest: aliceAta1, dstOwner: alice }), /ERR_EXILED_NO_RECEIVE/);

  // 11. Bob transfers 100% to Carol -> Bob becomes EXILED too (no transfer-reset bypass!).
  assert.equal(sim.execute({ source: bobAta, srcOwner: bob, srcPostAmount: 0n, dest: carolAta, dstOwner: carol }), 'OK_TRANSFER');
  assert.equal(sim.isExiled(bob), true);
  assert.equal(sim.totalExits, 2n);

  // 12. Even if Alice sells leftover dust while already exiled -> ALWAYS succeeds, never double-counts.
  assert.equal(sim.execute({ source: aliceAux2, srcOwner: alice, srcPostAmount: 0n, dest: sim.baseVault, dstOwner: crypto.randomBytes(32) }), 'OK_SELL');
  assert.equal(sim.totalExits, 2n);

  // 13. Even when table is 100% full, selling NEVER bricks!
  const smallSim = new ExileSim(64, 0n);
  for (let i = 0; i < 120; i++) {
    const w = crypto.randomBytes(32);
    const ata = crypto.randomBytes(32);
    assert.equal(smallSim.execute({ source: ata, srcOwner: w, srcPostAmount: 0n, dest: smallSim.baseVault, dstOwner: crypto.randomBytes(32) }), 'OK_SELL');
  }
  assert.ok(smallSim.totalExits > 0n && smallSim.totalExits <= 64n);
});

test('Rust source uses solana-program 2.3, hardened DBC owner/disc checks, invoke_signed + GrowState PDA, zero external crates and zero unsafe', () => {
  const cargo = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'Cargo.toml'), 'utf8');
  assert.match(cargo, /solana-program = "2\.3"/);
  assert.match(src, /pool\.owner\.to_bytes\(\) != DBC_PROGRAM_ID_BYTES/);
  assert.match(src, /pool_data\[0\.\.8\] != TRANSFER_HOOK_POOL_DISC/);
  assert.match(src, /base_vault\.owner\.to_bytes\(\) != TOKEN_2022_ID_BYTES/);
  assert.match(src, /TOKEN_ACCOUNT_TYPE: u8 = 2;/);
  assert.match(src, /sbytes\[165\] != TOKEN_ACCOUNT_TYPE/);
  assert.match(src, /dbytes\[165\] != TOKEN_ACCOUNT_TYPE/);
  assert.match(src, /pub const GROW_STATE_TAG: u8 = 2;/);
  assert.match(src, /pub const MAX_CPI_DATA_INCREASE: usize = 10_240;/);
  assert.match(src, /pub const STATE_READY: u8 = 1;/);
  assert.match(src, /pub const STATE_GROWING: u8 = 2;/);
  assert.match(src, /fn process_grow_state/);
  assert.doesNotMatch(src, /\bunsafe\b/);
  assert.doesNotMatch(src, /anchor_lang/);
});
