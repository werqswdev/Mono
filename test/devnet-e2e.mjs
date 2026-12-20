import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
  ComputeBudgetProgram,
} from '@solana/web3.js';

const RPC_URL = process.env.DEVNET_RPC || 'https://api.devnet.solana.com';
const PROGRAM_ID = new PublicKey(process.env.EXILE_PROGRAM_ID || '');
const KEYPAIR_PATH = process.env.KEYPAIR || '/tmp/dev.json';
const DRY_RUN = process.argv.includes('--dry-run');

const DBC = new PublicKey('dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN');
const WSOL = new PublicKey('So11111111111111111111111111111111111111112');
const TOKEN_PROG = new PublicKey('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA');
const TOKEN_2022 = new PublicKey('TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb');
const ATA_PROG = new PublicKey('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL');

const [POOL_AUTH] = PublicKey.findProgramAddressSync([Buffer.from('pool_authority')], DBC);
const [EVENT_AUTH] = PublicKey.findProgramAddressSync([Buffer.from('__event_authority')], DBC);

const DISC_CREATE_CONFIG_HOOK = Buffer.from([216, 37, 1, 57, 88, 226, 25, 41]);
const DISC_INIT_POOL_HOOK = Buffer.from([182, 13, 233, 177, 42, 145, 135, 2]);
const DISC_SWAP2_HOOK = Buffer.from([183, 93, 153, 40, 24, 230, 194, 151]);
const EXEC_DISC = crypto.createHash('sha256').update('spl-transfer-hook-interface:execute').digest().subarray(0, 8);

const TOTAL_SUPPLY_RAW = 10n ** 15n;
const Q = 1n << 64n;
const Q2 = Q * Q;

const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const u128 = (n) => {
  const v = BigInt(n);
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & ((1n << 64n) - 1n), 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
};
const str = (s) => { const raw = Buffer.from(s, 'utf8'); return Buffer.concat([u32(raw.length), raw]); };
const cmpDesc = (a, b) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] > b[i]) return [a, b];
    if (a[i] < b[i]) return [b, a];
  }
  return a.length >= b.length ? [a, b] : [b, a];
};

function buildCurve() {
  const weights = Array.from({ length: 16 }, () => 50);
  const sum = 800n;
  const target = 85n * 1_000_000_000n;
  const levels = weights.map((_, i) => Math.pow(14, (i + 1) / 16));
  const sqrt = (x) => (BigInt(Math.round(Math.sqrt(x / 1e6) * 1e15)) * Q) / 1_000_000_000_000_000n;
  const solve = (start) => {
    const startPrice = sqrt(start);
    let low = startPrice;
    let quote = 0n;
    let sold = 0n;
    const segments = weights.map((w, i) => {
      const high = sqrt(start * levels[i]);
      const delta = high - low;
      const size = i === 15 ? target - quote + 5_000_000n : (target * BigInt(w)) / sum;
      const liquidity = (size * Q2) / delta + 1n;
      const base = (liquidity * delta) / (low * high) + 1n;
      low = high; quote += size; sold += base;
      return { sqrtPriceHigh: high, liquidity };
    });
    const lp = (target * Q2) / (low * low) + 1n;
    return { startPrice, segments, sold, lp };
  };
  let a = 0.1, b = 1000;
  for (let i = 0; i < 48; i++) {
    const m = (a + b) / 2;
    const r = solve(m);
    if (r.sold + r.lp > (TOTAL_SUPPLY_RAW * 9990n) / 10000n) a = m;
    else b = m;
  }
  return { target, ...solve(b) };
}

function buildCreateConfigWithHookIx(payer, configPk, hookProgram) {
  const plan = buildCurve();
  const parts = [
    DISC_CREATE_CONFIG_HOOK,
    u64(125n * 100_000n), u16(0), u64(0), u64(0), u8(0), // base fee 1.25%
    u8(0), // dynamic fee = None
    u8(0), // collect_fee_mode = QuoteToken
    u8(1), // migration_option = DAMM v2
    u8(0), // activation_type = Slot
    u8(1), // token_type = Token2022
    u8(6), // decimals = 6
    u8(0), u8(100), u8(0), u8(0), // 100% locked partner LP
    u64(plan.target), u128(plan.startPrice),
    u64(0), u64(0), u64(0), u64(0), u64(0), // locked vesting
    u8(6), // migration_fee_option = 1.25%
    u8(1), u64(TOTAL_SUPPLY_RAW), u64(TOTAL_SUPPLY_RAW), // fixed supply
    u8(0), // creator_trading_fee_percentage = 0
    u8(1), // token_update_authority = Immutable
    u8(0), u8(0), // migration_fee
    u8(0), u8(0), u16(125), // migrated_pool_fee
    u64(0), // pool_creation_fee
    u8(0), u16(0), u16(0), u32(0), u32(0), // partner vesting
    u8(0), u16(0), u16(0), u32(0), u32(0), // creator vesting
    u8(0), u16(0), u16(0), u32(0), u64(0), // migrated scheduler
    u8(0), u16(0), u8(0), u8(0), // enable_first_swap, compounding, padding[2]
    u32(plan.segments.length),
    ...plan.segments.flatMap((s) => [u128(s.sqrtPriceHigh), u128(s.liquidity)]),
  ];
  return new TransactionInstruction({
    programId: DBC,
    data: Buffer.concat(parts),
    keys: [
      { pubkey: configPk, isSigner: true, isWritable: true },
      { pubkey: payer, isSigner: false, isWritable: false },
      { pubkey: payer, isSigner: false, isWritable: false },
      { pubkey: WSOL, isSigner: false, isWritable: false },
      { pubkey: hookProgram, isSigner: false, isWritable: false },
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: EVENT_AUTH, isSigner: false, isWritable: false },
      { pubkey: DBC, isSigner: false, isWritable: false },
    ],
  });
}

function ataOf(owner, mint, tokenProg) {
  return PublicKey.findProgramAddressSync([owner.toBytes(), tokenProg.toBytes(), mint.toBytes()], ATA_PROG)[0];
}
function createAtaIx(payer, owner, mint, tokenProg) {
  return new TransactionInstruction({
    programId: ATA_PROG,
    data: Buffer.from([1]), // CreateIdempotent
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: ataOf(owner, mint, tokenProg), isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: tokenProg, isSigner: false, isWritable: false },
    ],
  });
}
function derivePoolPdas(configPk, baseMintPk) {
  const [k1, k2] = cmpDesc(baseMintPk.toBytes(), WSOL.toBytes());
  const [pool] = PublicKey.findProgramAddressSync([Buffer.from('pool'), configPk.toBytes(), k1, k2], DBC);
  const [baseVault] = PublicKey.findProgramAddressSync([Buffer.from('token_vault'), baseMintPk.toBytes(), pool.toBytes()], DBC);
  const [quoteVault] = PublicKey.findProgramAddressSync([Buffer.from('token_vault'), WSOL.toBytes(), pool.toBytes()], DBC);
  const [statePda] = PublicKey.findProgramAddressSync([Buffer.from('exile-state'), baseMintPk.toBytes()], PROGRAM_ID);
  const [extraMetaPda] = PublicKey.findProgramAddressSync([Buffer.from('extra-account-metas'), baseMintPk.toBytes()], PROGRAM_ID);
  return { pool, baseVault, quoteVault, statePda, extraMetaPda };
}

function buildSwapHookIx({ configPk, baseMintPk, pdas, traderPk, inAta, outAta, amountIn, minOut }) {
  const data = Buffer.concat([
    DISC_SWAP2_HOOK,
    u64(amountIn),
    u64(minOut),
    u8(0), // SwapMode::ExactIn
    u32(1), u8(0), u8(4), // TransferHookAccountsInfo: 1 slice, TransferHookBase, len=4
  ]);
  return new TransactionInstruction({
    programId: DBC,
    data,
    keys: [
      { pubkey: POOL_AUTH, isSigner: false, isWritable: false },
      { pubkey: configPk, isSigner: false, isWritable: false },
      { pubkey: pdas.pool, isSigner: false, isWritable: true },
      { pubkey: inAta, isSigner: false, isWritable: true },
      { pubkey: outAta, isSigner: false, isWritable: true },
      { pubkey: pdas.baseVault, isSigner: false, isWritable: true },
      { pubkey: pdas.quoteVault, isSigner: false, isWritable: true },
      { pubkey: baseMintPk, isSigner: false, isWritable: true },
      { pubkey: WSOL, isSigner: false, isWritable: false },
      { pubkey: traderPk, isSigner: true, isWritable: false },
      { pubkey: TOKEN_2022, isSigner: false, isWritable: false },
      { pubkey: TOKEN_PROG, isSigner: false, isWritable: false },
      { pubkey: DBC, isSigner: false, isWritable: false }, // optional referral = None
      { pubkey: EVENT_AUTH, isSigner: false, isWritable: false },
      { pubkey: DBC, isSigner: false, isWritable: false },
      // Remaining accounts (TransferHookBase, len=4)
      { pubkey: pdas.extraMetaPda, isSigner: false, isWritable: false },
      { pubkey: pdas.statePda, isSigner: false, isWritable: true },
      { pubkey: pdas.pool, isSigner: false, isWritable: false },
      { pubkey: PROGRAM_ID, isSigner: false, isWritable: false },
    ],
  });
}

function buildInitStateIx(payerPk, baseMintPk, pdas, dustRaw, capacity) {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    data: Buffer.concat([u8(1), u64(dustRaw), u32(capacity)]),
    keys: [
      { pubkey: payerPk, isSigner: true, isWritable: true },
      { pubkey: baseMintPk, isSigner: false, isWritable: false },
      { pubkey: pdas.pool, isSigner: false, isWritable: false },
      { pubkey: pdas.baseVault, isSigner: false, isWritable: false },
      { pubkey: pdas.statePda, isSigner: false, isWritable: true },
      { pubkey: pdas.extraMetaPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
  });
}

function buildGrowStateIx(payerPk, baseMintPk, statePda) {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    data: u8(2),
    keys: [
      { pubkey: payerPk, isSigner: true, isWritable: true },
      { pubkey: baseMintPk, isSigner: false, isWritable: false },
      { pubkey: statePda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
  });
}

async function send(conn, payer, ixs, extraSigners = []) {
  const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash('confirmed');
  const msg = new TransactionMessage({
    payerKey: payer.publicKey,
    recentBlockhash: blockhash,
    instructions: [ComputeBudgetProgram.setComputeUnitLimit({ units: 450_000 }), ...ixs],
  }).compileToV0Message();
  const tx = new VersionedTransaction(msg);
  tx.sign([payer, ...extraSigners]);
  const sig = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: false, preflightCommitment: 'confirmed' });
  await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, 'confirmed');
  return sig;
}

async function expectCustomErr(label, fn, code) {
  try {
    await fn();
    throw new Error(`${label}: EXPECTED Custom:${code}, BUT TX SUCCEEDED!`);
  } catch (e) {
    const text = String(e?.message || '') + ' ' + JSON.stringify(e?.logs || e?.transactionLogs || '');
    const customHex = '0x' + code.toString(16);
    if (!text.includes(`Custom":${code}`) && !text.includes(`custom program error: ${customHex}`)) {
      throw new Error(`${label}: expected Custom:${code} (${customHex}), got: ${text.slice(0, 450)}`);
    }
    console.log(`PASS [${label}] blocked with Custom:${code} (${customHex})`);
  }
}

async function buy(conn, configPk, baseMintPk, pdas, payer, trader, solAmt) {
  const lamports = Math.round(solAmt * 1e9);
  const wsolAta = ataOf(trader.publicKey, WSOL, TOKEN_PROG);
  const baseAta = ataOf(trader.publicKey, baseMintPk, TOKEN_2022);
  await send(conn, payer, [
    createAtaIx(payer.publicKey, trader.publicKey, WSOL, TOKEN_PROG),
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: wsolAta, lamports }),
    new TransactionInstruction({ programId: TOKEN_PROG, data: u8(17), keys: [{ pubkey: wsolAta, isSigner: false, isWritable: true }] }),
    createAtaIx(payer.publicKey, trader.publicKey, baseMintPk, TOKEN_2022),
    buildSwapHookIx({ configPk, baseMintPk, pdas, traderPk: trader.publicKey, inAta: wsolAta, outAta: baseAta, amountIn: lamports, minOut: 1n }),
    new TransactionInstruction({ programId: TOKEN_PROG, data: u8(9), keys: [{ pubkey: wsolAta, isSigner: false, isWritable: true }, { pubkey: payer.publicKey, isSigner: false, isWritable: true }, { pubkey: trader.publicKey, isSigner: true, isWritable: false }] }),
  ], trader.publicKey.equals(payer.publicKey) ? [] : [trader]);
}

async function sell(conn, configPk, baseMintPk, pdas, payer, trader, tokenRaw) {
  const wsolAta = ataOf(trader.publicKey, WSOL, TOKEN_PROG);
  const baseAta = ataOf(trader.publicKey, baseMintPk, TOKEN_2022);
  await send(conn, payer, [
    createAtaIx(payer.publicKey, trader.publicKey, WSOL, TOKEN_PROG),
    buildSwapHookIx({ configPk, baseMintPk, pdas, traderPk: trader.publicKey, inAta: baseAta, outAta: wsolAta, amountIn: tokenRaw, minOut: 0n }),
    new TransactionInstruction({ programId: TOKEN_PROG, data: u8(9), keys: [{ pubkey: wsolAta, isSigner: false, isWritable: true }, { pubkey: payer.publicKey, isSigner: false, isWritable: true }, { pubkey: trader.publicKey, isSigner: true, isWritable: false }] }),
  ], trader.publicKey.equals(payer.publicKey) ? [] : [trader]);
}

async function tokenBalance(conn, ata) {
  const info = await conn.getAccountInfo(ata, 'confirmed');
  if (!info) return 0n;
  return info.data.readBigUInt64LE(64);
}

async function readStateHeader(conn, statePda) {
  const info = await conn.getAccountInfo(statePda, 'confirmed');
  assert.ok(info, 'StatePDA missing');
  const d = info.data;
  return {
    len: d.length,
    magic: d.subarray(0, 8).toString('ascii'),
    dust: d.readBigUInt64LE(104),
    totalExits: d.readBigUInt64LE(112),
    capacity: d.readUInt32LE(120),
    ringHead: d.readUInt32LE(124),
    initialized: d[128],
    ring0Owner: new PublicKey(d.subarray(160, 192)).toBase58(),
    ring0QuoteRes: d.readBigUInt64LE(192),
  };
}

async function main() {
  if (DRY_RUN) {
    console.log('DRY_RUN OK — all builders syntax-checked, DBC:', DBC.toBase58());
    return;
  }
  const secret = JSON.parse(fs.readFileSync(KEYPAIR_PATH, 'utf8'));
  const payer = Keypair.fromSecretKey(Uint8Array.from(secret));
  const conn = new Connection(RPC_URL, 'confirmed');
  const startBal = await conn.getBalance(payer.publicKey);
  console.log('Payer:', payer.publicKey.toBase58(), 'SOL:', startBal / 1e9, 'Hook:', PROGRAM_ID.toBase58());

  // 1) Create real Meteora DBC TransferHook config
  const configKp = Keypair.generate();
  await send(conn, payer, [buildCreateConfigWithHookIx(payer.publicKey, configKp.publicKey, PROGRAM_ID)], [configKp]);
  console.log('PASS [1/10] DBC create_config_with_transfer_hook:', configKp.publicKey.toBase58());

  // 2) Initialize real Token-2022 TransferHookPool (capacity 256 -> fits in 1 ix!)
  const mintKp = Keypair.generate();
  const pdas = derivePoolPdas(configKp.publicKey, mintKp.publicKey);
  await send(conn, payer, [
    new TransactionInstruction({
      programId: DBC,
      data: Buffer.concat([DISC_INIT_POOL_HOOK, str('Exile Test'), str('EXILE'), str('https://example.com/meta.json')]),
      keys: [
        { pubkey: configKp.publicKey, isSigner: false, isWritable: false },
        { pubkey: POOL_AUTH, isSigner: false, isWritable: false },
        { pubkey: payer.publicKey, isSigner: true, isWritable: false },
        { pubkey: mintKp.publicKey, isSigner: true, isWritable: true },
        { pubkey: WSOL, isSigner: false, isWritable: false },
        { pubkey: pdas.pool, isSigner: false, isWritable: true },
        { pubkey: pdas.baseVault, isSigner: false, isWritable: true },
        { pubkey: pdas.quoteVault, isSigner: false, isWritable: true },
        { pubkey: PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: payer.publicKey, isSigner: true, isWritable: true },
        { pubkey: TOKEN_PROG, isSigner: false, isWritable: false },
        { pubkey: TOKEN_2022, isSigner: false, isWritable: false },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        { pubkey: EVENT_AUTH, isSigner: false, isWritable: false },
        { pubkey: DBC, isSigner: false, isWritable: false },
      ],
    }),
    buildInitStateIx(payer.publicKey, mintKp.publicKey, pdas, 1_000n * 1_000_000n, 256),
  ], [mintKp]);
  const s0 = await readStateHeader(conn, pdas.statePda);
  assert.equal(s0.magic, 'EXILEV01');
  assert.equal(s0.initialized, 1);
  assert.equal(s0.len, 8864);
  const metaInfo = await conn.getAccountInfo(pdas.extraMetaPda, 'confirmed');
  assert.equal(metaInfo.data.length, 86);
  console.log('PASS [2/10] Pool + Exile StatePDA (8864 B) + ExtraAccountMetaList (86 B) live:', mintKp.publicKey.toBase58());

  const alice = Keypair.generate();
  const bob = Keypair.generate();
  const carol = Keypair.generate();
  await send(conn, payer, [
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: alice.publicKey, lamports: 25_000_000 }),
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: bob.publicKey, lamports: 25_000_000 }),
    SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: carol.publicKey, lamports: 25_000_000 }),
  ]);

  // 3) Alice buys 0.05 SOL
  await buy(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, alice, 0.05);
  const aliceAta = ataOf(alice.publicKey, mintKp.publicKey, TOKEN_2022);
  let balA = await tokenBalance(conn, aliceAta);
  assert.ok(balA > 10_000n * 1_000_000n);
  console.log('PASS [3/10] Alice buy #1 OK, tokens:', balA.toString());

  // 4) Alice partial sell (50%) -> allowed & NOT exiled
  await sell(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, alice, balA / 2n);
  const sAfterPartial = await readStateHeader(conn, pdas.statePda);
  assert.equal(sAfterPartial.totalExits, 0n);
  console.log('PASS [4/10] Alice partial sell OK, totalExits still 0');

  // 5) Alice re-buys after partial sell -> allowed!
  await buy(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, alice, 0.02);
  balA = await tokenBalance(conn, aliceAta);
  console.log('PASS [5/10] Alice buy #2 after partial sell OK');

  // 6) Alice sells 100% -> succeeds AND exiles Alice into Wall of Shame
  await sell(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, alice, balA);
  const sAfterExit = await readStateHeader(conn, pdas.statePda);
  assert.equal(sAfterExit.totalExits, 1n);
  assert.equal(sAfterExit.ring0Owner, alice.publicKey.toBase58());
  console.log('PASS [6/10] Alice 100% sell OK -> EXILED! totalExits=1, ring0=', sAfterExit.ring0Owner, 'quoteRes=', sAfterExit.ring0QuoteRes.toString());

  // 7) Alice tries RE-BUY -> BLOCKED (Custom: 1001)
  await expectCustomErr('7/10 Alice re-buy', () => buy(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, alice, 0.02), 1001);

  // 8) Bob buys, tries sending tokens TO exiled Alice -> BLOCKED (Custom: 1002)
  await buy(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, bob, 0.05);
  const bobAta = ataOf(bob.publicKey, mintKp.publicKey, TOKEN_2022);
  const balB = await tokenBalance(conn, bobAta);
  await expectCustomErr('8/10 Bob transfer -> Alice', () => send(conn, payer, [
    new TransactionInstruction({
      programId: TOKEN_2022,
      data: Buffer.concat([u8(12), u64(10_000_000n), u8(6)]),
      keys: [
        { pubkey: bobAta, isSigner: false, isWritable: true },
        { pubkey: mintKp.publicKey, isSigner: false, isWritable: false },
        { pubkey: aliceAta, isSigner: false, isWritable: true },
        { pubkey: bob.publicKey, isSigner: true, isWritable: false },
        { pubkey: pdas.extraMetaPda, isSigner: false, isWritable: false },
        { pubkey: pdas.statePda, isSigner: false, isWritable: true },
        { pubkey: pdas.pool, isSigner: false, isWritable: false },
        { pubkey: PROGRAM_ID, isSigner: false, isWritable: false },
      ],
    }),
  ], [bob]), 1002);

  // 9) Bob transfers 100% to Carol -> Bob becomes EXILED too!
  const carolAta = ataOf(carol.publicKey, mintKp.publicKey, TOKEN_2022);
  await send(conn, payer, [
    createAtaIx(payer.publicKey, carol.publicKey, mintKp.publicKey, TOKEN_2022),
    new TransactionInstruction({
      programId: TOKEN_2022,
      data: Buffer.concat([u8(12), u64(balB), u8(6)]),
      keys: [
        { pubkey: bobAta, isSigner: false, isWritable: true },
        { pubkey: mintKp.publicKey, isSigner: false, isWritable: false },
        { pubkey: carolAta, isSigner: false, isWritable: true },
        { pubkey: bob.publicKey, isSigner: true, isWritable: false },
        { pubkey: pdas.extraMetaPda, isSigner: false, isWritable: false },
        { pubkey: pdas.statePda, isSigner: false, isWritable: true },
        { pubkey: pdas.pool, isSigner: false, isWritable: false },
        { pubkey: PROGRAM_ID, isSigner: false, isWritable: false },
      ],
    }),
  ], [bob]);
  await expectCustomErr('9a/10 Bob re-buy after 100% transfer', () => buy(conn, configKp.publicKey, mintKp.publicKey, pdas, payer, bob, 0.02), 1001);
  // Spoofed direct call (transferring == 0)
  await expectCustomErr('9b/10 Spoofed direct execute', () => send(conn, payer, [
    new TransactionInstruction({
      programId: PROGRAM_ID,
      data: Buffer.concat([EXEC_DISC, u64(1)]),
      keys: [
        { pubkey: carolAta, isSigner: false, isWritable: false },
        { pubkey: mintKp.publicKey, isSigner: false, isWritable: false },
        { pubkey: bobAta, isSigner: false, isWritable: false },
        { pubkey: carol.publicKey, isSigner: false, isWritable: false },
        { pubkey: pdas.extraMetaPda, isSigner: false, isWritable: false },
        { pubkey: pdas.statePda, isSigner: false, isWritable: true },
        { pubkey: pdas.pool, isSigner: false, isWritable: false },
      ],
    }),
  ]), 1003);

  // 10) Second mint with capacity=512 (13,984 B > 10,240 B) -> GROW_STATE works!
  const mint2Kp = Keypair.generate();
  const pdas2 = derivePoolPdas(configKp.publicKey, mint2Kp.publicKey);
  await send(conn, payer, [
    new TransactionInstruction({
      programId: DBC,
      data: Buffer.concat([DISC_INIT_POOL_HOOK, str('Exile Grow'), str('GROW'), str('https://example.com/meta2.json')]),
      keys: [
        { pubkey: configKp.publicKey, isSigner: false, isWritable: false },
        { pubkey: POOL_AUTH, isSigner: false, isWritable: false },
        { pubkey: payer.publicKey, isSigner: true, isWritable: false },
        { pubkey: mint2Kp.publicKey, isSigner: true, isWritable: true },
        { pubkey: WSOL, isSigner: false, isWritable: false },
        { pubkey: pdas2.pool, isSigner: false, isWritable: true },
        { pubkey: pdas2.baseVault, isSigner: false, isWritable: true },
        { pubkey: pdas2.quoteVault, isSigner: false, isWritable: true },
        { pubkey: PROGRAM_ID, isSigner: false, isWritable: false },
        { pubkey: payer.publicKey, isSigner: true, isWritable: true },
        { pubkey: TOKEN_PROG, isSigner: false, isWritable: false },
        { pubkey: TOKEN_2022, isSigner: false, isWritable: false },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
        { pubkey: EVENT_AUTH, isSigner: false, isWritable: false },
        { pubkey: DBC, isSigner: false, isWritable: false },
      ],
    }),
    buildInitStateIx(payer.publicKey, mint2Kp.publicKey, pdas2, 1_000n * 1_000_000n, 512),
  ], [mint2Kp]);
  const g0 = await readStateHeader(conn, pdas2.statePda);
  assert.equal(g0.initialized, 2, 'Should start in STATE_GROWING (2)');
  assert.equal(g0.len, 10240);
  await send(conn, payer, [buildGrowStateIx(payer.publicKey, mint2Kp.publicKey, pdas2.statePda)]);
  const g1 = await readStateHeader(conn, pdas2.statePda);
  assert.equal(g1.initialized, 1, 'Should flip to STATE_READY (1)');
  assert.equal(g1.len, 13984);
  console.log('PASS [10/10] GrowState (10240 -> 13984 B, STATE_GROWING -> STATE_READY) OK!');

  const finalState = await readStateHeader(conn, pdas.statePda);
  assert.equal(finalState.totalExits, 2n);
  const endBal = await conn.getBalance(payer.publicKey);
  console.log('\n=== ALL 10/10 REAL DEVNET DBC + TOKEN-2022 + EXILE-HOOK CHECKS PASSED! ===');
  console.log('Total exits:', finalState.totalExits.toString(), 'Devnet SOL spent:', ((startBal - endBal) / 1e9).toFixed(4));
}

main().catch((err) => {
  console.error('E2E FAILED:', err);
  process.exit(1);
});
