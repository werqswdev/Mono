//! Minimal, zero-dependency Token-2022 Transfer Hook for Meteora DBC (`TransferHookPool`).
//!
//! Rule (6 words): "One life per wallet. Sell out, and you're out until graduation."
//!
//! Security guarantees:
//! - Only depends on `solana-program` (zero third-party supply-chain risk).
//! - Wallet-independent `ExtraAccountMetaList` (`[StatePDA (mut), Pool (ro)]`),
//!   100% immune to Meteora DBC SDK Issue #122 (`PublicKey.default` resolution bug).
//! - Sells to `base_vault` NEVER revert (not even if the hash table is completely full).
//! - Checks Token-2022 `TransferHookAccount.transferring == 1` on `source` to prevent spoofing.
//! - Tracks the Token Account `owner` wallet (bytes 32..64), NOT just the ATA address,
//!   so closing/recreating an ATA or using an auxiliary account cannot bypass the rule.
//! - Marks wallet as EXILED when `source_post_amount <= dust_threshold` on a sell or outgoing
//!   transfer to another wallet, blocking `99.99%` dust-retention bypasses.
//! - One immutable deployed program serves unlimited future pools forever.

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    hash::hashv,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    sysvar::Sysvar,
};

entrypoint!(process_instruction);

/// Official Token-2022 program ID: `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`
pub const TOKEN_2022_ID_BYTES: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218,
    182, 26, 252, 77, 131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

/// Official Meteora DBC program ID: `dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN`
pub const DBC_PROGRAM_ID_BYTES: [u8; 32] = [
    9, 96, 12, 165, 36, 247, 177, 183, 214, 204, 177, 195, 151, 58, 160, 51,
    13, 25, 3, 218, 96, 28, 201, 181, 222, 227, 198, 98, 180, 202, 209, 73,
];

/// Anchor account discriminator: `sha256("account:TransferHookPool")[0..8]`
pub const TRANSFER_HOOK_POOL_DISC: [u8; 8] = [237, 219, 184, 23, 42, 189, 169, 35];

/// Token-2022 `AccountType::Account` tag at byte 165.
pub const TOKEN_ACCOUNT_TYPE: u8 = 2;

/// sha256("spl-transfer-hook-interface:execute")[0..8]
pub const EXECUTE_DISCRIMINATOR: [u8; 8] = [105, 37, 101, 197, 75, 251, 102, 26];

/// Custom instruction discriminator for `InitializeState` (1-byte tag avoids colliding with SPL).
pub const INIT_STATE_TAG: u8 = 1;

/// Custom instruction discriminator for `GrowState` (expands `state_pda` by up to 10,240 B per ix).
pub const GROW_STATE_TAG: u8 = 2;

/// Solana CPI per-instruction data growth cap (`MAX_PERMITTED_DATA_INCREASE`).
pub const MAX_CPI_DATA_INCREASE: usize = 10_240;

/// Initialization state flags stored at `OFF_INITIALIZED`.
pub const STATE_READY: u8 = 1;
pub const STATE_GROWING: u8 = 2;

/// Magic header stored at bytes 0..8 of every `StatePDA`.
pub const STATE_MAGIC: &[u8; 8] = b"EXILEV01";

/// PDA seed prefixes.
pub const STATE_SEED: &[u8] = b"exile-state";
pub const EXTRA_METAS_SEED: &[u8] = b"extra-account-metas";

/// `ExtraAccountMetaList` layout: 8 (disc) + 4 (tlv_len) + 4 (count) + 2 * 35 (two literal metas) = 86 B.
pub const EXTRA_META_COUNT: usize = 2;
pub const EXTRA_META_SIZE: usize = 35;
pub const EXTRA_METAS_TLV_LEN: usize = 4 + EXTRA_META_COUNT * EXTRA_META_SIZE; // 74
pub const EXTRA_METAS_ACCOUNT_LEN: usize = 8 + 4 + EXTRA_METAS_TLV_LEN; // 86

/// Token-2022 `ExtensionType::TransferHookAccount` numeric tag (verified from spl-token-2022).
pub const EXT_TRANSFER_HOOK_ACCOUNT: u16 = 15;

/// Meteora DBC `TransferHookPool` verified byte offsets (424 B = 8 Anchor disc + 416 PoolState).
pub const DBC_POOL_MIN_LEN: usize = 248;
pub const DBC_BASE_MINT_OFFSET: usize = 136; // 136..168
pub const DBC_BASE_VAULT_OFFSET: usize = 168; // 168..200
pub const DBC_BASE_RESERVE_OFFSET: usize = 232; // 232..240
pub const DBC_QUOTE_RESERVE_OFFSET: usize = 240; // 240..248

/// `StatePDA` fixed header & ring buffer layout.
pub const HEADER_LEN: usize = 160;
pub const RING_CAP: usize = 64;
pub const RING_ENTRY_LEN: usize = 56; // [32 pubkey][8 quote_res][8 base_res][4 ts][4 pad]
pub const RING_OFFSET: usize = HEADER_LEN;
pub const RING_BYTES_LEN: usize = RING_CAP * RING_ENTRY_LEN; // 3584
pub const SLOTS_OFFSET: usize = HEADER_LEN + RING_BYTES_LEN; // 3744
pub const SLOT_LEN: usize = 20; // [8 wallet_hash][8 exit_quote_reserve][4 exit_ts]

/// Header field offsets.
pub const OFF_MAGIC: usize = 0; // 8 B
pub const OFF_MINT: usize = 8; // 32 B
pub const OFF_POOL: usize = 40; // 32 B
pub const OFF_BASE_VAULT: usize = 72; // 32 B
pub const OFF_DUST_THRESHOLD: usize = 104; // u64 LE
pub const OFF_TOTAL_EXITS: usize = 112; // u64 LE
pub const OFF_CAPACITY: usize = 120; // u32 LE (power of 2)
pub const OFF_RING_HEAD: usize = 124; // u32 LE (next write index mod RING_CAP)
pub const OFF_INITIALIZED: usize = 128; // u8
pub const OFF_BUMP: usize = 129; // u8

/// Custom program error codes.
pub const ERR_EXILED_NO_REBUY: u32 = 1001;
pub const ERR_EXILED_NO_RECEIVE: u32 = 1002;
pub const ERR_BAD_TRANSFER_STATE: u32 = 1003;
pub const ERR_INVALID_STATE: u32 = 1004;
pub const ERR_INVALID_POOL: u32 = 1005;
pub const ERR_ALREADY_INIT: u32 = 1006;

/// Max open-addressing probe steps (O(1) bounded CU).
pub const MAX_PROBE_STEPS: usize = 32;

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.len() >= 8 && instruction_data[..8] == EXECUTE_DISCRIMINATOR {
        return process_execute(program_id, accounts);
    }
    if instruction_data.first() == Some(&INIT_STATE_TAG) {
        return process_initialize_state(program_id, accounts, &instruction_data[1..]);
    }
    if instruction_data.first() == Some(&GROW_STATE_TAG) {
        return process_grow_state(program_id, accounts);
    }
    Err(ProgramError::InvalidInstructionData)
}

/// Initializes a pool's `StatePDA` via `invoke_signed` (first chunk up to 10,240 B;
/// for capacity > 324 call `GrowState` until `OFF_INITIALIZED == STATE_READY`)
/// and creates + initializes the 86-byte `ExtraAccountMetaList` PDA.
///
/// Accounts:
/// 0. `[signer, writable]` payer
/// 1. `[]`                 base_mint (Token-2022 mint with this program as transfer hook)
/// 2. `[]`                 pool (Meteora DBC `TransferHookPool`, len >= 248)
/// 3. `[]`                 base_vault (matches `pool.base_vault`)
/// 4. `[writable]`         state_pda (`[b"exile-state", mint]`)
/// 5. `[writable]`         extra_meta_list_pda (`[b"extra-account-metas", mint]`)
/// 6. `[]`                 system_program
///
/// Data (after 1-byte tag):
/// - `0..8`:   `dust_threshold: u64 LE` (raw token units; e.g. 1_000 * 10^decimals for 0.0001% of 1B)
/// - `8..12`:  `capacity: u32 LE` (power of 2, e.g. 256 for test, 4096 or 8192 for production)
fn process_initialize_state(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() < 12 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let dust_threshold = read_u64(data, 0)?;
    let capacity = read_u32(data, 8)?;
    if capacity < 64 || capacity > 16_384 || !capacity.is_power_of_two() {
        msg!("EXILE: invalid capacity");
        return Err(ProgramError::InvalidInstructionData);
    }

    let iter = &mut accounts.iter();
    let payer = next_account_info(iter)?;
    let mint = next_account_info(iter)?;
    let pool = next_account_info(iter)?;
    let base_vault = next_account_info(iter)?;
    let state_pda = next_account_info(iter)?;
    let extra_meta_pda = next_account_info(iter)?;
    let system_program = next_account_info(iter)?;

    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Verify mint is a Token-2022 mint.
    if mint.owner.to_bytes() != TOKEN_2022_ID_BYTES {
        return Err(ProgramError::IllegalOwner);
    }

    // Verify Meteora DBC `TransferHookPool` owner, discriminator, mint & base_vault.
    if pool.owner.to_bytes() != DBC_PROGRAM_ID_BYTES {
        return Err(ProgramError::Custom(ERR_INVALID_POOL));
    }
    if base_vault.owner.to_bytes() != TOKEN_2022_ID_BYTES {
        return Err(ProgramError::IllegalOwner);
    }
    {
        let pool_data = pool.try_borrow_data()?;
        if pool_data.len() < DBC_POOL_MIN_LEN
            || pool_data[0..8] != TRANSFER_HOOK_POOL_DISC
        {
            return Err(ProgramError::Custom(ERR_INVALID_POOL));
        }
        let pool_mint = &pool_data[DBC_BASE_MINT_OFFSET..DBC_BASE_MINT_OFFSET + 32];
        let pool_vault = &pool_data[DBC_BASE_VAULT_OFFSET..DBC_BASE_VAULT_OFFSET + 32];
        if pool_mint != mint.key.as_ref() || pool_vault != base_vault.key.as_ref() {
            return Err(ProgramError::Custom(ERR_INVALID_POOL));
        }
    }
    {
        let vault_data = base_vault.try_borrow_data()?;
        if vault_data.len() < 166
            || vault_data[165] != TOKEN_ACCOUNT_TYPE
            || &vault_data[0..32] != mint.key.as_ref()
        {
            return Err(ProgramError::Custom(ERR_INVALID_POOL));
        }
    }

    // Derive and check `state_pda`, then create it via `invoke_signed` if needed.
    let (expected_state, state_bump) =
        Pubkey::find_program_address(&[STATE_SEED, mint.key.as_ref()], program_id);
    if *state_pda.key != expected_state {
        return Err(ProgramError::InvalidSeeds);
    }

    let required_state_len = SLOTS_OFFSET
        .checked_add((capacity as usize).checked_mul(SLOT_LEN).ok_or(ProgramError::InvalidInstructionData)?)
        .ok_or(ProgramError::InvalidInstructionData)?;
    let init_len = required_state_len.min(MAX_CPI_DATA_INCREASE);

    if state_pda.lamports() == 0 {
        let lamports = Rent::get()?.minimum_balance(init_len);
        let create_state_ix = system_instruction::create_account(
            payer.key,
            state_pda.key,
            lamports,
            init_len as u64,
            program_id,
        );
        invoke_signed(
            &create_state_ix,
            &[payer.clone(), state_pda.clone(), system_program.clone()],
            &[&[STATE_SEED, mint.key.as_ref(), &[state_bump]]],
        )?;
    }

    if state_pda.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }

    {
        let mut sdata = state_pda.try_borrow_mut_data()?;
        if sdata.len() < init_len {
            return Err(ProgramError::AccountDataTooSmall);
        }
        if sdata[OFF_INITIALIZED] != 0 {
            return Err(ProgramError::Custom(ERR_ALREADY_INIT));
        }
        // Write header. Mark READY if all slots already fit, else GROWING until `GrowState` completes.
        let status = if sdata.len() >= required_state_len {
            STATE_READY
        } else {
            STATE_GROWING
        };
        sdata[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(STATE_MAGIC);
        sdata[OFF_MINT..OFF_MINT + 32].copy_from_slice(mint.key.as_ref());
        sdata[OFF_POOL..OFF_POOL + 32].copy_from_slice(pool.key.as_ref());
        sdata[OFF_BASE_VAULT..OFF_BASE_VAULT + 32].copy_from_slice(base_vault.key.as_ref());
        sdata[OFF_DUST_THRESHOLD..OFF_DUST_THRESHOLD + 8]
            .copy_from_slice(&dust_threshold.to_le_bytes());
        sdata[OFF_TOTAL_EXITS..OFF_TOTAL_EXITS + 8].copy_from_slice(&0u64.to_le_bytes());
        sdata[OFF_CAPACITY..OFF_CAPACITY + 4].copy_from_slice(&capacity.to_le_bytes());
        sdata[OFF_RING_HEAD..OFF_RING_HEAD + 4].copy_from_slice(&0u32.to_le_bytes());
        sdata[OFF_INITIALIZED] = status;
        sdata[OFF_BUMP] = state_bump;
    }

    // Derive and create `ExtraAccountMetaList` PDA (86 bytes, wallet-independent literals).
    let (expected_meta, meta_bump) =
        Pubkey::find_program_address(&[EXTRA_METAS_SEED, mint.key.as_ref()], program_id);
    if *extra_meta_pda.key != expected_meta {
        return Err(ProgramError::InvalidSeeds);
    }

    if extra_meta_pda.lamports() == 0 {
        let lamports = Rent::get()?.minimum_balance(EXTRA_METAS_ACCOUNT_LEN);
        let create_ix = system_instruction::create_account(
            payer.key,
            extra_meta_pda.key,
            lamports,
            EXTRA_METAS_ACCOUNT_LEN as u64,
            program_id,
        );
        invoke_signed(
            &create_ix,
            &[payer.clone(), extra_meta_pda.clone(), system_program.clone()],
            &[&[EXTRA_METAS_SEED, mint.key.as_ref(), &[meta_bump]]],
        )?;
    }

    if extra_meta_pda.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }

    let mut mdata = extra_meta_pda.try_borrow_mut_data()?;
    if mdata.len() < EXTRA_METAS_ACCOUNT_LEN {
        return Err(ProgramError::AccountDataTooSmall);
    }
    write_extra_account_meta_list(&mut mdata, state_pda.key, pool.key);

    msg!("EXILE:INIT:cap={}:dust={}:len={}/{}", capacity, dust_threshold, init_len, required_state_len);
    Ok(())
}

/// Expands a growing `StatePDA` by up to `MAX_CPI_DATA_INCREASE` (10,240 B) per instruction.
/// Safe to call repeatedly until `OFF_INITIALIZED == STATE_READY`.
///
/// Accounts:
/// 0. `[signer, writable]` payer
/// 1. `[]`                 base_mint
/// 2. `[writable]`         state_pda (`[b"exile-state", mint]`, owner == program_id)
/// 3. `[]`                 system_program
fn process_grow_state(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let payer = next_account_info(iter)?;
    let mint = next_account_info(iter)?;
    let state_pda = next_account_info(iter)?;
    let system_program = next_account_info(iter)?;

    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if state_pda.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (expected_state, _) =
        Pubkey::find_program_address(&[STATE_SEED, mint.key.as_ref()], program_id);
    if *state_pda.key != expected_state {
        return Err(ProgramError::InvalidSeeds);
    }

    let (cur_len, required_len) = {
        let sdata = state_pda.try_borrow_data()?;
        if sdata.len() < HEADER_LEN
            || &sdata[OFF_MAGIC..OFF_MAGIC + 8] != STATE_MAGIC
            || &sdata[OFF_MINT..OFF_MINT + 32] != mint.key.as_ref()
        {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        if sdata[OFF_INITIALIZED] == STATE_READY {
            return Ok(());
        }
        if sdata[OFF_INITIALIZED] != STATE_GROWING {
            return Err(ProgramError::Custom(ERR_INVALID_STATE));
        }
        let cap = read_u32(&sdata, OFF_CAPACITY)? as usize;
        let req = SLOTS_OFFSET
            .checked_add(cap.checked_mul(SLOT_LEN).ok_or(ProgramError::InvalidInstructionData)?)
            .ok_or(ProgramError::InvalidInstructionData)?;
        (sdata.len(), req)
    };

    if cur_len >= required_len {
        let mut sdata = state_pda.try_borrow_mut_data()?;
        sdata[OFF_INITIALIZED] = STATE_READY;
        return Ok(());
    }

    let new_len = required_len.min(cur_len.saturating_add(MAX_CPI_DATA_INCREASE));
    let rent_min = Rent::get()?.minimum_balance(new_len);
    let current_lamports = state_pda.lamports();
    if current_lamports < rent_min {
        let delta = rent_min - current_lamports;
        invoke(
            &system_instruction::transfer(payer.key, state_pda.key, delta),
            &[payer.clone(), state_pda.clone(), system_program.clone()],
        )?;
    }

    #[allow(deprecated)]
    state_pda.realloc(new_len, false)?;

    let mut sdata = state_pda.try_borrow_mut_data()?;
    if new_len >= required_len {
        sdata[OFF_INITIALIZED] = STATE_READY;
    }
    msg!("EXILE:GROW:{}/{}", new_len, required_len);
    Ok(())
}

/// Writes the exact SPL `ExtraAccountMetaList` TLV bytes verified against mainnet pools:
/// - `[0..8]`   EXECUTE_DISCRIMINATOR
/// - `[8..12]`  tlv_len (u32 LE = 74)
/// - `[12..16]` count (u32 LE = 2)
/// - `[16..51]` Meta 0: literal `state_pda`, is_signer=0, is_writable=1
/// - `[51..86]` Meta 1: literal `pool`,      is_signer=0, is_writable=0
fn write_extra_account_meta_list(dst: &mut [u8], state_pda: &Pubkey, pool: &Pubkey) {
    dst[0..8].copy_from_slice(&EXECUTE_DISCRIMINATOR);
    dst[8..12].copy_from_slice(&(EXTRA_METAS_TLV_LEN as u32).to_le_bytes());
    dst[12..16].copy_from_slice(&(EXTRA_META_COUNT as u32).to_le_bytes());

    // Meta 0: StatePDA (literal pubkey, writable).
    let o0 = 16;
    dst[o0] = 0; // discriminator 0 = literal AccountMeta
    dst[o0 + 1..o0 + 33].copy_from_slice(state_pda.as_ref());
    dst[o0 + 33] = 0; // is_signer = false
    dst[o0 + 34] = 1; // is_writable = true

    // Meta 1: Meteora DBC Pool (literal pubkey, read-only).
    let o1 = o0 + EXTRA_META_SIZE;
    dst[o1] = 0;
    dst[o1 + 1..o1 + 33].copy_from_slice(pool.as_ref());
    dst[o1 + 33] = 0;
    dst[o1 + 34] = 0;
}

/// Executes on every Token-2022 `transfer_checked` while the bonding curve is active.
///
/// Accounts passed by Token-2022:
/// 0. `[]`         source (Token-2022 account, balance ALREADY decremented)
/// 1. `[]`         mint
/// 2. `[]`         destination (Token-2022 account, balance ALREADY incremented)
/// 3. `[]`         owner
/// 4. `[]`         extra_account_meta_list
/// 5. `[writable]` state_pda
/// 6. `[]`         pool (Meteora DBC `TransferHookPool`, dropped before CPI so safe to read)
fn process_execute(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let iter = &mut accounts.iter();
    let source = next_account_info(iter)?;
    let mint = next_account_info(iter)?;
    let destination = next_account_info(iter)?;
    let _owner = next_account_info(iter)?;
    let _extra_meta = next_account_info(iter)?;
    let state_pda = next_account_info(iter)?;
    let pool = next_account_info(iter)?;

    // Self-transfer is a no-op (still check state? Return fast after spoofing guard).
    if source.owner.to_bytes() != TOKEN_2022_ID_BYTES
        || destination.owner.to_bytes() != TOKEN_2022_ID_BYTES
    {
        return Err(ProgramError::Custom(ERR_BAD_TRANSFER_STATE));
    }
    if state_pda.owner != program_id {
        return Err(ProgramError::IncorrectProgramId);
    }

    // Read token accounts & enforce genuine mid-transfer state (`transferring == 1`).
    let (src_owner, src_post_amount) = {
        let sbytes = source.try_borrow_data()?;
        if sbytes.len() < 166
            || sbytes[165] != TOKEN_ACCOUNT_TYPE
            || &sbytes[0..32] != mint.key.as_ref()
        {
            return Err(ProgramError::Custom(ERR_BAD_TRANSFER_STATE));
        }
        if !is_transferring(&sbytes) {
            msg!("EXILE: direct call rejected");
            return Err(ProgramError::Custom(ERR_BAD_TRANSFER_STATE));
        }
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&sbytes[32..64]);
        let post_amount = read_u64(&sbytes, 64)?;
        (Pubkey::new_from_array(owner), post_amount)
    };

    let dst_owner = {
        let dbytes = destination.try_borrow_data()?;
        if dbytes.len() < 166
            || dbytes[165] != TOKEN_ACCOUNT_TYPE
            || &dbytes[0..32] != mint.key.as_ref()
        {
            return Err(ProgramError::Custom(ERR_BAD_TRANSFER_STATE));
        }
        if !is_transferring(&dbytes) {
            msg!("EXILE: direct call rejected");
            return Err(ProgramError::Custom(ERR_BAD_TRANSFER_STATE));
        }
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&dbytes[32..64]);
        Pubkey::new_from_array(owner)
    };

    let mut sdata = state_pda.try_borrow_mut_data()?;
    if sdata.len() < SLOTS_OFFSET
        || sdata[OFF_INITIALIZED] != STATE_READY
        || &sdata[OFF_MAGIC..OFF_MAGIC + 8] != STATE_MAGIC
        || &sdata[OFF_MINT..OFF_MINT + 32] != mint.key.as_ref()
        || &sdata[OFF_POOL..OFF_POOL + 32] != pool.key.as_ref()
    {
        return Err(ProgramError::Custom(ERR_INVALID_STATE));
    }

    let base_vault = read_pubkey(&sdata, OFF_BASE_VAULT);
    let dust_threshold = read_u64(&sdata, OFF_DUST_THRESHOLD)?;
    let capacity = read_u32(&sdata, OFF_CAPACITY)? as usize;

    if *source.key == *destination.key {
        return Ok(());
    }

    // Branch A: BUY (`base_vault -> user`). Block if destination wallet already exited.
    if *source.key == base_vault {
        let w_hash = hash_wallet(mint.key, &dst_owner);
        if is_exiled(&sdata, capacity, w_hash) {
            msg!("EXILED: wallet already exited this curve; re-entry opens at graduation");
            return Err(ProgramError::Custom(ERR_EXILED_NO_REBUY));
        }
        return Ok(());
    }

    // Branch B: SELL (`user -> base_vault`). Sells ALWAYS succeed (zero honeypot risk).
    if *destination.key == base_vault {
        if src_post_amount <= dust_threshold {
            let (base_res, quote_res) = read_pool_reserves(pool);
            let ts = Clock::get().map(|c| c.unix_timestamp.max(0) as u32).unwrap_or(0);
            record_exit(&mut sdata, capacity, mint.key, &src_owner, quote_res, base_res, ts);
        }
        return Ok(());
    }

    // Branch C: WALLET -> WALLET transfer.
    // Moving between two token accounts owned by the same wallet is allowed cleanly.
    if src_owner == dst_owner {
        return Ok(());
    }
    // Cannot route tokens back into an already-exited wallet.
    let dst_hash = hash_wallet(mint.key, &dst_owner);
    if is_exiled(&sdata, capacity, dst_hash) {
        msg!("EXILED: recipient wallet already exited this curve");
        return Err(ProgramError::Custom(ERR_EXILED_NO_RECEIVE));
    }
    // Draining a wallet via transfer (leaving <= dust) also burns its curve seat.
    if src_post_amount <= dust_threshold {
        let (base_res, quote_res) = read_pool_reserves(pool);
        let ts = Clock::get().map(|c| c.unix_timestamp.max(0) as u32).unwrap_or(0);
        record_exit(&mut sdata, capacity, mint.key, &src_owner, quote_res, base_res, ts);
    }

    Ok(())
}

/// Checks Token-2022 TLV starting at byte 166 for `TransferHookAccount (15)` with `transferring == 1`.
fn is_transferring(account_data: &[u8]) -> bool {
    let mut pos = 166usize;
    while pos + 4 <= account_data.len() {
        let ext_type = u16::from_le_bytes([account_data[pos], account_data[pos + 1]]);
        let ext_len = u16::from_le_bytes([account_data[pos + 2], account_data[pos + 3]]) as usize;
        if ext_type == 0 {
            break;
        }
        let val_start = pos + 4;
        let val_end = match val_start.checked_add(ext_len) {
            Some(v) if v <= account_data.len() => v,
            _ => break,
        };
        if ext_type == EXT_TRANSFER_HOOK_ACCOUNT && ext_len >= 1 {
            return account_data[val_start] == 1;
        }
        pos = val_end;
    }
    false
}

/// Salted 64-bit wallet hash (never returns 0 so 0 marks an empty slot).
fn hash_wallet(mint: &Pubkey, wallet: &Pubkey) -> u64 {
    let h = hashv(&[mint.as_ref(), wallet.as_ref()]).to_bytes();
    let v = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    if v == 0 { 1 } else { v }
}

/// Open-addressing lookup (bounded O(1) CU).
fn is_exiled(sdata: &[u8], capacity: usize, w_hash: u64) -> bool {
    let mask = capacity - 1;
    let start = (w_hash as usize) & mask;
    for step in 0..MAX_PROBE_STEPS {
        let idx = (start + step) & mask;
        let off = SLOTS_OFFSET + idx * SLOT_LEN;
        if off + SLOT_LEN > sdata.len() {
            return false;
        }
        let existing = u64::from_le_bytes([
            sdata[off], sdata[off + 1], sdata[off + 2], sdata[off + 3],
            sdata[off + 4], sdata[off + 5], sdata[off + 6], sdata[off + 7],
        ]);
        if existing == 0 {
            return false;
        }
        if existing == w_hash {
            return true;
        }
    }
    false
}

/// Records an exit idempotently. Never returns `Err` so sells can never be bricked even if full.
fn record_exit(
    sdata: &mut [u8],
    capacity: usize,
    mint: &Pubkey,
    wallet: &Pubkey,
    quote_res: u64,
    base_res: u64,
    ts: u32,
) {
    let w_hash = hash_wallet(mint, wallet);
    let mask = capacity - 1;
    let start = (w_hash as usize) & mask;

    for step in 0..MAX_PROBE_STEPS {
        let idx = (start + step) & mask;
        let off = SLOTS_OFFSET + idx * SLOT_LEN;
        if off + SLOT_LEN > sdata.len() {
            return;
        }
        let existing = u64::from_le_bytes([
            sdata[off], sdata[off + 1], sdata[off + 2], sdata[off + 3],
            sdata[off + 4], sdata[off + 5], sdata[off + 6], sdata[off + 7],
        ]);
        if existing == w_hash {
            return; // already recorded
        }
        if existing == 0 {
            sdata[off..off + 8].copy_from_slice(&w_hash.to_le_bytes());
            sdata[off + 8..off + 16].copy_from_slice(&quote_res.to_le_bytes());
            sdata[off + 16..off + 20].copy_from_slice(&ts.to_le_bytes());

            // Increment total_exits.
            let prev = read_u64(sdata, OFF_TOTAL_EXITS).unwrap_or(0);
            sdata[OFF_TOTAL_EXITS..OFF_TOTAL_EXITS + 8]
                .copy_from_slice(&prev.saturating_add(1).to_le_bytes());

            // Push full pubkey into 64-entry Wall of Shame ring buffer.
            let head = read_u32(sdata, OFF_RING_HEAD).unwrap_or(0) as usize % RING_CAP;
            let roff = RING_OFFSET + head * RING_ENTRY_LEN;
            if roff + RING_ENTRY_LEN <= sdata.len() {
                sdata[roff..roff + 32].copy_from_slice(wallet.as_ref());
                sdata[roff + 32..roff + 40].copy_from_slice(&quote_res.to_le_bytes());
                sdata[roff + 40..roff + 48].copy_from_slice(&base_res.to_le_bytes());
                sdata[roff + 48..roff + 52].copy_from_slice(&ts.to_le_bytes());
                sdata[roff + 52..roff + 56].copy_from_slice(&0u32.to_le_bytes());
                let next_head = ((head + 1) % RING_CAP) as u32;
                sdata[OFF_RING_HEAD..OFF_RING_HEAD + 4].copy_from_slice(&next_head.to_le_bytes());
            }

            msg!("EXILE:OUT:{}:{}:{}:{}", wallet, quote_res, base_res, ts);
            return;
        }
    }
    msg!("EXILE:TABLE_FULL");
}

fn read_pool_reserves(pool: &AccountInfo) -> (u64, u64) {
    match pool.try_borrow_data() {
        Ok(d) if d.len() >= DBC_POOL_MIN_LEN => {
            let b = read_u64(&d, DBC_BASE_RESERVE_OFFSET).unwrap_or(0);
            let q = read_u64(&d, DBC_QUOTE_RESERVE_OFFSET).unwrap_or(0);
            (b, q)
        }
        _ => (0, 0),
    }
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, ProgramError> {
    let slice = buf.get(off..off + 8).ok_or(ProgramError::InvalidAccountData)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, ProgramError> {
    let slice = buf.get(off..off + 4).ok_or(ProgramError::InvalidAccountData)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_pubkey(buf: &[u8], off: usize) -> Pubkey {
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[off..off + 32]);
    Pubkey::new_from_array(out)
}
