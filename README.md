# exile-hook

Zero-dependency Solana Token-2022 `TransferHook` used by Mono (`https://getmono.xyz`).

When a wallet exits down to or below the dust threshold (`1,000` tokens by default), it is permanently recorded on-chain for that mint and cannot buy back or receive tokens back. Sells always execute.

## Mainnet Deployment
- Program ID: `96keDHrxeNSXdWzrVfj76Q29JdMFhUy3cR58obQ58yuB`
- Binary: `86 KB` (`sBPFv3`, `ELF_FLAGS=0x3`)
- Website: `https://getmono.xyz`

## Design Properties
- **Zero third-party crates:** depends only on `solana-program = "2.3"`, with `0` `unsafe` blocks.
- **Anti-spoof check:** validates `TransferHookAccount` (TLV type `15`) has `transferring == 1` on both `source` and `destination` token accounts.
- **Owner-level tracking:** tracks the token account `owner` pubkey (bytes `32..64`) per mint.
- **Transfer rules:**
  - Buys into an exited wallet are rejected.
  - Sells always succeed; exiting at or below `dust_threshold` records the exit.
  - Same-owner transfers are allowed; sending to an exited wallet is rejected; draining at or below `dust_threshold` records the exit.
- **Wallet-independent extra metas:** `ExtraAccountMetaList` stores `[StatePDA (writable), Pool (readonly)]`.

## Repository Layout
- `Cargo.toml` - crate manifest (`solana-program = "2.3"`).
- `src/lib.rs` - on-chain program source.
- `.github/workflows/build-sbpfv3.yml` - reproducible `sBPFv3` build and test workflow.
- `test/verify-layout.mjs` - layout and state-machine unit tests.
- `test/devnet-e2e.mjs` - end-to-end integration test script.

## Verify Locally
```bash
node --test test/verify-layout.mjs
```
