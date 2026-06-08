# ZK-ROLLUP-RAIDER

![CI](https://github.com/loxlid/zk-rollup-raider/actions/workflows/ci.yml/badge.svg) ![Circom](https://img.shields.io/badge/Circom-2.1.9-1f6feb) ![Solidity](https://img.shields.io/badge/Solidity-0.8.20-363636?logo=solidity&logoColor=white) ![Foundry](https://img.shields.io/badge/Foundry-tested-success) ![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

A minimal **zk-rollup core** plus an **attack simulator**. The rollup batches token transfers off-chain, transitions a **Poseidon Merkle state root** from `oldRoot` to `newRoot`, and posts a **Groth16 validity proof**. The simulator demonstrates how a rollup that verifies a *valid* proof but forgets to *bind* it to the live state can be drained — and shows the two-line fix.

> 🧪 **Educational / intentionally-vulnerable.** `Rollup.sol` is broken on purpose. This repo exists to teach two classic rollup bugs and is not production code. See the disclaimer at the bottom.

---

## What is a zk-rollup?

A zk-rollup keeps all account balances in a Merkle tree off-chain and stores only the tree's **root** on L1. To process transactions an operator:

1. Takes the live state root (`oldRoot`).
2. Applies a batch of transfers off-chain, producing a new tree and `newRoot`.
3. Generates a zk-SNARK proving "applying these transfers to `oldRoot` yields `newRoot` and every transfer was valid (no overdrafts, correct signatures, etc.)".
4. Posts `(oldRoot, newRoot, batchHash, proof)` to the L1 contract, which verifies the proof and advances its stored root to `newRoot`.

The chain never re-executes the transfers; it trusts the proof. That is the whole point — and also the whole attack surface. A SNARK proof only attests to what the *circuit* constrains, and the contract is responsible for binding the proof's public inputs to reality.

---

## The state-transition circuit (`circuits/state_transition.circom`)

`state_transition.circom` (Circom 2.1.6, `DEPTH=20`, `BATCH=2`) proves a batched transfer:

- **`MerkleTreeInclusionProof`** — the same Poseidon Merkle inclusion template used in `zk-vote`; proves a leaf sits under a root.
- **`LeafHash`** — an account leaf is `Poseidon(pubkey, balance, nonce)`.
- **`ApplyTransfer`** — for one transfer it proves: (1) the sender's current leaf is in `oldRoot`, (2) `balance >= amount` (no overdraft, range-checked), (3) debiting the sender and bumping their nonce yields an intermediate root along the same path, (4) the recipient's leaf is in that intermediate root and crediting them yields the next root.
- **`StateTransition`** — chains `BATCH` transfers, threading each output root into the next input root, so `roots[0] = oldRoot` and `roots[BATCH] = newRoot`. It also folds each transfer into a running `batchHash` and constrains it to the public `batchHash` signal.

Public signals (the exact order the Solidity verifier consumes):

- `[0] oldRoot` — state root the batch starts from
- `[1] newRoot` — state root the batch transitions to
- `[2] batchHash` — commitment to the batched transfers

That `batchHash` binding is the circuit half of "the proof is about *this* batch." The contract has to do the other half.

---

## The two attack classes

### 1. Invalid-state-transition (unbound `oldRoot`)

A SNARK for this circuit only proves the transition is *internally consistent*: "from `oldRoot`, these transfers give `newRoot`." Nothing forces `oldRoot` to be the **live** root. An attacker spins up a throwaway sandbox state where they minted themselves a fortune, generates a perfectly valid proof for `(sandboxRoot -> richRoot)`, and submits it. If the contract doesn't check `oldRoot == currentRoot`, it accepts the proof and overwrites the live root with `richRoot`. The attacker now owns a state the real rollup never produced.

### 2. Forced inclusion / unbound `batchHash`

Even with a correct `oldRoot`, if the contract accepts a caller-supplied `batchHash` without tying it to the actual transfer data posted on-chain, the proof attests to *some* batch, not *the posted* batch. There is no data-availability or inclusion guarantee: an operator can prove one thing and post another, censoring or rewriting which transfers "happened."

---

## Vulnerable vs. secure

`src/Rollup.sol` (**VULNERABLE**):

- Verifies the Groth16 proof. ✅
- **VULN:** never checks `oldRoot == currentRoot` — accepts any valid transition on top of any root.
- **VULN:** forwards `batchHash` to the verifier but never binds it to posted transfer data.

`src/SecureRollup.sol` (**FIXED**):

- **Fix #1 — state continuity:** `require(oldRoot == currentRoot)` (`StaleRoot` / "stale oldRoot"). A proof is only valid as a continuation of the live state, so a fabricated sandbox transition is rejected.
- **Fix #2 — data binding:** the caller posts the raw `Transfer[]`; the contract recomputes the batch commitment (`computeBatchHash`) and requires it to equal the proven `batchHash` (`BatchHashMismatch`).

`test/Raid.t.sol` proves both with a steerable `MockVerifier` (the real proof system is exercised off-chain via snarkjs):

- `test_Attack_VulnerableAcceptsForgedTransition` — attacker finalizes an arbitrary `newRoot` crediting themselves; `currentRoot` jumps to it. **Attack succeeds.**
- `test_Attack_VulnerableOverwritesLiveState` — forged batch clobbers legitimately advanced state.
- `test_Defense_SecureRejectsForgedTransition` — the same forged submit **reverts** with `StaleRoot`.
- `test_Defense_SecureRejectsBatchHashMismatch` — mismatched transfer data reverts.
- Honest-path tests — valid sequential batches succeed and chain the root forward on both contracts.

---

## Build & test

### Contracts (Foundry)

```bash
cd contracts
forge install foundry-rs/forge-std   # if lib/forge-std isn't present
forge build
forge test -vvv
```

All 10 tests pass. They use a `MockVerifier`, so the rollup's continuity and binding logic is exercised without needing a real proof — which is exactly the threat model (a *valid* proof plus a *missing* contract check).

### Circuit + proof pipeline

```bash
npm install                  # circomlib + snarkjs + circom_tester
npm run build                # compile → powers of tau → groth16 setup → export Verifier.sol
npm run prove                # build a witness + proof from inputs/input.example.json
npm run verify               # snarkjs groth16 verify (off-chain sanity check)
```

`npm run build` regenerates `contracts/src/Verifier.sol` from your trusted setup. Rebuild the contracts afterwards so the deployed verifier matches your keys.

---

## Repository layout

```
zk-rollup-raider/
├── circuits/
│   └── state_transition.circom   batched-transfer state-transition circuit (Poseidon, depth 20, batch 2)
├── contracts/                    Foundry project
│   ├── foundry.toml
│   ├── src/
│   │   ├── Rollup.sol            VULNERABLE: oldRoot not bound to currentRoot
│   │   ├── SecureRollup.sol      FIXED: state continuity + data binding
│   │   └── interfaces/
│   │       └── IVerifier.sol     verifyProof ABI (3 public signals)
│   └── test/
│       └── Raid.t.sol            attack + defense + honest-path tests
├── scripts/
│   └── build.sh                  circom compile → ptau → groth16 setup → export verifier
├── inputs/
│   └── input.example.json        sample prover input
├── package.json
├── .env.example
├── .gitignore
└── LICENSE                       MIT © Loxee
```

---

## Disclaimer

This is an **educational, intentionally-vulnerable** project for legitimate security research and learning. `Rollup.sol` contains deliberate bugs (clearly flagged with `VULN:` in NatSpec) so the failure modes can be studied and the fixes contrasted. The rollup, the circuit, and the attacks are the author's own and run entirely in local tests and simulation. **Do not deploy `Rollup.sol`, or any unaudited rollup, to a live network.** Real rollups need a multi-party trusted setup, signature verification, fee accounting, forced-transaction queues, fraud/validity windows, and a professional audit.

## Tech stack

**Circuit:** Circom 2.1 · circomlib (Poseidon, comparators, mux) · Groth16 · snarkjs
**Contracts:** Solidity 0.8.20 · Foundry · BN254 pairing verifier

## License

MIT © Loxee
