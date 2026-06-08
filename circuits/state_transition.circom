pragma circom 2.1.6;

// circomlib templates. Resolved via the include path `-l node_modules`,
// i.e. these live under node_modules/circomlib/circuits/*.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";

/*
 * MerkleTreeInclusionProof
 * ------------------------
 * Proves that `leaf` sits in a Poseidon Merkle tree whose root is `root`.
 *
 * For each level we hash the current node together with its sibling. The
 * `pathIndices` bit selects ordering: 0 => current node is the left child,
 * 1 => current node is the right child. We use a MultiMux1 to swap the
 * (left, right) pair without leaking branching into the constraint system.
 *
 * This is the same template used by zk-vote's vote.circom; a rollup reuses
 * Poseidon Merkle inclusion to prove and update account leaves.
 */
template MerkleTreeInclusionProof(DEPTH) {
    signal input leaf;                  // node being proven
    signal input pathElements[DEPTH];   // sibling hash at each level
    signal input pathIndices[DEPTH];    // 0/1 position bit at each level
    signal output root;                 // computed Merkle root

    component hashers[DEPTH];
    component mux[DEPTH];

    signal levelHashes[DEPTH + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < DEPTH; i++) {
        // pathIndices[i] must be a boolean (0 or 1).
        pathIndices[i] * (1 - pathIndices[i]) === 0;

        // Order the (current, sibling) pair according to the position bit.
        // mux.out[0] = left input to the hash, mux.out[1] = right input.
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== levelHashes[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== levelHashes[i];
        mux[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== mux[i].out[0];
        hashers[i].inputs[1] <== mux[i].out[1];

        levelHashes[i + 1] <== hashers[i].out;
    }

    root <== levelHashes[DEPTH];
}

/*
 * LeafHash
 * --------
 * An account leaf commits to (pubkey, balance, nonce). We hash those three
 * fields with Poseidon to get the value stored in the state tree. Binding the
 * nonce in keeps replayed transfers from colliding on the same leaf.
 */
template LeafHash() {
    signal input pubkey;
    signal input balance;
    signal input nonce;
    signal output out;

    component h = Poseidon(3);
    h.inputs[0] <== pubkey;
    h.inputs[1] <== balance;
    h.inputs[2] <== nonce;
    out <== h.out;
}

/*
 * ApplyTransfer
 * -------------
 * Applies a single transfer to an intermediate state root.
 *
 * Given the *current* root `oldRoot`, the sender's account (pubkey/balance/
 * nonce + Merkle path) and the recipient's account (pubkey/balance + Merkle
 * path), it proves — in zero knowledge — that:
 *
 *   1. The sender leaf `H(senderPk, senderBal, senderNonce)` is a member of
 *      the tree rooted at `oldRoot`.
 *   2. The sender holds at least `amount` (no overdraft).
 *   3. Debiting the sender by `amount` (and bumping their nonce) yields an
 *      intermediate root `midRoot` along the *same* Merkle path.
 *   4. The recipient leaf is a member of `midRoot`, and crediting them by
 *      `amount` produces `newRoot` along the recipient's path.
 *
 * The output `newRoot` is the state root after this transfer has been applied.
 * Chaining ApplyTransfer components batches multiple transfers.
 */
template ApplyTransfer(DEPTH) {
    // ---- The root this transfer is applied on top of ----
    signal input oldRoot;

    // ---- Sender witness ----
    signal input senderPubkey;
    signal input senderBalance;          // balance BEFORE the debit
    signal input senderNonce;            // nonce BEFORE the bump
    signal input senderPathElements[DEPTH];
    signal input senderPathIndices[DEPTH];

    // ---- Recipient witness ----
    signal input recipientPubkey;
    signal input recipientBalance;       // balance BEFORE the credit
    signal input recipientNonce;
    signal input recipientPathElements[DEPTH];
    signal input recipientPathIndices[DEPTH];

    // ---- Transfer amount ----
    signal input amount;

    // ---- Output: state root after applying this transfer ----
    signal output newRoot;

    // (1) Sender's CURRENT leaf must be in `oldRoot`.
    component senderOldLeaf = LeafHash();
    senderOldLeaf.pubkey <== senderPubkey;
    senderOldLeaf.balance <== senderBalance;
    senderOldLeaf.nonce <== senderNonce;

    component senderOldTree = MerkleTreeInclusionProof(DEPTH);
    senderOldTree.leaf <== senderOldLeaf.out;
    for (var i = 0; i < DEPTH; i++) {
        senderOldTree.pathElements[i] <== senderPathElements[i];
        senderOldTree.pathIndices[i] <== senderPathIndices[i];
    }
    oldRoot === senderOldTree.root;

    // (2) No overdraft: senderBalance >= amount. Range-bound to 64 bits so the
    //     subtraction can't wrap around the field.
    component bal = LessEqThan(64);
    bal.in[0] <== amount;
    bal.in[1] <== senderBalance;
    bal.out === 1;

    // (3) Debit the sender and bump the nonce; recompute along the same path
    //     to get the intermediate root.
    signal senderNewBalance;
    senderNewBalance <== senderBalance - amount;

    component senderNewLeaf = LeafHash();
    senderNewLeaf.pubkey <== senderPubkey;
    senderNewLeaf.balance <== senderNewBalance;
    senderNewLeaf.nonce <== senderNonce + 1;

    component senderNewTree = MerkleTreeInclusionProof(DEPTH);
    senderNewTree.leaf <== senderNewLeaf.out;
    for (var i = 0; i < DEPTH; i++) {
        senderNewTree.pathElements[i] <== senderPathElements[i];
        senderNewTree.pathIndices[i] <== senderPathIndices[i];
    }
    signal midRoot;
    midRoot <== senderNewTree.root;

    // (4) Recipient's CURRENT leaf must be in `midRoot` (post-debit tree).
    component recipientOldLeaf = LeafHash();
    recipientOldLeaf.pubkey <== recipientPubkey;
    recipientOldLeaf.balance <== recipientBalance;
    recipientOldLeaf.nonce <== recipientNonce;

    component recipientOldTree = MerkleTreeInclusionProof(DEPTH);
    recipientOldTree.leaf <== recipientOldLeaf.out;
    for (var i = 0; i < DEPTH; i++) {
        recipientOldTree.pathElements[i] <== recipientPathElements[i];
        recipientOldTree.pathIndices[i] <== recipientPathIndices[i];
    }
    midRoot === recipientOldTree.root;

    // Credit the recipient; recompute to obtain the post-transfer root.
    signal recipientNewBalance;
    recipientNewBalance <== recipientBalance + amount;

    component recipientNewLeaf = LeafHash();
    recipientNewLeaf.pubkey <== recipientPubkey;
    recipientNewLeaf.balance <== recipientNewBalance;
    recipientNewLeaf.nonce <== recipientNonce;

    component recipientNewTree = MerkleTreeInclusionProof(DEPTH);
    recipientNewTree.leaf <== recipientNewLeaf.out;
    for (var i = 0; i < DEPTH; i++) {
        recipientNewTree.pathElements[i] <== recipientPathElements[i];
        recipientNewTree.pathIndices[i] <== recipientPathIndices[i];
    }
    newRoot <== recipientNewTree.root;
}

/*
 * StateTransition
 * ---------------
 * The rollup's core validity circuit. It batches BATCH transfers, threading
 * each transfer's output root into the next transfer's input root, so the
 * whole batch atomically moves the state from `oldRoot` to `newRoot`.
 *
 * It also recomputes `batchHash` from the per-transfer data and constrains it
 * to the public `batchHash` signal. This is the *public-input binding* that a
 * weak rollup forgets: it ties the proof to the exact set of transfers posted
 * on-chain. Without it (see contracts/src/Rollup.sol) a verifier can be made
 * to accept a `newRoot` that the posted calldata never actually produced.
 *
 * Public signal order (the order snarkjs emits for public.json and the
 * generated Solidity verifier's `input[]` array):
 *
 *   [0] oldRoot     state root the batch starts from
 *   [1] newRoot     state root the batch transitions to
 *   [2] batchHash   commitment to the batched transfers
 */
template StateTransition(DEPTH, BATCH) {
    // ---- Public inputs ----
    signal input oldRoot;
    signal input newRoot;
    signal input batchHash;

    // ---- Private witness: one bundle of fields per transfer ----
    signal input senderPubkey[BATCH];
    signal input senderBalance[BATCH];
    signal input senderNonce[BATCH];
    signal input senderPathElements[BATCH][DEPTH];
    signal input senderPathIndices[BATCH][DEPTH];

    signal input recipientPubkey[BATCH];
    signal input recipientBalance[BATCH];
    signal input recipientNonce[BATCH];
    signal input recipientPathElements[BATCH][DEPTH];
    signal input recipientPathIndices[BATCH][DEPTH];

    signal input amount[BATCH];

    // Roots threaded through the batch: roots[0] = oldRoot, roots[BATCH] = newRoot.
    signal roots[BATCH + 1];
    roots[0] <== oldRoot;

    component xfer[BATCH];
    // batchHash is folded incrementally: acc[0] = 0, then for each transfer
    // acc[k+1] = Poseidon(acc[k], senderPk, recipientPk, amount).
    component fold[BATCH];
    signal acc[BATCH + 1];
    acc[0] <== 0;

    for (var t = 0; t < BATCH; t++) {
        xfer[t] = ApplyTransfer(DEPTH);
        xfer[t].oldRoot <== roots[t];
        xfer[t].senderPubkey <== senderPubkey[t];
        xfer[t].senderBalance <== senderBalance[t];
        xfer[t].senderNonce <== senderNonce[t];
        xfer[t].recipientPubkey <== recipientPubkey[t];
        xfer[t].recipientBalance <== recipientBalance[t];
        xfer[t].recipientNonce <== recipientNonce[t];
        xfer[t].amount <== amount[t];
        for (var i = 0; i < DEPTH; i++) {
            xfer[t].senderPathElements[i] <== senderPathElements[t][i];
            xfer[t].senderPathIndices[i] <== senderPathIndices[t][i];
            xfer[t].recipientPathElements[i] <== recipientPathElements[t][i];
            xfer[t].recipientPathIndices[i] <== recipientPathIndices[t][i];
        }
        roots[t + 1] <== xfer[t].newRoot;

        // Fold this transfer into the running batch commitment.
        fold[t] = Poseidon(4);
        fold[t].inputs[0] <== acc[t];
        fold[t].inputs[1] <== senderPubkey[t];
        fold[t].inputs[2] <== recipientPubkey[t];
        fold[t].inputs[3] <== amount[t];
        acc[t + 1] <== fold[t].out;
    }

    // The batch must transition exactly to the public newRoot ...
    newRoot === roots[BATCH];
    // ... and the public batchHash must commit to the exact transfers applied.
    batchHash === acc[BATCH];
}

/*
 * Main component.
 *
 * DEPTH = 20 supports up to 2^20 ≈ 1,048,576 accounts. BATCH = 2 keeps the
 * circuit tractable for a demo while still exercising root-threading and the
 * batch-hash binding.
 */
component main {public [oldRoot, newRoot, batchHash]} = StateTransition(20, 2);
