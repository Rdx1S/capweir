// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title SLH-DSA-SHA2-128s verifier (NIST FIPS 205)
/// @notice Verifies pure-mode SLH-DSA signatures with an empty context string over a 32-byte message,
///         i.e. FIPS 205 Algorithm 24 with M' = 0x00 || 0x00 || message. Signatures produced by any FIPS 205
///         implementation (for example noble-post-quantum `slh_dsa_sha2_128s.sign(message, sk)`) verify here.
/// @dev Parameter set SLH-DSA-SHA2-128s (FIPS 205, Table 2): n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14,
///      lg_w = 4 (w = 16), len = 35, m = 30.
///        signature  = R (16) || SIG_FORS (k * (1 + a) * n = 2912) || SIG_HT (d * (len + h') * n = 4928) = 7856 bytes
///        public key = PK.seed (16) || PK.root (16) = 32 bytes
///      Category-1 SHA2 instantiation (FIPS 205, Section 11.2.1):
///        F, H, T_l = Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || M))
///        H_msg     = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 30)
///      ADRSc is the 22-byte compressed address ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]. It is kept as a
///      176-bit word: layer(8) | tree(64) | type(8) | keypair(32) | chain-or-height(32) | hash-or-index(32).
///
///      Memory: two scratch buffers share the 64-byte prefix PK.seed || 0^48 (exactly one SHA-256 block).
///        hb: prefix || ADRSc || up to 32 message bytes   (F and H)
///        tb: prefix || ADRSc || up to 35 * 16 bytes      (T_len over WOTS chain ends, T_k over FORS roots)
///      ADRSc is written with one mstore at offset 54, so the word's 10 leading zero bytes land on the zero
///      padding (bytes 54..63) and the message area starting at byte 86 is never touched.
///
///      n-byte values travel as bytes32 words holding the value in the high 16 bytes and zeros in the low 16.
contract SlhDsaSha2_128sVerifier is IPQVerifier {
    uint256 private constant PK_BYTES = 32;
    uint256 private constant SIG_BYTES = 7856;

    uint256 private constant FORS_SIG_OFFSET = 16; // after R
    uint256 private constant FORS_TREE_BYTES = 208; // (1 + a) * n
    uint256 private constant HT_SIG_OFFSET = 2928; // 16 + 2912
    uint256 private constant XMSS_SIG_BYTES = 704; // (len + h') * n
    uint256 private constant WOTS_SIG_BYTES = 560; // len * n

    // ADRS types (FIPS 205, Section 4.2), already shifted into the type byte of ADRSc.
    uint256 private constant TYPE_TREE = 2 << 96;
    uint256 private constant TYPE_FORS_TREE = 3 << 96;
    uint256 private constant TYPE_FORS_ROOTS = 4 << 96;

    /// @inheritdoc IPQVerifier
    function scheme() external pure returns (bytes32) {
        return keccak256("SLH-DSA-SHA2-128s");
    }

    /// @inheritdoc IPQVerifier
    function verify(bytes calldata pk, bytes32 message, bytes calldata sig) external view returns (bool) {
        if (pk.length != PK_BYTES || sig.length != SIG_BYTES) return false;

        bytes32 pkSeed = bytes32(pk[0:16]);
        bytes32 pkRoot = bytes32(pk[16:32]);

        // H_msg with M' = toByte(0, 1) || toByte(|ctx| = 0, 1) || message.
        bytes32 r = bytes32(sig[0:16]);
        // n-byte values live in the high 16 bytes of each word, so bytes16(...) drops only zero padding.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes32 inner = sha256(abi.encodePacked(bytes16(r), bytes16(pkSeed), bytes16(pkRoot), uint16(0), message));
        // MGF1 needs one SHA-256 block for m = 30 bytes; the last two output bytes are ignored below.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 digest = uint256(sha256(abi.encodePacked(bytes16(r), bytes16(pkSeed), inner, uint32(0))));

        // digest bytes [0, 21) = md (k * a = 168 bits), [21, 28) = idx_tree, [28, 30) = idx_leaf.
        uint256 idxTree = (digest >> 32) & 0x3fffffffffffff; // 7 bytes mod 2^(h - h') = 2^54
        uint256 idxLeaf = (digest >> 16) & 0x1ff; // 2 bytes mod 2^(h') = 2^9

        (uint256 hb, uint256 tb) = _buffers(pkSeed);
        uint256 sigOffset;
        assembly {
            sigOffset := sig.offset
        }

        bytes32 node = _forsPk(hb, tb, sigOffset, digest, idxTree, idxLeaf);

        // Hypertree (FIPS 205, Algorithm 13).
        uint256 tree = idxTree;
        uint256 leaf = idxLeaf;
        for (uint256 layer; layer < 7; ++layer) {
            uint256 xmssOffset = sigOffset + HT_SIG_OFFSET + layer * XMSS_SIG_BYTES;
            uint256 layerTree = (layer << 168) | (tree << 104);
            node = _wotsPk(hb, tb, xmssOffset, layerTree | (leaf << 64), node);
            node = _xmssRoot(hb, xmssOffset + WOTS_SIG_BYTES, layerTree | TYPE_TREE, leaf, node);
            leaf = tree & 0x1ff;
            tree >>= 9;
        }
        return node == pkRoot;
    }

    // A failed SHA-256 precompile call must abort verification, so the hash loops below revert.
    // forge-lint: disable-start(require-revert-in-loop)

    // ---------------------------------------------------------------------------------------------------------
    // FORS (FIPS 205, Algorithm 17)
    // ---------------------------------------------------------------------------------------------------------

    function _forsPk(uint256 hb, uint256 tb, uint256 sigOffset, uint256 digest, uint256 idxTree, uint256 idxLeaf)
        private
        view
        returns (bytes32)
    {
        // Layer 0, tree address idx_tree, key pair idx_leaf.
        uint256 base = (idxTree << 104) | (idxLeaf << 64);
        for (uint256 i; i < 14; ++i) {
            uint256 idx = (digest >> (244 - 12 * i)) & 0xfff; // base_2b(md, 12, 14), most significant first
            uint256 treeOffset = sigOffset + FORS_SIG_OFFSET + i * FORS_TREE_BYTES;
            _store(tb, i, _forsTreeRoot(hb, base | TYPE_FORS_TREE, treeOffset, i, idx));
        }
        return _thash(tb, base | TYPE_FORS_ROOTS, 14 * 16);
    }

    /// @dev One FORS tree: leaf F(sk) at height 0, then a = 12 authentication-path levels.
    function _forsTreeRoot(uint256 hb, uint256 base, uint256 treeOffset, uint256 i, uint256 idx)
        private
        view
        returns (bytes32 node)
    {
        assembly {
            let treeIndex := or(shl(12, i), idx) // i * 2^a + indices[i]
            mstore(add(hb, 54), or(base, treeIndex)) // tree height 0
            mstore(
                add(hb, 86),
                and(calldataload(treeOffset), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            )
            if iszero(staticcall(gas(), 0x02, hb, 102, 0x00, 0x20)) { revert(0, 0) }
            node := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                let auth :=
                    and(
                        calldataload(add(treeOffset, add(16, shl(4, j)))),
                        0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
                    )
                treeIndex := shr(1, treeIndex) // treeIndex / 2 or (treeIndex - 1) / 2
                mstore(add(hb, 54), or(or(base, shl(32, add(j, 1))), treeIndex))
                switch and(shr(j, idx), 1)
                case 0 {
                    mstore(add(hb, 86), node)
                    mstore(add(hb, 102), auth)
                }
                default {
                    mstore(add(hb, 86), auth)
                    mstore(add(hb, 102), node)
                }
                if iszero(staticcall(gas(), 0x02, hb, 118, 0x00, 0x20)) { revert(0, 0) }
                node := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // WOTS+ and XMSS (FIPS 205, Algorithms 8 and 11)
    // ---------------------------------------------------------------------------------------------------------

    /// @dev `adrs` carries layer, tree and key pair with type WOTS_HASH (0); chain and hash fields are zero.
    ///      Digits: base_2b(M, 4, 32), then the checksum csum << 4 split into 3 digits. Chain i runs the hash
    ///      address from digit_i to 14 (FIPS 205, Algorithm 5); the 35 chain ends are compressed with T_len.
    function _wotsPk(uint256 hb, uint256 tb, uint256 wotsOffset, uint256 adrs, bytes32 message)
        private
        view
        returns (bytes32 pk)
    {
        assembly {
            message := shr(128, message) // the 16-byte message as an integer
            let csum := 0
            for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                let j := 0 // starts at the chain's digit
                switch lt(i, 32)
                case 1 {
                    j := and(shr(sub(124, shl(2, i)), message), 0xf)
                    csum := add(csum, sub(15, j))
                }
                default {
                    // csum is complete here; shifts 12, 8, 4 of (csum << 4) for i = 32, 33, 34
                    j := and(shr(sub(140, shl(2, i)), shl(4, csum)), 0xf)
                }
                mstore(add(hb, 54), or(adrs, shl(32, i))) // chain address i
                mstore(
                    add(hb, 86),
                    and(
                        calldataload(add(wotsOffset, shl(4, i))),
                        0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
                    )
                )
                for {} lt(j, 15) { j := add(j, 1) } {
                    mstore8(add(hb, 85), j) // hash address (j < 16 fits its low byte)
                    // The digest lands on the message slot: F reads 102 bytes, so only its first 16 bytes
                    // (Trunc_n) feed the next step and the other 16 fall outside the input.
                    if iszero(staticcall(gas(), 0x02, hb, 102, add(hb, 86), 0x20)) { revert(0, 0) }
                }
                mstore(
                    add(tb, add(86, shl(4, i))),
                    and(mload(add(hb, 86)), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
                )
            }
            mstore(add(tb, 54), or(adrs, 0x1000000000000000000000000)) // type WOTS_PK = 1 << 96
            if iszero(staticcall(gas(), 0x02, tb, 646, 0x00, 0x20)) { revert(0, 0) } // 86 + 35 * 16
            pk := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
        }
    }

    /// @dev `base` carries layer and tree with type TREE; the key pair field is cleared as FIPS 205 requires.
    function _xmssRoot(uint256 hb, uint256 authOffset, uint256 base, uint256 leaf, bytes32 node)
        private
        view
        returns (bytes32 root)
    {
        assembly {
            root := node
            let index := leaf
            for { let k := 0 } lt(k, 9) { k := add(k, 1) } {
                let auth :=
                    and(
                        calldataload(add(authOffset, shl(4, k))),
                        0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
                    )
                index := shr(1, index)
                mstore(add(hb, 54), or(or(base, shl(32, add(k, 1))), index))
                switch and(shr(k, leaf), 1)
                case 0 {
                    mstore(add(hb, 86), root)
                    mstore(add(hb, 102), auth)
                }
                default {
                    mstore(add(hb, 86), auth)
                    mstore(add(hb, 102), root)
                }
                if iszero(staticcall(gas(), 0x02, hb, 118, 0x00, 0x20)) { revert(0, 0) }
                root := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            }
        }
    }

    // forge-lint: disable-end(require-revert-in-loop)

    // ---------------------------------------------------------------------------------------------------------
    // Tweakable hashes over the SHA-256 precompile
    // ---------------------------------------------------------------------------------------------------------

    function _buffers(bytes32 pkSeed) private pure returns (uint256 hb, uint256 tb) {
        assembly {
            hb := mload(0x40)
            tb := add(hb, 160) // hb needs 86 + 32 + 16 bytes of slack
            mstore(0x40, add(tb, 704)) // tb needs 86 + 560 + 16 bytes of slack
            mstore(hb, pkSeed) // PK.seed || 16 zero bytes
            mstore(add(hb, 32), 0)
            mstore(tb, pkSeed)
            mstore(add(tb, 32), 0)
        }
    }

    /// @dev T_l over `len` message bytes already stored in tb at offset 86.
    function _thash(uint256 tb, uint256 adrs, uint256 len) private view returns (bytes32 out) {
        assembly {
            mstore(add(tb, 54), adrs)
            if iszero(staticcall(gas(), 0x02, tb, add(86, len), 0x00, 0x20)) { revert(0, 0) }
            out := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
        }
    }

    /// @dev Stores the i-th n-byte value of a T_l input. Writes run in increasing i, so each mstore's zero tail is
    ///      overwritten by the next value.
    function _store(uint256 tb, uint256 i, bytes32 value) private pure {
        assembly {
            mstore(add(tb, add(86, shl(4, i))), value)
        }
    }
}
