// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title SLH-DSA-SHA2-128-24 verifier (NIST SP 800-230, initial public draft of April 2026)
/// @notice Verifies pure-mode SLH-DSA signatures with an empty context string over a 32-byte message, i.e. FIPS 205
///         Algorithm 24 with M' = 0x00 || 0x00 || message, for the limited-signature parameter set
///         SLH-DSA-SHA2-128-24. A key must never sign more than 2^24 messages: ample for a vault root that signs
///         budget changes, freezes and migrations, wrong for anything that signs per payment.
/// @dev Parameters (SP 800-230, Table 1): n = 16, h = 22, d = 1, h' = 22, a = 24, k = 6, lg_w = 2 (w = 4), m = 21,
///      so len1 = 64, len2 = 4 and len = 68.
///        signature  = R (16) || SIG_FORS (k * (1 + a) * n = 2400) || SIG_XMSS ((len + h') * n = 1440) = 3856 bytes
///        public key = PK.seed (16) || PK.root (16) = 32 bytes
///      One hypertree layer means no tree index: the digest is md (18 bytes) || idx_leaf (3 bytes).
///      Hashing, ADRSc layout and memory use follow SlhDsaSha2_128sVerifier; only the constants differ.
///      The parameter set is a draft and may change before NIST finalises SP 800-230.
contract SlhDsaSha2_128_24Verifier is IPQVerifier {
    uint256 private constant PK_BYTES = 32;
    uint256 private constant SIG_BYTES = 3856;

    uint256 private constant FORS_SIG_OFFSET = 16; // after R
    uint256 private constant FORS_TREE_BYTES = 400; // (1 + a) * n
    uint256 private constant XMSS_SIG_OFFSET = 2416; // 16 + 2400
    uint256 private constant WOTS_SIG_BYTES = 1088; // len * n

    // ADRS types (FIPS 205, Section 4.2), already shifted into the type byte of ADRSc.
    uint256 private constant TYPE_TREE = 2 << 96;
    uint256 private constant TYPE_FORS_TREE = 3 << 96;
    uint256 private constant TYPE_FORS_ROOTS = 4 << 96;

    /// @inheritdoc IPQVerifier
    function scheme() external pure returns (bytes32) {
        return keccak256("SLH-DSA-SHA2-128-24");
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
        // MGF1 needs one SHA-256 block for m = 21 bytes; the last 11 output bytes are ignored below.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 digest = uint256(sha256(abi.encodePacked(bytes16(r), bytes16(pkSeed), inner, uint32(0))));

        // digest bytes [0, 18) = md (k * a = 144 bits), [18, 21) = idx_leaf.
        uint256 idxLeaf = (digest >> 88) & 0x3fffff; // 3 bytes mod 2^(h') = 2^22

        (uint256 hb, uint256 tb) = _buffers(pkSeed);
        uint256 sigOffset;
        assembly {
            sigOffset := sig.offset
        }

        bytes32 node = _forsPk(hb, tb, sigOffset, digest, idxLeaf);

        // The only XMSS tree (FIPS 205, Algorithm 13 with d = 1): layer 0, tree 0, key pair idx_leaf.
        uint256 xmssOffset = sigOffset + XMSS_SIG_OFFSET;
        node = _wotsPk(hb, tb, xmssOffset, idxLeaf << 64, node);
        node = _xmssRoot(hb, xmssOffset + WOTS_SIG_BYTES, TYPE_TREE, idxLeaf, node);
        return node == pkRoot;
    }

    // A failed SHA-256 precompile call must abort verification, so the hash loops below revert.
    // forge-lint: disable-start(require-revert-in-loop)

    // ---------------------------------------------------------------------------------------------------------
    // FORS (FIPS 205, Algorithm 17)
    // ---------------------------------------------------------------------------------------------------------

    function _forsPk(uint256 hb, uint256 tb, uint256 sigOffset, uint256 digest, uint256 idxLeaf)
        private
        view
        returns (bytes32)
    {
        // Layer 0, tree 0, key pair idx_leaf.
        uint256 base = idxLeaf << 64;
        for (uint256 i; i < 6; ++i) {
            uint256 idx = (digest >> (232 - 24 * i)) & 0xffffff; // base_2b(md, 24, 6), most significant first
            uint256 treeOffset = sigOffset + FORS_SIG_OFFSET + i * FORS_TREE_BYTES;
            _store(tb, i, _forsTreeRoot(hb, base | TYPE_FORS_TREE, treeOffset, i, idx));
        }
        return _thash(tb, base | TYPE_FORS_ROOTS, 6 * 16);
    }

    /// @dev One FORS tree: leaf F(sk) at height 0, then a = 24 authentication-path levels. The tree index
    ///      i * 2^24 + idx stays below 6 * 2^24, inside its 32-bit ADRS word.
    function _forsTreeRoot(uint256 hb, uint256 base, uint256 treeOffset, uint256 i, uint256 idx)
        private
        view
        returns (bytes32 node)
    {
        assembly {
            let treeIndex := or(shl(24, i), idx) // i * 2^a + indices[i]
            mstore(add(hb, 54), or(base, treeIndex)) // tree height 0
            mstore(
                add(hb, 86),
                and(calldataload(treeOffset), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            )
            if iszero(staticcall(gas(), 0x02, hb, 102, 0x00, 0x20)) { revert(0, 0) }
            node := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
            for { let j := 0 } lt(j, 24) { j := add(j, 1) } {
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

    /// @dev `adrs` carries the key pair with type WOTS_HASH (0); chain and hash fields are zero.
    ///      Digits: base_2b(M, 2, 64), then the checksum (at most 64 * 3 = 192, so len2 * lg_w = 8 bits and no
    ///      shift) split into 4 digits. Chain i runs the hash address from digit_i to w - 2 = 2 (FIPS 205,
    ///      Algorithm 5); the 68 chain ends are compressed with T_len.
    function _wotsPk(uint256 hb, uint256 tb, uint256 wotsOffset, uint256 adrs, bytes32 message)
        private
        view
        returns (bytes32 pk)
    {
        assembly {
            message := shr(128, message) // the 16-byte message as an integer
            let csum := 0
            for { let i := 0 } lt(i, 68) { i := add(i, 1) } {
                let j := 0 // starts at the chain's digit
                switch lt(i, 64)
                case 1 {
                    j := and(shr(sub(126, shl(1, i)), message), 3)
                    csum := add(csum, sub(3, j))
                }
                default {
                    // csum is complete here; shifts 6, 4, 2, 0 for i = 64, 65, 66, 67
                    j := and(shr(sub(134, shl(1, i)), csum), 3)
                }
                mstore(add(hb, 54), or(adrs, shl(32, i))) // chain address i
                mstore(
                    add(hb, 86),
                    and(
                        calldataload(add(wotsOffset, shl(4, i))),
                        0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
                    )
                )
                for {} lt(j, 3) { j := add(j, 1) } {
                    mstore8(add(hb, 85), j) // hash address (j < 4 fits its low byte)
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
            if iszero(staticcall(gas(), 0x02, tb, 1174, 0x00, 0x20)) { revert(0, 0) } // 86 + 68 * 16
            pk := and(mload(0x00), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
        }
    }

    /// @dev `base` carries type TREE on layer 0, tree 0; the key pair field is cleared as FIPS 205 requires.
    function _xmssRoot(uint256 hb, uint256 authOffset, uint256 base, uint256 leaf, bytes32 node)
        private
        view
        returns (bytes32 root)
    {
        assembly {
            root := node
            let index := leaf
            for { let k := 0 } lt(k, 22) { k := add(k, 1) } {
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
            mstore(0x40, add(tb, 1200)) // tb needs 86 + 1088 + 16 bytes of slack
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
