// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.28;

/// @dev Stands in for a PQOwner in tests that are not about its key: one fixed signature is good for every message,
///      and every other gets `refusal`. What a signature covers (the Safe, the nonce, the deadline) needs a real key.
contract FixedSigner {
    bytes public constant SIGNATURE = "the key's signature";
    bytes4 internal immutable _refusal;

    constructor(bytes4 refusal) {
        _refusal = refusal;
    }

    function isValidSignature(bytes32, bytes calldata signature) external view returns (bytes4) {
        return keccak256(signature) == keccak256(SIGNATURE) ? bytes4(0x1626ba7e) : _refusal;
    }

    function isValidSignature(bytes calldata, bytes calldata signature) external view returns (bytes4) {
        return keccak256(signature) == keccak256(SIGNATURE) ? bytes4(0x20c13b0b) : _refusal;
    }
}

/// @dev How an OddSigner answers one form of isValidSignature, whatever the message and the signature.
enum Answer {
    Refuses, // 0xffffffff in one word: what a PQOwner answers to a signature that is not its key's
    Accepts, // the form's magic value, even to an empty signature
    Reverts, // with no data, as a contract without that form does
    RevertsWithAWord, // reverts with 32 bytes of data
    FourBytes, // the refusal, not padded to a word
    TwoWords // the refusal, and a word more
}

/// @dev An account that answers each form of ERC-1271 in a way of its own: isValidSignature(bytes32,bytes), which
///      Safe calls from v1.5.0, and isValidSignature(bytes,bytes), which it calls up to v1.4.1.
contract OddSigner {
    Answer internal immutable _current;
    Answer internal immutable _legacy;

    constructor(Answer current, Answer legacy) {
        _current = current;
        _legacy = legacy;
    }

    function isValidSignature(bytes32, bytes calldata) external view {
        _answer(_current, 0x1626ba7e);
    }

    function isValidSignature(bytes calldata, bytes calldata) external view {
        _answer(_legacy, 0x20c13b0b);
    }

    function _answer(Answer answer, bytes4 magic) private pure {
        bytes32 word = answer == Answer.Accepts ? bytes32(magic) : bytes32(bytes4(0xffffffff));
        uint256 size = 32;
        if (answer == Answer.Reverts) size = 0;
        else if (answer == Answer.FourBytes) size = 4;
        else if (answer == Answer.TwoWords) size = 64;
        bool reverts = answer == Answer.Reverts || answer == Answer.RevertsWithAWord;
        assembly ("memory-safe") {
            mstore(0x00, word)
            mstore(0x20, 0)
            if reverts { revert(0x00, size) }
            return(0x00, size)
        }
    }
}

/// @dev As much of a Safe as the escape hatch asks about, with owners that no module changes: it answers false,
///      as a Safe does when the transaction a module asked for fails.
contract StubbornSafe {
    address[] internal _owners;

    constructor(address[] memory owners) {
        _owners = owners;
    }

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    function isOwner(address account) external view returns (bool) {
        for (uint256 i; i < _owners.length; ++i) {
            if (_owners[i] == account) return true;
        }
        return false;
    }

    function execTransactionFromModule(address, uint256, bytes calldata, uint8) external pure returns (bool) {
        return false;
    }
}
