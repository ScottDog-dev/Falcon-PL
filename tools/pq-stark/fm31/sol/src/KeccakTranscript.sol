// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {KoalaBear} from "./KoalaBear.sol";

/// @title KeccakTranscript matching Plonky3 SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>
library KeccakTranscript {
    struct State {
        bytes inputBuf;
        bytes32 outputWord;
        uint8 outputLen; // remaining bytes in outputWord, popped from MSB? NO: popped from back (index outputLen - 1)
    }

    function init(bytes memory initialState) internal pure returns (State memory st) {
        st.inputBuf = initialState;
        st.outputLen = 0;
    }

    function observeBytes32(State memory st, bytes32 h) internal pure {
        st.outputLen = 0;
        st.inputBuf = bytes.concat(st.inputBuf, h);
    }

    function observeBytes(State memory st, bytes memory data) internal pure {
        if (data.length > 0) {
            st.outputLen = 0;
            st.inputBuf = bytes.concat(st.inputBuf, data);
        }
    }

    function observeF(State memory st, uint256 x) internal pure {
        st.outputLen = 0;
        bytes4 le = bytes4(
            uint32(
                ((x & 0xff) << 24) |
                (((x >> 8) & 0xff) << 16) |
                (((x >> 16) & 0xff) << 8) |
                ((x >> 24) & 0xff)
            )
        );
        st.inputBuf = bytes.concat(st.inputBuf, le);
    }

    function observeEF(State memory st, uint256 ef) internal pure {
        observeF(st, ef & 0xffffffff);
        observeF(st, (ef >> 32) & 0xffffffff);
        observeF(st, (ef >> 64) & 0xffffffff);
        observeF(st, (ef >> 96) & 0xffffffff);
        observeF(st, (ef >> 128) & 0xffffffff);
    }

    function _flush(State memory st) private pure {
        bytes32 h = keccak256(st.inputBuf);
        st.inputBuf = abi.encodePacked(h);
        st.outputWord = h;
        st.outputLen = 32;
    }

    /// @notice HashChallenger::sample() pops from the BACK of output_buffer (index outputLen - 1)
    function sampleU8(State memory st) internal pure returns (uint8) {
        if (st.outputLen == 0) {
            _flush(st);
        }
        st.outputLen -= 1;
        return uint8(st.outputWord[st.outputLen]);
    }

    function sampleU32LE(State memory st) internal pure returns (uint32) {
        uint32 b0 = uint32(sampleU8(st));
        uint32 b1 = uint32(sampleU8(st));
        uint32 b2 = uint32(sampleU8(st));
        uint32 b3 = uint32(sampleU8(st));
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
    }

    function sampleF(State memory st) internal pure returns (uint256) {
        while (true) {
            uint256 v = uint256(sampleU32LE(st)) & 0x7fffffff;
            if (v < KoalaBear.P) return v;
        }
        revert();
    }

    function sampleEF(State memory st) internal pure returns (uint256) {
        uint256 c0 = sampleF(st);
        uint256 c1 = sampleF(st);
        uint256 c2 = sampleF(st);
        uint256 c3 = sampleF(st);
        uint256 c4 = sampleF(st);
        return KoalaBear.packEF(c0, c1, c2, c3, c4);
    }

    function sampleBits(State memory st, uint256 bits) internal pure returns (uint256) {
        uint256 w = uint256(sampleU32LE(st));
        return w & ((1 << bits) - 1);
    }

    function checkWitness(State memory st, uint256 powBits, uint256 witness) internal pure returns (bool) {
        if (powBits == 0) return witness == 0;
        // SerializingChallenger32::check_witness: squeeze() discards 1 byte, observe(witness), sample_bits(powBits) == 0
        sampleU8(st);
        observeF(st, witness);
        return sampleBits(st, powBits) == 0;
    }
}
