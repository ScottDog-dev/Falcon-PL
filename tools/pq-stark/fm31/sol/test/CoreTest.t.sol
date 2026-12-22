// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {KoalaBear} from "../src/KoalaBear.sol";
import {KeccakTranscript} from "../src/KeccakTranscript.sol";

contract CoreTest {
    function testKoalaBearField() public pure {
        uint256 a = 123456789;
        uint256 b = 987654321;
        require(KoalaBear.fMul(a, KoalaBear.fInv(a)) == 1, "fInv");
        require(KoalaBear.fAdd(KoalaBear.fSub(a, b), b) == a, "fSub");
        // Check 2^24 root of unity
        uint256 g24 = KoalaBear.twoAdicGenerator(24);
        require(KoalaBear.fPow(g24, 1 << 24) == 1, "g24^2^24");
        require(KoalaBear.fPow(g24, 1 << 23) == KoalaBear.P - 1, "g24^2^23");
    }

    function testQuinticExtension() public pure {
        // X = (0, 1, 0, 0, 0)
        uint256 X = KoalaBear.packEF(0, 1, 0, 0, 0);
        uint256 X2 = KoalaBear.efMul(X, X);
        uint256 X5 = KoalaBear.efPow(X, 5);
        // X^5 + X^2 - 1 == 0
        uint256 zero = KoalaBear.efSub(KoalaBear.efAdd(X5, X2), KoalaBear.fromBase(1));
        require(zero == 0, "trinomial");

        // Frobenius: a^p == efFrob(a)
        uint256 a = KoalaBear.packEF(7, 13, 1000003, 99999999, 2130706430);
        require(KoalaBear.efFrob(a) == KoalaBear.efPow(a, KoalaBear.P), "frob");

        // Multiplicative inverse
        uint256 aInv = KoalaBear.efInv(a);
        require(KoalaBear.efMul(a, aInv) == 1, "efInv");
    }
}
