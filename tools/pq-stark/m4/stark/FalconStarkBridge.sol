// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// The part of StarkVerifierW2 the bridge reads.
interface IStarkW2Headers {
    function accepted(bytes32 session) external view returns (bool);
    function keyOf(bytes32 session) external view returns (bytes32);
    function headersOf(bytes32 key) external view returns (bytes32);
    function comOf(bytes32 key) external view returns (bytes32);
}

/// Falcon committee roots exactly as the chain computes them (fd-pl-snark falcon/native.rs + mimc.rs):
/// MiMC-7 over BN254 Fr, 91 rounds, round constants sha256("falcon-pl-mimc7-bn254-v1|i") read little-endian mod r (first and last = 0);
/// mimc2(a, b) = mimc7(mimc7(a, 0) + b, 0); pk_leaf(h) = fold mimc2 over 32 words of 16 coefficients (base 2^14);
/// committee root = merkle8 (mimc2) of the 6 members' leaves in lottery order, padded with pk_leaf(0).
library FalconCommitteeRoot {
    uint256 internal constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    /// MiMC-7 with k = 0, all 91 rounds unrolled (constants as immediates)
    function _m7(uint256 x) private pure returns (uint256 s) {
        assembly ("memory-safe") {
            let t2
            s := x t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R) // round 0 (constant 0)
            s := addmod(s, 0x0f094bf4144be32288197c23e8bd4b3a10c0ba8f05cd8259dda14e22826b4bb3, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1f60dedbbf435baddc491637ec57b6858eb711ea5e6e8ca6ee803b9fc61ae7d6, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0c1d51434bd603ebcfd55dd1a0713224bd088c0e96156a6138b494291c670940, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x004c072a6194e667282855045dfe1fcab7840d46c1bc2d210bdd2e64ae10da98, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0877fb4cf9f40d3e1d523979de7c08569ff2884384004e27a9e97da8ee2f5f38, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0a4bae31737a763a5cc3f33052ea4fa37c125c48f682c4604fa2aa1ec5a250ee, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x02c23c7924c5c77473a4cbae9ae4080a15e3f7f0ea660cd76ce78fae8285541b, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x11453c702e23b79f5e8f46ad9d42c2adb9e6436bb5cc834b36ace9938375933c, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x26d9b522ea787d71fe755161484b4aafc8a777bc201ed8ec4a15b60add19a105, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0bf0bebc9f830d9a9601705d8e3532734d14c2d1fed1cb48148e93e59241a779, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2e76aa3d250bab4458d891b7c3c3bdc108c9e1a605c3681090e5376c59641fdd, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2fe01ce1479c03a57751d58505fe37a887b953e6fef07926b2eabcd83d560c80, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x05a6ae4ecbcbd63d54167f49b5aa6f6970e1e85098ffc93a1171939637f2e30a, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0f206386ebba9f23358497be79f1e65307cfa1df4be0680b228d2c1997ad9b26, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x211024dd426c656c7d7d864c8ab270b02811438cd1075fd26aef6644e336afb7, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2ae009ffa28fd8ab40d783d5c92425b5d662119e1de6673d403378e4c6c43b1b, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0952da1c187542ab2534a36a9c04fc0a49424f94a151bbfc8efec0d22fd4482d, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0a13b31dcd5b42ea5eba67948b70a1a09795896bdbfe18add9b021f75311458a, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x00150a425e06d3ebf024615220a42959df5c03ac7eebbacb1186132ab8451925, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2cc941c4825657eb7bcda3306123c09429e4d566e421883276bdca9e49a41b49, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x17a626cc16032ecf2dd7680bf91706edc6efc330c4a264538dd080e87abefa53, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x286452c0662b99cca864581827adeb0bb88e059cbb48afec4f27062f79f40411, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x30214a24f61f0d614ae1cfd5b84dcc5344f6b67b09bed31cde920b338a2f8816, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1a0d32ab9b2c0ad220809ba0415c8c7d3dc75d6df667f0e1c976667861cc9a25, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2b90297d91074457f5f530e7721d5662eafc0d917600da4a6e83009c3337d16d, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x100008446e1c6ae77c43eb0a375784db2c4be1acb25fb3b24fd88a54e831b647, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x26eabe6502bf2edb715218e3e6e63ca0239bd8f0a7d273793bc3fb14c476b7d0, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x03ba18a5adec5acc7a80a96b32afe7cb48a9a6a52cfb36d0f27c27531094ba37, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0e0d08b28d9f2f968f350ebd14f7a317face1479c62f19141fbe458c0624ab8f, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x14af64c5f781c840c99c04a7f39c9b88bdbb3a867e4ba537ea02f36c13766e98, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x198dca837a731728de8c91a773e9e37c285cda0fa483ea4e0cbb85028d99d6eb, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x23cf24644a54dc66e27a191d6fd2ae7db1e5debcd8020ba01e2cfffdc270b5b8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x064cc03310ecce9aba64389b0b700ea23744144dfc566a78390dac6f1f3ac328, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2d0ea340464c2ed11c379e3dfb77dfd18b5e012c733c19d09a9374d16ed40e96, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2c5ac6cbe0c96b44e93245d5cc250f5dfeb030df6d89c21fd94877a4afb33006, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0624edfa55c988e1fd489e8f840759ae5856986ecaefab0d106b04d6b430d796, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2bc73ea6bf438c0d7d548401f1d3539c36b6a639e688fbb7d852f7cd00a2c3e0, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x00f340e8fa059f61a07e838137951bf86d05768c78f988cbc7839226c3d20a5e, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0181cdf387ad86a243a78aa7b2e49d65849ec4b328eb8252de2139b3129df552, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x008d7ec977d277de4ac9805da20e2b764b0efab8e618571b34e8bc019fe4cbb5, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0baa658f67dc4b9bb89625d90bf520c8a3f1ae11daf169e7a39c886529f67f37, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x06b2567e3b60fc66609f6a25dcb0aae6b00e20c165872f9c1e850b9d5651beb8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x26b110bbfe51184ad5df1407d9abe4775f934b0662a9fb545bbe1b5572982bf3, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x055cd2be965be6bf7aa4f8dcc7d581b90a37298102ae0dd523d74de5f5c54103, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x269bf66d1a94768a0bcf7553ebf53f8df5f8e173c328760defe0f4f13e31429c, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x205f1f8c3b04a1801cd40b369d818791fdbc9deb5d7fa37a4094a09cbb03ae6e, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2fa1174c8c825b07d26c923541b7ea550017e49460904aaaca36564597b36d00, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x26c6971265d8ea73f997b1f55b1d1a0b0ebfb1d6d1ee8cfaaef6f10ea467bfd1, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x207a0d85b1671ce0b6c327e26f8a9033b5fb83b7d0df4519a49ce51065e888e8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0a38dd4a11204b39b36f920274afded040dc7476f85cee268aafae2e2cde72db, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2cf9e7d8cb3ad6f3eeac6b618fa364b94595b2b12241b375031f779772ae201b, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1f75cff9704aaec9424fd360efefec0743fbb8bf10cfe92f2a2c29873f27dee7, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1a90d8237c36403ff06d9d9711fef3cb7137821692241118e4573689d501774c, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x17824b043853509330cb75f7a5989dad8bceff6baa78d84b1117ab99d9e053cc, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x107288973dd50226b29e54e98f141e94363f7fc61e3991b739f6282a1c8667ff, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x02b7030d13edd06c3b6b2225c086b6d932cf81d3c130517d2fccae4032ab739f, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2f4ebd90da42c8b5fd557f44f005b3291d5bdd33fe9d442a4dd33b4f19c7bc46, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1e0343c0f3a0912c5445273c26ec5b5485207178139b1a14d3e9702826644814, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2c3999fc14b98a2da6d415872caea14f226c3f7f86562f6f81f7949712115cfc, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x11e240ca8911d7772c33329d39474b249bbcef535afdb30a59a212bc91d6c9a8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2e542fa9f5d1547c45ae98c7b160d384b28c63242775c04ac5190fba84fb9b5d, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2eafa47222c99a25d49fe70a331e2ae30c301351b2c00c91b5a9331dbbf0d1f8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x028c400c762ad3eadc3d04b8879609a23eb639357645cd415813b4e21fc9dc80, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x16edc23228009ac623562df905004086332e1bb2b0eb3ae61c9e9f6e1d569fa8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x23fc585fae4c6ad684494fa6797bb6bf5b888562ecd587fbd21dc32ad2fe3494, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0424660c15236ff8b99946f432ac195805c0bb6175b3f4da6690f0b89293306d, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2ce9da085a20f3d1ccf0460ff0320d42b0ed7a71ad409e9238eee565262d9f84, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x09456183a75c46005d83fd3fd4a4f67b80b64de30c1229433d911df51aef404a, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2cb8e9977a0a36f4bdb61cc171f87399627de93a2c6c1abb59111276202c9247, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x15d916022d01ef0237816a72e4a31fc3cd8ed1834dbfd376305f4cf4ed29a16a, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0c207c93f0e04abc291c47fecb78b1fea23973077734f93b9adc8e4557a7e174, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x09c6ebed9cf6f8062333c8c84c6cd58852b41e86aee26d3174cd73a93606b0a8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x225be880402117fa60e102088a71dc6caf9d55c5c2be2fb134e666f9a7ec0bec, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x02c488a5f413e5fef54cf1953a700612cc1ba953b23b05e880e71202daa3d404, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1be9ef672be6683f7fb9bc49347afa7ae892a4dba4240c2d72e5746e537987f8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x278a79f3569e73921033f03d14f3cbf781c9af8bc5b1f5820b4d24a54f9b6f67, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2e962b62cde8a3007e24933500a6ebff7fdb0f33972bb9799b6b509febc6e695, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1503c57769eba901ebcdb8af3d95ecd49da0b80bdf46e2dae524bc5a140453bd, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0ff16a9454540c8ed50b9de9d7ab0d07094a702b4265d0191fe067a43f8209de, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x0dd140dec02166ce7dfeb2ec3927eb5a74b49e40f7518357316d67773a878f09, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2042b1857c0ceebef689c52fa1de5f2780cb668c0c960e9216300b45b089d26c, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x2e25f290ab1736dbe76287de5a12c7296da34cbe6308ce34df7ae1cadb855d4c, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1994746be8abb421245d0d22c484e35cbf72ca33f61de30c09a38bbb1e4db357, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1deada303631a65d8eae600f86851d16f49df774e2aafe2920d8e0327b14dd3b, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x163745c00eaa043340c826d0c5954369f9b901e23f717525aab807739411df21, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x15b76ba3d69a5576e5db4d90be24befff5b4d3ee93157d6867939eadec94b1b8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x08f65ebbec401e8cb97fdfc86671f05ef297e59be7b558a76721e02c649620f8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x23a76eb997dfb331a7f7bbf208b82c97574b2a05c87263b644701e5ac859a5f8, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            s := addmod(s, 0x1ba3391c5d4265a5f4fa0561d08a1d233fb7cf52e6003540e4a517b8783be629, R) t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R)
            t2 := mulmod(s, s, R) s := mulmod(mulmod(mulmod(t2, t2, R), t2, R), s, R) // round 90 (constant 0)
        }
    }
    function _m2(uint256 a, uint256 b) private pure returns (uint256) { return _m7(addmod(_m7(a), b, R)); }
    /// pk_leaf of h = 512 coefficients as u16 big-endian (the key-hash preimage the verifier uses: keccak256(h))
    function leaf(bytes calldata h) internal pure returns (uint256 acc) {
        require(h.length == 1024, "h len");
        for (uint256 i = 0; i < 32; i++) { uint256 w;
            for (uint256 j = 0; j < 16; j++) { uint256 o = 2 * (16 * i + j); uint256 v = (uint256(uint8(h[o])) << 8) | uint8(h[o + 1]); require(v < 12289, "coef"); w = (w << 14) | v; }
            acc = _m2(acc, w);
        }
    }
    function dummyLeaf() internal pure returns (uint256 acc) { for (uint256 i = 0; i < 32; i++) acc = _m2(acc, 0); }
    function root(uint256[8] memory l) internal pure returns (bytes32) {
        uint256 a = _m2(_m2(l[0], l[1]), _m2(l[2], l[3])); uint256 b = _m2(_m2(l[4], l[5]), _m2(l[6], l[7]));
        return bytes32(_m2(a, b));
    }
}

/// Bridge-side header acceptance for the STARK verifier (code and tests only; not deployed anywhere).
/// - StarkVerifierW2 proves "these N header statements were each signed 4-of-6 (Falcon-512) by these committees" (key hashes).
/// - This contract checks the chain itself: network id, height = previous + 1, parent = previous hash (inside the batch and from the tip),
///   each session once, and - round 7 rotation - the committee of every header is the one its PREDECESSOR committed to:
///   ledger_hash = sha256("pl-ledger:v4-seal" | inner_hash | next_committee_root | claim_root) (fd-pl qc_header::outer_hash_hex) is opened on
///   chain, and the committee root of header h + 1 (MiMC merkle8 of its 6 keys, as the chain computes current_committee_root) must equal
///   header h's opened next_committee_root. No handover record and no node change: the chain already signs this.
/// Keys enter once through registerKey (permissionless: the leaf is a pure function of the public key).
contract FalconStarkBridge {
    uint256 internal constant HB = 76;
    IStarkW2Headers public immutable verifier;
    uint32 public immutable network;
    uint256 public immutable dummyLeaf;

    bytes32 public tipHash;
    uint64 public tipHeight;
    bytes32 public nextRoot; // committee root that must sign tipHeight + 1 (the tip's next_committee_root)
    mapping(bytes32 => bool) public sessionUsed;
    mapping(uint64 => bytes32) public headerAt;
    mapping(bytes32 => uint256) public leafOf; // keccak256(h bytes) -> pk_leaf (0 = not registered)

    event KeyRegistered(bytes32 indexed keyHash, uint256 leaf);
    event HeaderAccepted(uint64 indexed height, bytes32 hash, bytes32 committeeRoot, bytes32 nextCommitteeRoot, bytes32 claimRoot);

    /// genesis (trusted, set once): tip height and hash, and the tip's next_committee_root (the committee that signs tip + 1)
    constructor(IStarkW2Headers _verifier, uint32 _network, uint64 _tipHeight, bytes32 _tipHash, bytes32 _nextRoot) {
        verifier = _verifier; network = _network; tipHeight = _tipHeight; tipHash = _tipHash; nextRoot = _nextRoot; headerAt[_tipHeight] = _tipHash;
        dummyLeaf = FalconCommitteeRoot.dummyLeaf();
    }

    function registerKey(bytes calldata h) external returns (bytes32 kh) {
        kh = keccak256(h); if (leafOf[kh] != 0) return kh;
        uint256 l = FalconCommitteeRoot.leaf(h); require(l != 0, "leaf"); leafOf[kh] = l; emit KeyRegistered(kh, l);
    }

    /// committee root of 6 registered key hashes (lottery order)
    function committeeRoot(bytes32[] calldata com, uint256 j) public view returns (bytes32) {
        uint256[8] memory l; uint256 d = dummyLeaf; l[6] = d; l[7] = d;
        for (uint256 i = 0; i < 6; i++) { uint256 x = leafOf[com[6 * j + i]]; require(x != 0, "key not registered"); l[i] = x; }
        return FalconCommitteeRoot.root(l);
    }

    function _proven(bytes32 session, bytes calldata stmts, bytes32[] calldata com) internal returns (uint256 n) {
        require(!sessionUsed[session], "replay");
        sessionUsed[session] = true;
        require(verifier.accepted(session), "not accepted");
        bytes32 key = verifier.keyOf(session);
        require(key != bytes32(0) && verifier.headersOf(key) == keccak256(stmts), "headers");
        require(verifier.comOf(key) == keccak256(abi.encodePacked(com)), "committee set");
        n = stmts.length / HB;
        require(n >= 1 && n * HB == stmts.length && com.length == 6 * n, "len");
    }

    function _parse(bytes calldata s, uint256 j) internal pure returns (uint64 h, bytes32 parent, bytes32 hash, uint32 net) {
        uint256 o = j * HB;
        h = uint64(bytes8(s[o:o + 8])); parent = bytes32(s[o + 8:o + 40]); hash = bytes32(s[o + 40:o + 72]); net = uint32(bytes4(s[o + 72:o + 76]));
    }

    /// accept the headers of one verified proof, in order, on top of the current tip.
    /// opens = per header (inner_hash, next_committee_root, claim_root): the preimage of that header's ledger hash.
    // canonical batch (Scott, 15 Dec 2026): 6 headers per proof; a batch may hold 1..16 headers

    function submitHeaders(bytes32 session, bytes calldata hdrs, bytes32[] calldata com, bytes32[] calldata opens) external {
        uint256 n = _proven(session, hdrs, com);
        require(opens.length == 3 * n, "opens len");
        uint64 th = tipHeight; bytes32 tp = tipHash; bytes32 nr = nextRoot;
        for (uint256 j = 0; j < n; j++) {
            (uint64 h, bytes32 parent, bytes32 hash, uint32 net) = _parse(hdrs, j);
            require(net == network, "network");
            require(h == th + 1, "height");
            require(parent == tp, "parent");
            require(sha256(abi.encodePacked("pl-ledger:v4-seal", opens[3 * j], opens[3 * j + 1], opens[3 * j + 2])) == hash, "opening");
            bytes32 cr = committeeRoot(com, j);
            require(cr == nr, "committee");
            nr = opens[3 * j + 1];
            th = h; tp = hash; headerAt[h] = hash;
            emit HeaderAccepted(h, hash, cr, nr, opens[3 * j + 2]);
        }
        tipHeight = th; tipHash = tp; nextRoot = nr;
    }
}
