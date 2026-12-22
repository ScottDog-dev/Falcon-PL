"""Generate src/DagBlobs.sol containing immutable SSTORE2 data contracts for the 6 AIR DAGs."""
import sys
sys.path.insert(0, "/workspace/fm31/sol/ref")
from keccak_ref import keccak256

dags = [open(f"/workspace/fm31/sol/dag/table_{i}.dag", "rb").read() for i in range(6)]

# Pack tables 0, 1, 2, 4 into DagBlob0124; table 3 into DagBlob3; table 5 into DagBlob5
# Prefix each runtime bytecode with 0x00 (STOP) per SSTORE2 convention.
blob_0124 = b"\x00" + dags[0] + dags[1] + dags[2] + dags[4]
blob_3    = b"\x00" + dags[3]
blob_5    = b"\x00" + dags[5]

assert len(blob_0124) <= 24576
assert len(blob_3) <= 24576
assert len(blob_5) <= 24576

off0 = 1; len0 = len(dags[0])
off1 = off0 + len0; len1 = len(dags[1])
off2 = off1 + len1; len2 = len(dags[2])
off4 = off2 + len2; len4 = len(dags[4])

h0124 = keccak256(blob_0124).hex()
h3    = keccak256(blob_3).hex()
h5    = keccak256(blob_5).hex()

def deploy_fn(name: str, data: bytes) -> str:
    n = len(data)
    # Minimal initcode: PUSH2 <n>, DUP1, PUSH1 11, PUSH0, CODECOPY, PUSH0, RETURN, <data>
    # Wait: use Solidity assembly with bytes constant so solc compiles cleanly without huge literals in initcode?
    # Actually hex"..." in assembly or bytes constant is super clean and works in solc 0.8.28!
    return f"""    function deploy{name}() internal returns (address addr) {{
        bytes memory code = abi.encodePacked(
            hex"61{n:04x}8060095f395ff3",
            hex"{data.hex()}"
        );
        assembly ("memory-safe") {{
            addr := create(0, add(code, 32), mload(code))
        }}
        require(addr != address(0), "DAG deploy failed");
    }}"""

# Double-check initcode length:
# 61 xx xx (3 bytes: PUSH2 n)
# 80       (1 byte:  DUP1)
# 60 09    (2 bytes: PUSH1 9)
# 5f       (1 byte:  PUSH0)
# 39       (1 byte:  CODECOPY)
# 5f       (1 byte:  PUSH0)
# f3       (1 byte:  RETURN)
# Total = 3 + 1 + 2 + 1 + 1 + 1 + 1 = 10 bytes! So offset is 0x0a, NOT 0x09!
def make_initcode_prefix(n: int) -> str:
    return f"61{n:04x}80600a5f395ff3"

# Let's emit a tiny factory contract per blob OR a single deployer library?
# Wait: a contract deploying all 3 in one tx would have initcode > 49,152 B if all 3 are in one contract's initcode!
# EIP-3860 max initcode size is 49,152 B!
# Total blobs = 8487 + 15321 + 12919 = 36,727 B (under 49,152 B),
# BUT deploying each blob via its own tiny factory contract keeps each deployment tx < 16 KB!

sol = f"""// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title DagConstants
/// @notice Compile-time pinned extcodehash constants and byte offsets for the 6 FM-31 AIR constraint DAGs.
///         Generated deterministically from dag/table_{{0..5}}.dag.
library DagConstants {{
    bytes32 internal constant HASH_0124 = 0x{h0124};
    bytes32 internal constant HASH_3    = 0x{h3};
    bytes32 internal constant HASH_5    = 0x{h5};

    uint256 internal constant OFF_T0 = {off0};
    uint256 internal constant LEN_T0 = {len0};
    uint256 internal constant OFF_T1 = {off1};
    uint256 internal constant LEN_T1 = {len1};
    uint256 internal constant OFF_T2 = {off2};
    uint256 internal constant LEN_T2 = {len2};
    uint256 internal constant OFF_T3 = 1;
    uint256 internal constant LEN_T3 = {len(dags[3])};
    uint256 internal constant OFF_T4 = {off4};
    uint256 internal constant LEN_T4 = {len4};
    uint256 internal constant OFF_T5 = 1;
    uint256 internal constant LEN_T5 = {len(dags[5])};
}}

/// @notice Pure SSTORE2 data contract for AIR tables 0, 1, 2, 4 ({len(blob_0124)} B runtime).
contract DagBlob0124 {{
    constructor() {{
        bytes memory data = hex"{blob_0124.hex()}";
        assembly ("memory-safe") {{
            return(add(data, 32), mload(data))
        }}
    }}
}}

/// @notice Pure SSTORE2 data contract for AIR table 3 ({len(blob_3)} B runtime).
contract DagBlob3 {{
    constructor() {{
        bytes memory data = hex"{blob_3.hex()}";
        assembly ("memory-safe") {{
            return(add(data, 32), mload(data))
        }}
    }}
}}

/// @notice Pure SSTORE2 data contract for AIR table 5 ({len(blob_5)} B runtime).
contract DagBlob5 {{
    constructor() {{
        bytes memory data = hex"{blob_5.hex()}";
        assembly ("memory-safe") {{
            return(add(data, 32), mload(data))
        }}
    }}
}}
"""

with open("/workspace/fm31/sol/src/DagBlobs.sol", "w") as f:
    f.write(sol)
print(f"Wrote src/DagBlobs.sol: blob_0124={len(blob_0124)} B (0x{h0124[:12]}...), blob_3={len(blob_3)} B (0x{h3[:12]}...), blob_5={len(blob_5)} B (0x{h5[:12]}...)")
