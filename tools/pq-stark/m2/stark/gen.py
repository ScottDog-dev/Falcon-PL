import sys
P = 2**251 + 17 * 2**192 + 1
inv = lambda x: pow(x, P-2, P)
zeta = pow(3, (P-1) >> 3, P)
zinv = [pow(inv(zeta), k, P) for k in range(8)]
zf = [pow(zeta, k, P) for k in range(8)]
sol = open(sys.argv[1]).read()
sol = sol.replace('__ZINV__', '\n'.join(f'    uint256 internal constant ZI{k} = {hex(v)};' for k, v in enumerate(zinv)))
sol = sol.replace('__ZFWD__', '\n'.join(f'    uint256 internal constant Z{k} = {hex(v)};' for k, v in enumerate(zf)))
sol = sol.replace('__INV8__', hex(inv(8))).replace('__SHIFTINV__', hex(inv(3)))
open(sys.argv[2], 'w').write(sol)
