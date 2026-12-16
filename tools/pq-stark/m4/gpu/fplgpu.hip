// M4 GPU library (kernels from tools/pq-stark/gpu/gpu_trial.hip v2 + FFI entry point). Local test only.
// same code path on CPU (OpenMP, all cores) and on the AMD iGPU (HIP/ROCm). Benchmark only.
#include <hip/hip_runtime.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <chrono>
#include <omp.h>
typedef uint64_t u64; typedef unsigned __int128 u128;
struct Fe { u64 l[4]; };
#define HD __host__ __device__ __forceinline__
__constant__ u64 dP[4] = {1ull, 0ull, 0ull, 0x0800000000000011ull};
static const u64 hP[4] = {1ull, 0ull, 0ull, 0x0800000000000011ull};
HD const u64* PP() {
#ifdef __HIP_DEVICE_COMPILE__
  return dP;
#else
  return hP;
#endif
}
HD bool geq(const u64* a, const u64* b) { for (int i = 3; i >= 0; i--) { if (a[i] != b[i]) return a[i] > b[i]; } return true; }
HD void subp(u64* a) { const u64* p = PP(); u64 br = 0; for (int i = 0; i < 4; i++) { u128 d = (u128)a[i] - p[i] - br; a[i] = (u64)d; br = (u64)(d >> 64) & 1; } }
HD Fe add(Fe a, Fe b) { Fe r; u64 c = 0; for (int i = 0; i < 4; i++) { u128 s = (u128)a.l[i] + b.l[i] + c; r.l[i] = (u64)s; c = (u64)(s >> 64); } if (geq(r.l, PP())) subp(r.l); return r; }
HD Fe sub(Fe a, Fe b) { Fe r; u64 br = 0; for (int i = 0; i < 4; i++) { u128 d = (u128)a.l[i] - b.l[i] - br; r.l[i] = (u64)d; br = (u64)(d >> 64) & 1; }
  if (br) { const u64* p = PP(); u64 c = 0; for (int i = 0; i < 4; i++) { u128 s = (u128)r.l[i] + p[i] + c; r.l[i] = (u64)s; c = (u64)(s >> 64); } } return r; }
HD Fe mul(Fe a, Fe b) { // Montgomery CIOS, R = 2^256, n' = -p^-1 mod 2^64 = 2^64-1 (p = 1 mod 2^64)
  const u64* p = PP(); u64 t[6] = {0, 0, 0, 0, 0, 0};
  for (int i = 0; i < 4; i++) {
    u128 c = 0;
    for (int j = 0; j < 4; j++) { c = (u128)t[j] + (u128)a.l[j] * b.l[i] + (u64)(c >> 64); t[j] = (u64)c; }
    c = (u128)t[4] + (u64)(c >> 64); t[4] = (u64)c; t[5] = (u64)(c >> 64);
    u64 m = t[0] * 0xffffffffffffffffull;
    c = (u128)t[0] + (u128)m * p[0];
    for (int j = 1; j < 4; j++) { c = (u128)t[j] + (u128)m * p[j] + (u64)(c >> 64); t[j - 1] = (u64)c; }
    c = (u128)t[4] + (u64)(c >> 64); t[3] = (u64)c; t[4] = t[5] + (u64)(c >> 64);
  }
  Fe r; for (int i = 0; i < 4; i++) r.l[i] = t[i]; if (t[4] || geq(r.l, p)) subp(r.l); return r; }
// ---------------- Keccak-256 ----------------
__constant__ u64 dRC[24]; static u64 hRC[24] = {0x0000000000000001ull,0x0000000000008082ull,0x800000000000808aull,0x8000000080008000ull,0x000000000000808bull,0x0000000080000001ull,0x8000000080008081ull,0x8000000000008009ull,0x000000000000008aull,0x0000000000000088ull,0x0000000080008009ull,0x000000008000000aull,0x000000008000808bull,0x800000000000008bull,0x8000000000008089ull,0x8000000000008003ull,0x8000000000008002ull,0x8000000000000080ull,0x000000000000800aull,0x800000008000000aull,0x8000000080008081ull,0x8000000000008080ull,0x0000000080000001ull,0x8000000080008008ull};
HD u64 rol(u64 x, int s) { return s ? (x << s) | (x >> (64 - s)) : x; }
HD void kf(u64* A) {
  const int R[25] = {0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
#ifdef __HIP_DEVICE_COMPILE__
  const u64* RC = dRC;
#else
  const u64* RC = hRC;
#endif
  for (int r = 0; r < 24; r++) {
    u64 C[5], D[5], B[25];
    for (int x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
    for (int x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rol(C[(x + 1) % 5], 1);
    for (int i = 0; i < 25; i++) A[i] ^= D[i % 5];
    for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++) B[y + 5 * ((2 * x + 3 * y) % 5)] = rol(A[x + 5 * y], R[x + 5 * y]);
    for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++) A[x + 5 * y] = B[x + 5 * y] ^ ((~B[(x + 1) % 5 + 5 * y]) & B[(x + 2) % 5 + 5 * y]);
    A[0] ^= RC[r];
  }
}
// keccak256 of len bytes given as u64 words (len multiple of 8, < 272)
HD void keccak(const u64* in, int words, u64* out) {
  u64 A[25]; for (int i = 0; i < 25; i++) A[i] = 0;
  int w = 0;
  while (words - w >= 17) { for (int i = 0; i < 17; i++) A[i] ^= in[w + i]; kf(A); w += 17; }
  int rem = words - w; for (int i = 0; i < rem; i++) A[i] ^= in[w + i];
  A[rem] ^= 0x01ull; A[16] ^= 0x8000000000000000ull; kf(A);
  for (int i = 0; i < 4; i++) out[i] = A[i];
}
__global__ void k_leaf(const Fe* v, u64* h, size_t nleaf) { size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (i < nleaf) keccak((const u64*)(v + 8 * i), 32, h + 4 * i); }
__global__ void k_node(const u64* in, u64* out, size_t n) { size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (i < n) keccak(in + 8 * i, 8, out + 4 * i); }
__global__ void k_bitrev(Fe* a, size_t n, int lg) { size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (i < n) { size_t j = __brevll(i) >> (64 - lg); if (i < j) { Fe t = a[i]; a[i] = a[j]; a[j] = t; } } }
__global__ void k_stage(Fe* a, const Fe* tw, size_t n, size_t half) {
  size_t t = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (t >= n / 2) return;
  size_t k = t % half, s = (t / half) * 2 * half; Fe w = tw[k * (n / (2 * half))];
  Fe u = a[s + k], v = mul(a[s + k + half], w); a[s + k] = add(u, v); a[s + k + half] = sub(u, v); }

// ---- v2 NTT: bit-reversal fused into an LDS kernel that does the first 10 stages, then radix-4 global passes ----
#define LDS_LOG 10
__global__ void __launch_bounds__(512) k_lds(const Fe* __restrict__ src, Fe* __restrict__ dst, const Fe* __restrict__ tw, size_t n, int lg) {
  __shared__ Fe sh[1 << LDS_LOG];
  size_t base = (size_t)blockIdx.x << LDS_LOG; int tid = threadIdx.x;
  for (int e = tid; e < (1 << LDS_LOG); e += 512) { size_t i = base + e; size_t j = __brevll(i) >> (64 - lg); sh[e] = src[j]; }
  __syncthreads();
  for (int half = 1; half < (1 << LDS_LOG); half <<= 1) {
    int k = tid % half, s = (tid / half) * 2 * half; Fe w = tw[(size_t)k * (n / (2 * (size_t)half))];
    Fe u = sh[s + k], v = mul(sh[s + k + half], w); sh[s + k] = add(u, v); sh[s + k + half] = sub(u, v);
    __syncthreads();
  }
  for (int e = tid; e < (1 << LDS_LOG); e += 512) dst[base + e] = sh[e];
}
__global__ void k_r4(Fe* a, const Fe* __restrict__ tw, size_t n, size_t h) {
  size_t t = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (t >= n / 4) return;
  size_t k = t % h, b = (t / h) * 4 * h + k;
  Fe w1 = tw[k * (n / (2 * h))], w2 = tw[k * (n / (4 * h))], w3 = tw[(k + h) * (n / (4 * h))];
  Fe x0 = a[b], x1 = a[b + h], x2 = a[b + 2 * h], x3 = a[b + 3 * h];
  Fe v = mul(x1, w1); Fe y0 = add(x0, v), y1 = sub(x0, v);
  v = mul(x3, w1); Fe y2 = add(x2, v), y3 = sub(x2, v);
  v = mul(y2, w2); a[b] = add(y0, v); a[b + 2 * h] = sub(y0, v);
  v = mul(y3, w3); a[b + h] = add(y1, v); a[b + 3 * h] = sub(y1, v);
}
// ---------------- host helpers ----------------

// ---------------- M4 prover library: NTT for the streamed outer prover (FFI from Rust) ----------------
#include <map>
#ifndef LDS_LOG
#error need v2 kernels
#endif
struct TwKey { u64 w[4]; size_t n; bool operator<(const TwKey& o) const { if (n != o.n) return n < o.n; return memcmp(w, o.w, 32) < 0; } };
static std::map<TwKey, Fe*> g_tw; static Fe *g_src = nullptr, *g_dst = nullptr; static size_t g_cap = 0;
__global__ void k_tw(Fe* tw, Fe w, Fe one, size_t m) { size_t k = blockIdx.x * (size_t)blockDim.x + threadIdx.x; if (k >= m) return; Fe r = one, b = w; size_t e = k; while (e) { if (e & 1) r = mul(r, b); b = mul(b, b); e >>= 1; } tw[k] = r; }
/// In-place forward NTT of n = 2^lg Montgomery elements with root w (same output as the Rust/CPU ntt()).
extern "C" int fpl_gpu_ntt(Fe* a, const Fe* w, const Fe* one, size_t n, int lg) {
  if (lg < LDS_LOG) return 9;
  TwKey key; memcpy(key.w, w->l, 32); key.n = n; Fe* dtw;
  auto it = g_tw.find(key);
  if (it == g_tw.end()) { if (hipMalloc(&dtw, (n / 2) * sizeof(Fe)) != hipSuccess) return 1; k_tw<<<(n / 2 + 255) / 256, 256>>>(dtw, *w, *one, n / 2); if (hipDeviceSynchronize() != hipSuccess) return 7; g_tw[key] = dtw; } else dtw = it->second;
  if (n > g_cap) { if (g_src) { hipFree(g_src); hipFree(g_dst); } if (hipMalloc(&g_src, n * sizeof(Fe)) != hipSuccess || hipMalloc(&g_dst, n * sizeof(Fe)) != hipSuccess) return 2; g_cap = n; }
  if (hipMemcpy(g_src, a, n * sizeof(Fe), hipMemcpyHostToDevice) != hipSuccess) return 3;
  int B = 256; k_lds<<<n >> LDS_LOG, 512>>>(g_src, g_dst, dtw, n, lg);
  size_t hh = (size_t)1 << LDS_LOG; int rem = lg - LDS_LOG;
  while (rem >= 2) { k_r4<<<(n / 4 + B - 1) / B, B>>>(g_dst, dtw, n, hh); hh <<= 2; rem -= 2; }
  if (rem == 1) k_stage<<<(n / 2 + B - 1) / B, B>>>(g_dst, dtw, n, hh);
  if (hipGetLastError() != hipSuccess) return 5; if (hipDeviceSynchronize() != hipSuccess) return 6;
  if (hipMemcpy(a, g_dst, n * sizeof(Fe), hipMemcpyDeviceToHost) != hipSuccess) return 4;
  return 0;
}

// ---------------- FM-29: proof-of-work grinding on the GPU ----------------
// Same rule as the Rust prover: nonce = smallest n >= 0 with the top pow_bits of keccak256(h || be64(n))[0..8] (big-endian) all zero.
__global__ void k_grind(u64 h0, u64 h1, u64 h2, u64 h3, int pow_bits, u64 base, unsigned long long* found) {
  u64 nn = base + blockIdx.x * (u64)blockDim.x + threadIdx.x;
  u64 in[5] = {h0, h1, h2, h3, __builtin_bswap64(nn)}; u64 out[4];
  keccak(in, 5, out);
  u64 top = __builtin_bswap64(out[0]);
  if ((top >> (64 - pow_bits)) == 0) atomicMin(found, (unsigned long long)nn);
}
extern "C" int fpl_gpu_grind(const uint8_t* h32, int pow_bits, u64* out) {
  if (pow_bits <= 0 || pow_bits > 63) return 9;
  u64 hw[4]; memcpy(hw, h32, 32); // little-endian lanes == keccak byte order
  static bool rc_ok = false; if (!rc_ok) { if (hipMemcpyToSymbol(HIP_SYMBOL(dRC), hRC, sizeof(hRC)) != hipSuccess) return 8; rc_ok = true; } // device round constants are not set anywhere else in the FFI path
  unsigned long long* dfound; if (hipMalloc(&dfound, 8) != hipSuccess) return 1;
  const u64 NONE = ~0ull; const u64 BATCH = 1ull << 28; const int B = 256;
  for (u64 base = 0;; base += BATCH) {
    if (hipMemcpy(dfound, &NONE, 8, hipMemcpyHostToDevice) != hipSuccess) return 2;
    k_grind<<<(unsigned)(BATCH / B), B>>>(hw[0], hw[1], hw[2], hw[3], pow_bits, base, dfound);
    if (hipGetLastError() != hipSuccess) return 5;
    unsigned long long f; if (hipMemcpy(&f, dfound, 8, hipMemcpyDeviceToHost) != hipSuccess) return 3;
    if (f != NONE) { *out = f; hipFree(dfound); return 0; }
  }
}
