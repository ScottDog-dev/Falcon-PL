// GPU trial for the Falcon PQ STARK prover: Stark252 NTT (LDE) and Keccak-256 Merkle tree,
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
static Fe fe_small(u64 x) { Fe r = {{x, 0, 0, 0}}; return r; }
static Fe R2;
static Fe to_mont(Fe x) { return mul(x, R2); }
static Fe fpow(Fe b, const u64* e) { Fe r = to_mont(fe_small(1)); for (int i = 3; i >= 0; i--) for (int k = 63; k >= 0; k--) { r = mul(r, r); if ((e[i] >> k) & 1) r = mul(r, b); } return r; }
static void cpu_ntt(std::vector<Fe>& a, const std::vector<Fe>& tw, int lg) {
  size_t n = a.size();
  #pragma omp parallel for
  for (size_t i = 0; i < n; i++) { size_t j = __builtin_bitreverse64(i) >> (64 - lg); if (i < j) std::swap(a[i], a[j]); }
  for (size_t half = 1; half < n; half <<= 1) {
    #pragma omp parallel for
    for (size_t t = 0; t < n / 2; t++) { size_t k = t % half, s = (t / half) * 2 * half; Fe w = tw[k * (n / (2 * half))];
      Fe u = a[s + k], v = mul(a[s + k + half], w); a[s + k] = add(u, v); a[s + k + half] = sub(u, v); }
  }
}
static void cpu_merkle(const std::vector<Fe>& v, u64* root) {
  size_t n = v.size() / 8; std::vector<u64> h(4 * n), h2;
  #pragma omp parallel for
  for (size_t i = 0; i < n; i++) keccak((const u64*)&v[8 * i], 32, &h[4 * i]);
  while (n > 1) { h2.assign(4 * (n / 2), 0);
    #pragma omp parallel for
    for (size_t i = 0; i < n / 2; i++) keccak(&h[8 * i], 8, &h2[4 * i]);
    h.swap(h2); n /= 2; }
  memcpy(root, h.data(), 32);
}
#define CK(x) do { hipError_t e_ = (x); if (e_ != hipSuccess) { printf("HIP error %s line %d\n", hipGetErrorString(e_), __LINE__); return 1; } } while (0)
static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
int main(int argc, char** argv) {
  // R2 = 2^512 mod p, built by doubling
  Fe one = fe_small(1); Fe x = one; for (int i = 0; i < 512; i++) { u64 c = 0; Fe y; for (int k = 0; k < 4; k++) { y.l[k] = (x.l[k] << 1) | c; c = x.l[k] >> 63; } if (c || geq(y.l, hP)) subp(y.l); x = y; } R2 = x;
  CK(hipMemcpyToSymbol(HIP_SYMBOL(dRC), hRC, sizeof(hRC)));
  hipDeviceProp_t prop; CK(hipGetDeviceProperties(&prop, 0)); printf("GPU %s (%s) CUs=%d\n", prop.name, prop.gcnArchName, prop.multiProcessorCount);
  printf("CPU threads=%d\n", omp_get_max_threads());
  // known-answer check: keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
  { u64 o[4]; keccak(nullptr, 0, o); printf("keccak('') first word LE=%016llx (expect 3c23f7860146d2c5)\n", (unsigned long long)o[0]); }
  for (int ai = 1; ai < argc; ai++) {
    int lg = atoi(argv[ai]); size_t n = (size_t)1 << lg;
    u64 e[4] = {0, 0, 0, 0}; // (p-1) >> lg ; p-1 = 2^251 + 17*2^192 = limb3 0x0800000000000011
    { u64 pm1[4] = {0, 0, 0, 0x0800000000000011ull}; for (int i = 0; i < 4; i++) { int sh = lg; u64 lo = pm1[i] >> sh; u64 hi = (i < 3) ? (pm1[i + 1] << (64 - sh)) : 0; e[i] = lo | hi; } }
    Fe g = to_mont(fe_small(3)); Fe w = fpow(g, e);
    std::vector<Fe> tw(n / 2); tw[0] = to_mont(one); for (size_t k = 1; k < n / 2; k++) tw[k] = mul(tw[k - 1], w);
    std::vector<Fe> a(n); for (size_t i = 0; i < n; i++) a[i] = to_mont(fe_small(i * 2654435761ull + 12345));
    std::vector<Fe> c = a;
    double t0 = now(); cpu_ntt(c, tw, lg); double t1 = now(); u64 rc[4]; cpu_merkle(c, rc); double t2 = now();
    Fe *da, *dtw; u64 *dh1, *dh2; size_t nl = n / 8;
    double g0 = now();
    CK(hipMalloc(&da, n * sizeof(Fe))); CK(hipMalloc(&dtw, (n / 2) * sizeof(Fe))); CK(hipMalloc(&dh1, nl * 32)); CK(hipMalloc(&dh2, nl * 32));
    CK(hipMemcpy(da, a.data(), n * sizeof(Fe), hipMemcpyHostToDevice)); CK(hipMemcpy(dtw, tw.data(), (n / 2) * sizeof(Fe), hipMemcpyHostToDevice)); CK(hipDeviceSynchronize());
    double g1 = now(); int B = 256;
    k_bitrev<<<(n + B - 1) / B, B>>>(da, n, lg);
    for (size_t half = 1; half < n; half <<= 1) k_stage<<<(n / 2 + B - 1) / B, B>>>(da, dtw, n, half);
    CK(hipDeviceSynchronize()); double g2 = now();
    k_leaf<<<(nl + B - 1) / B, B>>>(da, dh1, nl); size_t m = nl; u64 *src = dh1, *dst = dh2;
    while (m > 1) { k_node<<<(m / 2 + B - 1) / B, B>>>(src, dst, m / 2); std::swap(src, dst); m /= 2; }
    CK(hipDeviceSynchronize()); double g3 = now();
    // v2 NTT on a second buffer (input = original a), output must equal the CPU result
    Fe* db; CK(hipMalloc(&db, n * sizeof(Fe))); Fe* dsrc; CK(hipMalloc(&dsrc, n * sizeof(Fe)));
    CK(hipMemcpy(dsrc, a.data(), n * sizeof(Fe), hipMemcpyHostToDevice)); CK(hipDeviceSynchronize());
    double v0 = now();
    k_lds<<<n >> LDS_LOG, 512>>>(dsrc, db, dtw, n, lg);
    size_t hh = 1 << LDS_LOG; int rem = lg - LDS_LOG;
    while (rem >= 2) { k_r4<<<(n / 4 + B - 1) / B, B>>>(db, dtw, n, hh); hh <<= 2; rem -= 2; }
    if (rem == 1) { k_stage<<<(n / 2 + B - 1) / B, B>>>(db, dtw, n, hh); }
    CK(hipDeviceSynchronize()); double v1 = now();
    std::vector<Fe> gv2(n); CK(hipMemcpy(gv2.data(), db, n * sizeof(Fe), hipMemcpyDeviceToHost));
    bool same2 = memcmp(gv2.data(), c.data(), n * sizeof(Fe)) == 0;
    printf("RESULT_V2 logN=%d CPU_ntt_s=%.4f GPU_v1_ntt_s=%.4f GPU_v2_ntt_s=%.4f v2_speedup_vs_cpu=%.1fx match=%s\n", lg, t1 - t0, g2 - g1, v1 - v0, (t1 - t0) / (v1 - v0), same2 ? "yes" : "NO");
    hipFree(db); hipFree(dsrc);
    std::vector<Fe> gres(n); u64 rg[4]; CK(hipMemcpy(gres.data(), da, n * sizeof(Fe), hipMemcpyDeviceToHost)); CK(hipMemcpy(rg, src, 32, hipMemcpyDeviceToHost)); double g4 = now();
    bool same = memcmp(gres.data(), c.data(), n * sizeof(Fe)) == 0 && memcmp(rg, rc, 32) == 0;
    // sanity: NTT of a constant-1 vector is n at index 0 and 0 elsewhere (checked on CPU result path for small sizes)
    printf("RESULT logN=%d n=%zu CPU_ntt_s=%.3f CPU_merkle_s=%.3f GPU_ntt_s=%.3f GPU_merkle_s=%.3f GPU_upload_s=%.3f GPU_download_s=%.3f match=%s ntt_speedup=%.1fx merkle_speedup=%.1fx\n",
      lg, n, t1 - t0, t2 - t1, g2 - g1, g3 - g2, g1 - g0, g4 - g3, same ? "yes" : "NO", (t1 - t0) / (g2 - g1), (t2 - t1) / (g3 - g2));
    hipFree(da); hipFree(dtw); hipFree(dh1); hipFree(dh2);
  }
  { // NTT correctness: delta vector -> all ones; ones -> n*delta
    int lg = 10; size_t n = 1 << lg; u64 e[4]; u64 pm1[4] = {0, 0, 0, 0x0800000000000011ull}; for (int i = 0; i < 4; i++) { u64 lo = pm1[i] >> lg; u64 hi = (i < 3) ? (pm1[i + 1] << (64 - lg)) : 0; e[i] = lo | hi; }
    Fe w = fpow(to_mont(fe_small(3)), e); std::vector<Fe> tw(n / 2); tw[0] = to_mont(one); for (size_t k = 1; k < n / 2; k++) tw[k] = mul(tw[k - 1], w);
    Fe wn = to_mont(one); for (size_t k = 0; k < n; k++) wn = mul(wn, w); Fe w2 = mul(tw[n / 2 - 1], w);
    std::vector<Fe> ones(n, to_mont(one)); cpu_ntt(ones, tw, lg); Fe nm = to_mont(fe_small(n)); bool ok = memcmp(&ones[0], &nm, 32) == 0; for (size_t i = 1; i < n; i++) { Fe z = {{0, 0, 0, 0}}; ok = ok && memcmp(&ones[i], &z, 32) == 0; }
    Fe mo = sub(fe_small(0), to_mont(one)); printf("NTT_SELFTEST w^n==1:%s w^(n/2)==-1:%s ntt(ones)==n*delta:%s\n", memcmp(&wn, &tw[0], 32) == 0 ? "yes" : "NO", memcmp(&w2, &mo, 32) == 0 ? "yes" : "NO", ok ? "yes" : "NO");
  }
  return 0;
}
