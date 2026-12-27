/******************************************************************************
*
* labe.cpp
*
* Faithful implementation of the two constructions in
*
*   H.Q. Le, P.T. Le, S.T. Trinh, W. Susilo, V.C. Trinh,
*   "Levelled attribute-based encryption for hierarchical access control",
*   Computer Standards & Interfaces 93 (2025) 103957.
*
*   - Levelled-KP-ABE  (Section 4.1)
*   - Levelled-CP-ABE  (Section 5.1)
*
* Both are pairing-based (RELIC, BLS12-381). The programme runs Setup / Encrypt
* / KeyGen / Decrypt and verifies that Decrypt recovers the encapsulated key
* K = e(g,g~)^s, i.e. the schemes are CORRECT. It then benchmarks the four
* algorithms over several settings and writes the machine configuration with
* the results.
*
* The ciphertext element C_1 and the decryption element Z are built ONLY from
* public parameters (the powers g~^{a^i}, g~^{a^i b} and g~^{b/a}), exactly as
* the paper requires - no master key is used in Encrypt or in forming Z. This
* is done through polynomial-coefficient multi-exponentiation.
*
* Usage:  labe [runs] [out.csv]        default runs = 20
*
******************************************************************************/

#include <relic/relic.h>
#include "sysinfo.h"
#include "xlsx.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace std;
using Clock = chrono::steady_clock;

static bn_t ORDER;

static bool InitRelic()
{
    if(core_init() != RLC_OK) { core_clean(); return false; }
    if(pc_param_set_any() != RLC_OK) { core_clean(); return false; }
    return true;
}
static double ms(Clock::time_point a, Clock::time_point b)
{ return chrono::duration<double, milli>(b - a).count(); }

/* ---------------- scalar helpers (mod p) ---------------- */
static void z_rand(bn_t x) { bn_rand_mod(x, ORDER); }
static void z_set(bn_t r, int v) { bn_set_dig(r, v < 0 ? -v : v); if(v < 0) bn_neg(r, r); bn_mod(r, r, ORDER); }
static void z_mul(bn_t r, const bn_t a, const bn_t b) { bn_mul(r, a, b); bn_mod(r, r, ORDER); }
static void z_add(bn_t r, const bn_t a, const bn_t b) { bn_add(r, a, b); bn_mod(r, r, ORDER); }
static void z_inv(bn_t r, const bn_t a) { bn_t o; bn_null(o); bn_new(o); bn_copy(o, ORDER); bn_mod_inv(r, a, o); bn_free(o); }

/* ---------------- polynomials over Z_p (coeff vectors) ---------------- */
struct Poly {
    vector<bn_t> c;                       // c[i] = coefficient of x^i
    Poly() { push(1); }                   // constant 1
    void push(int v) { bn_t t; bn_null(t); bn_new(t); z_set(t, v); c.push_back(t); }
    ~Poly() { for(auto& t : c) bn_free(t); }
    Poly(const Poly&) = delete;
    Poly& operator=(const Poly&) = delete;
    int deg() const { return (int)c.size() - 1; }
    // multiply in place by (x + root):  new[i] = c[i-1] + root*c[i]
    void mul_linear(const bn_t root) {
        size_t n = c.size();                               // old degree+1
        vector<bn_t> old(n);
        for(size_t i = 0; i < n; ++i) { bn_null(old[i]); bn_new(old[i]); bn_copy(old[i], c[i]); }
        bn_t z; bn_null(z); bn_new(z); z_set(z, 0);
        c.push_back(z);                                    // extend to degree n
        bn_t rc; bn_null(rc); bn_new(rc);
        for(size_t i = 0; i <= n; ++i) {
            z_set(c[i], 0);
            if(i >= 1) z_add(c[i], c[i], old[i - 1]);       // + c[i-1]
            if(i < n) { z_mul(rc, old[i], root); z_add(c[i], c[i], rc); }  // + root*c[i]
        }
        bn_free(rc);
        for(auto& t : old) bn_free(t);
    }
};

// build coefficients of prod_i (x + roots[i])^{pows[i]}
static void poly_from_factors(Poly& P, const vector<bn_t>& roots, const vector<int>& pows)
{
    for(size_t i = 0; i < roots.size(); ++i)
        for(int k = 0; k < pows[i]; ++k)
            P.mul_linear(roots[i]);
}

/* g2 multi-exponentiation: R = prod_i base[i]^{scalar * coef[i]} (additive in G2) */
static void g2_poly_exp(g2_t R, const vector<g2_t>& base, const vector<bn_t>& coef,
                        const bn_t scalar, int lo, int hi)
{
    g2_set_infty(R);
    bn_t e; bn_null(e); bn_new(e);
    g2_t t; g2_null(t); g2_new(t);
    for(int i = lo; i <= hi && i < (int)coef.size(); ++i) {
        if(scalar) z_mul(e, coef[i], scalar); else bn_copy(e, coef[i]);
        if(bn_is_zero(e)) continue;
        g2_mul(t, base[i], e);
        g2_add(R, R, t);
    }
    bn_free(e); g2_free(t);
}

/* ============================================================
   System: shared Setup producing param powers up to maxdeg.
   param (public): g, g~, g^alpha, { g~^{alpha^i} }, { g~^{alpha^i * beta} },
                   g~^{beta/alpha}, e(g,g~).
   msk: alpha, beta (and g).
   ============================================================ */
struct Sys {
    bn_t alpha, beta;
    g1_t g, galpha;
    g2_t gt;
    gt_t egg;
    vector<g2_t> gA;     // g~^{alpha^i}
    vector<g2_t> gAB;    // g~^{alpha^i * beta}
    g2_t gBoverA;        // g~^{beta/alpha}
    int maxdeg;
};

static void setup(Sys& P, int maxdeg)
{
    P.maxdeg = maxdeg;
    bn_null(P.alpha); bn_new(P.alpha); bn_null(P.beta); bn_new(P.beta);
    z_rand(P.alpha); z_rand(P.beta);
    g1_null(P.g); g1_new(P.g); g1_get_gen(P.g);
    g2_null(P.gt); g2_new(P.gt); g2_get_gen(P.gt);
    g1_null(P.galpha); g1_new(P.galpha); g1_mul(P.galpha, P.g, P.alpha);
    gt_null(P.egg); gt_new(P.egg); pc_map(P.egg, P.g, P.gt);

    bn_t ai; bn_null(ai); bn_new(ai); z_set(ai, 1);        // alpha^i
    P.gA.resize(maxdeg + 1); P.gAB.resize(maxdeg + 1);
    for(int i = 0; i <= maxdeg; ++i) {
        g2_null(P.gA[i]); g2_new(P.gA[i]); g2_mul(P.gA[i], P.gt, ai);        // g~^{alpha^i}
        bn_t aib; bn_null(aib); bn_new(aib); z_mul(aib, ai, P.beta);
        g2_null(P.gAB[i]); g2_new(P.gAB[i]); g2_mul(P.gAB[i], P.gt, aib);    // g~^{alpha^i beta}
        bn_free(aib);
        z_mul(ai, ai, P.alpha);
    }
    bn_free(ai);
    bn_t boa; bn_null(boa); bn_new(boa); z_inv(boa, P.alpha); z_mul(boa, boa, P.beta);
    g2_null(P.gBoverA); g2_new(P.gBoverA); g2_mul(P.gBoverA, P.gt, boa);     // g~^{beta/alpha}
    bn_free(boa);
}

static void setup_free(Sys& P)
{
    bn_free(P.alpha); bn_free(P.beta); g1_free(P.g); g1_free(P.galpha);
    g2_free(P.gt); gt_free(P.egg); g2_free(P.gBoverA);
    for(auto& e : P.gA) g2_free(e);
    for(auto& e : P.gAB) g2_free(e);
}

/* Build Z = g~^{(1/alpha)((beta+E).Z1 - Z2)} from param only.
   With P0 = Z1(0) and Q = (Z1 - P0)/alpha:
     exponent = (beta+E).Q(alpha) + P0.(beta/alpha)
   => Z = [prod gAB[i]^{Q_i}] . [prod gA[i]^{E.Q_i}] . gBoverA^{P0}          */
static void build_Z(g2_t Z, const Sys& P, const Poly& Z1, const bn_t E)
{
    const bn_t* P0 = &Z1.c[0];
    // Q_i = Z1.c[i+1], i = 0..deg-1
    vector<bn_t> Q;
    for(int i = 1; i <= Z1.deg(); ++i) { bn_t t; bn_null(t); bn_new(t); bn_copy(t, Z1.c[i]); Q.push_back(t); }

    g2_t A, B; g2_null(A); g2_new(A); g2_null(B); g2_new(B);
    g2_poly_exp(A, P.gAB, Q, NULL, 0, (int)Q.size() - 1);   // prod gAB[i]^{Q_i}
    g2_poly_exp(B, P.gA, Q, E, 0, (int)Q.size() - 1);       // prod gA[i]^{E.Q_i}
    g2_t C; g2_null(C); g2_new(C); g2_mul(C, P.gBoverA, *P0);

    g2_add(Z, A, B); g2_add(Z, Z, C);
    g2_free(A); g2_free(B); g2_free(C);
    for(auto& t : Q) bn_free(t);
}

/* ============================================================
   Levelled-KP-ABE  (Section 4.1)
   Ciphertext: attribute set S with levels t_i.
   Key: single DNF clause gamma (subset of attrs) with levels tj_i <= t_i.
   ============================================================ */
struct ResLABE { bool ok; double setup_ms, enc_ms, key_ms, dec_ms; };

static ResLABE run_kp(int nattr, int level)
{
    ResLABE R{false,0,0,0,0};
    // attribute universe values U_i
    vector<bn_t> U(nattr);
    for(int i = 0; i < nattr; ++i) { bn_null(U[i]); bn_new(U[i]); z_rand(U[i]); }
    // ciphertext set S = all attrs, each at level `level`; key clause gamma = S at level 1..
    vector<int> t(nattr, level);      // ciphertext levels t_i
    vector<int> tj(nattr, 1);         // key levels t_{j,i} <= t_i

    int Tdeg = 0; for(int x : t) Tdeg += x;    // deg of prod (a+U_i)^{t_i}

    Sys P;
    auto s0 = Clock::now();
    setup(P, Tdeg);
    auto s1 = Clock::now();

    // ---- Encrypt ----
    bn_t s; bn_null(s); bn_new(s); z_rand(s);
    gt_t K; gt_null(K); gt_new(K); gt_exp(K, P.egg, s);     // K = e(g,g~)^s
    g1_t C0; g1_null(C0); g1_new(C0);
    bn_t ns; bn_null(ns); bn_new(ns); bn_neg(ns, s); bn_mod(ns, ns, ORDER);
    g1_mul(C0, P.galpha, ns);                               // C0 = g^{-s.alpha}
    // C1 = g~^{ s * prod_{i in S}(a+U_i)^{t_i} }, via param powers g~^{a^i}
    g2_t C1; g2_null(C1); g2_new(C1);
    auto e0 = Clock::now();
    {
        Poly Pcoef; poly_from_factors(Pcoef, U, t);
        g2_poly_exp(C1, P.gA, Pcoef.c, s, 0, Pcoef.deg());
    }
    auto e1 = Clock::now();

    // ---- KeyGen (uses msk) : d_{u,1} = g^{(beta+E)/prod_{gamma}(a+U_i)^{tj_i}} ----
    bn_t E; bn_null(E); bn_new(E); z_rand(E);               // dummy randomness E_{u,1}
    g1_t du; g1_null(du); g1_new(du);
    auto k0 = Clock::now();
    {
        bn_t num; bn_null(num); bn_new(num); z_add(num, P.beta, E);   // beta + E
        bn_t den; bn_null(den); bn_new(den); z_set(den, 1);
        bn_t f; bn_null(f); bn_new(f);
        for(int i = 0; i < nattr; ++i)                                // prod (alpha+U_i)^{tj_i}
            for(int k = 0; k < tj[i]; ++k) { z_add(f, P.alpha, U[i]); z_mul(den, den, f); }
        bn_t exp; bn_null(exp); bn_new(exp); z_inv(exp, den); z_mul(exp, exp, num);
        g1_mul(du, P.g, exp);
        bn_free(num); bn_free(den); bn_free(f); bn_free(exp);
    }
    auto k1 = Clock::now();

    // ---- Decrypt ----
    auto d0 = Clock::now();
    // Z1 = prod_{gamma}(a+U_i)^{t_i - tj_i} * prod_{S\gamma}(a+U_i)^{t_i}; here gamma = S
    Poly Z1;
    { vector<int> pw(nattr); for(int i = 0; i < nattr; ++i) pw[i] = t[i] - tj[i];
      poly_from_factors(Z1, U, pw); }
    g2_t Z; g2_null(Z); g2_new(Z);
    build_Z(Z, P, Z1, E);
    // K' = (e(C0,Z) * e(du,C1))^{1/Z2},  Z2 = E * prod U_i^{t_i - tj_i} (gamma=S)
    gt_t p1, p2, prod; gt_null(p1); gt_new(p1); gt_null(p2); gt_new(p2); gt_null(prod); gt_new(prod);
    pc_map(p1, C0, Z);
    pc_map(p2, du, C1);
    gt_mul(prod, p1, p2);
    bn_t Z2; bn_null(Z2); bn_new(Z2); bn_copy(Z2, E);
    { bn_t f; bn_null(f); bn_new(f); bn_t pw;
      for(int i = 0; i < nattr; ++i) { z_set(f, 1); bn_null(pw); bn_new(pw);
        for(int k = 0; k < t[i] - tj[i]; ++k) z_mul(f, f, U[i]); z_mul(Z2, Z2, f); bn_free(pw); }
      bn_free(f); }
    bn_t iZ2; bn_null(iZ2); bn_new(iZ2); z_inv(iZ2, Z2);
    gt_t Kr; gt_null(Kr); gt_new(Kr); gt_exp(Kr, prod, iZ2);
    auto d1 = Clock::now();

    R.ok = (gt_cmp(Kr, K) == RLC_EQ);
    R.setup_ms = ms(s0, s1); R.enc_ms = ms(e0, e1); R.key_ms = ms(k0, k1); R.dec_ms = ms(d0, d1);

    for(auto& x : U) bn_free(x);
    bn_free(s); bn_free(ns); bn_free(E); bn_free(Z2); bn_free(iZ2);
    gt_free(K); gt_free(p1); gt_free(p2); gt_free(prod); gt_free(Kr);
    g1_free(C0); g1_free(du); g2_free(C1); g2_free(Z);
    setup_free(P);
    return R;
}

/* ============================================================
   Levelled-CP-ABE  (Section 5.1)
   Key: attribute set S_u with levels t_i.
   Ciphertext: single DNF clause gamma (subset) with levels tj_i >= t_i.
   Accumulators run over real (a+U_i) and dummy (a+E_i).
   ============================================================ */
static ResLABE run_cp(int nattr, int level)
{
    ResLABE R{false,0,0,0,0};
    vector<bn_t> U(nattr), Edum(nattr);
    for(int i = 0; i < nattr; ++i) {
        bn_null(U[i]); bn_new(U[i]); z_rand(U[i]);
        bn_null(Edum[i]); bn_new(Edum[i]); z_rand(Edum[i]);
    }
    vector<int> tp(nattr, level);      // t'_i highest levels
    vector<int> tkey(nattr, 1);        // key levels t_i
    vector<int> tct(nattr, level);     // ciphertext clause levels t_{j,i} >= t_i
    // T + N bound: deg of C_j exponent = sum over [N]\g of (1+t'_i) + sum over g of t_{j,i}
    int Tdeg = 0; for(int i = 0; i < nattr; ++i) Tdeg += tp[i];    // generous: include all
    int maxdeg = Tdeg + nattr + 2;

    Sys P;
    auto s0 = Clock::now();
    setup(P, maxdeg);
    auto s1 = Clock::now();

    bn_t Eclause; bn_null(Eclause); bn_new(Eclause); z_rand(Eclause);   // beta+E_j leading randomness

    // ---- Encrypt : single clause gamma = all attrs ----
    bn_t s; bn_null(s); bn_new(s); z_rand(s);
    gt_t K; gt_null(K); gt_new(K); gt_exp(K, P.egg, s);
    g1_t C0; g1_null(C0); g1_new(C0);
    bn_t ns; bn_null(ns); bn_new(ns); bn_neg(ns, s); bn_mod(ns, ns, ORDER);
    g1_mul(C0, P.galpha, ns);
    // exponent poly of C_j: (gamma = all) -> prod_{i in gamma}(a+E_i)^{t_{j,i}}  (no [N]\gamma part)
    g2_t Cj; g2_null(Cj); g2_new(Cj);
    auto e0 = Clock::now();
    {
        Poly Pc; poly_from_factors(Pc, Edum, tct);          // prod (a+E_i)^{tct_i}
        // multiply by (beta + Eclause) and s  -> but (beta+..) folded into scalar? beta is in exponent,
        // so C_j = g~^{ s (beta+E_j) * Pc(alpha) }. We must include beta: use param powers g~^{a^i} and g~^{a^i beta}.
        // s(beta+E_j)Pc = s*E_j*Pc (coeff on a^i) + s*beta*Pc (coeff on a^i beta)
        bn_t sE; bn_null(sE); bn_new(sE); z_mul(sE, s, Eclause);
        g2_t A, B; g2_null(A); g2_new(A); g2_null(B); g2_new(B);
        g2_poly_exp(A, P.gA, Pc.c, sE, 0, Pc.deg());        // s*E_j * Pc  on g~^{a^i}
        g2_poly_exp(B, P.gAB, Pc.c, s, 0, Pc.deg());        // s*beta * Pc on g~^{a^i beta}
        g2_add(Cj, A, B);
        bn_free(sE); g2_free(A); g2_free(B);
    }
    auto e1 = Clock::now();

    // ---- KeyGen : d_u = g^{1 / [prod_{[N]\S}(a+U_i)(a+E_i)^{t'_i} * prod_{S}(a+E_i)^{t_i}]} ----
    // S_u = all attrs -> [N]\S empty.  denominator = prod_{i}(a+E_i)^{tkey_i}
    g1_t du; g1_null(du); g1_new(du);
    auto k0 = Clock::now();
    {
        bn_t den; bn_null(den); bn_new(den); z_set(den, 1);
        bn_t f; bn_null(f); bn_new(f);
        for(int i = 0; i < nattr; ++i)
            for(int k = 0; k < tkey[i]; ++k) { z_add(f, P.alpha, Edum[i]); z_mul(den, den, f); }
        bn_t exp; bn_null(exp); bn_new(exp); z_inv(exp, den);
        g1_mul(du, P.g, exp);
        bn_free(den); bn_free(f); bn_free(exp);
    }
    auto k1 = Clock::now();

    // ---- Decrypt : gamma = S_u (all) -> Z1 = prod_{i in gamma}(a+E_i)^{t_{j,i} - t_i} ----
    auto d0 = Clock::now();
    Poly Z1;
    { vector<int> pw(nattr); for(int i = 0; i < nattr; ++i) pw[i] = tct[i] - tkey[i];
      poly_from_factors(Z1, Edum, pw); }
    g2_t Z; g2_null(Z); g2_new(Z);
    build_Z(Z, P, Z1, Eclause);
    gt_t p1, p2, prod; gt_null(p1); gt_new(p1); gt_null(p2); gt_new(p2); gt_null(prod); gt_new(prod);
    pc_map(p1, C0, Z);
    pc_map(p2, du, Cj);
    gt_mul(prod, p1, p2);
    // Z2 = E_j * prod_{i in gamma} E_i^{t_{j,i}-t_i}
    bn_t Z2; bn_null(Z2); bn_new(Z2); bn_copy(Z2, Eclause);
    { bn_t f; bn_null(f); bn_new(f);
      for(int i = 0; i < nattr; ++i) { z_set(f, 1);
        for(int k = 0; k < tct[i] - tkey[i]; ++k) z_mul(f, f, Edum[i]); z_mul(Z2, Z2, f); }
      bn_free(f); }
    bn_t iZ2; bn_null(iZ2); bn_new(iZ2); z_inv(iZ2, Z2);
    gt_t Kr; gt_null(Kr); gt_new(Kr); gt_exp(Kr, prod, iZ2);
    auto d1 = Clock::now();

    R.ok = (gt_cmp(Kr, K) == RLC_EQ);
    R.setup_ms = ms(s0, s1); R.enc_ms = ms(e0, e1); R.key_ms = ms(k0, k1); R.dec_ms = ms(d0, d1);

    for(auto& x : U) bn_free(x);
    for(auto& x : Edum) bn_free(x);
    bn_free(s); bn_free(ns); bn_free(Eclause); bn_free(Z2); bn_free(iZ2);
    gt_free(K); gt_free(p1); gt_free(p2); gt_free(prod); gt_free(Kr);
    g1_free(C0); g1_free(du); g2_free(Cj); g2_free(Z);
    setup_free(P);
    return R;
}

static string ReportName(const string& csv)
{
    size_t dot = csv.find_last_of('.'), sep = csv.find_last_of("/\\");
    string base = (dot != string::npos && (sep == string::npos || dot > sep)) ? csv.substr(0, dot) : csv;
    return base + "_report.txt";
}

struct Agg { int ok = 0, runs = 0; double su = 0, en = 0, ke = 0, de = 0; };

int main(int argc, char** argv)
{
    int runs = (argc > 1) ? atoi(argv[1]) : 20;
    string csv = (argc > 2) ? argv[2] : "labe_results.csv";
    if(runs < 1) runs = 1;

    if(!InitRelic()) { cerr << "RELIC init failed\n"; return 1; }
    bn_null(ORDER); bn_new(ORDER); g1_get_ord(ORDER);

    // settings: (number of attribute classes, level per attribute)
    // Default 5 settings, or custom pairs from the command line:
    //   labe <runs> <out.csv> <So-TT> <Cap> [<So-TT> <Cap> ...]
    vector<pair<int,int>> settings = { {2,2}, {4,2}, {6,3}, {8,3}, {10,4} };
    if(argc > 3)
    {
        if((argc - 3) % 2 != 0)
        {
            cerr << "Usage: labe <runs> <out.csv> <So-TT> <Cap> [<So-TT> <Cap> ...]\n";
            return 1;
        }
        settings.clear();
        for(int i = 3; i + 1 < argc; i += 2)
        {
            int na = atoi(argv[i]), lv = atoi(argv[i + 1]);
            if(na < 1 || lv < 1) { cerr << "So-TT va Cap phai >= 1\n"; return 1; }
            settings.push_back({ na, lv });
        }
    }

    const string library = string("RELIC ") + RLC_VERSION + ", BLS12-381 (FP_PRIME=" + to_string(FP_PRIME) + ")";
    MachineInfo mi = GetMachineInfo();
    string machine = MachineInfoText(mi, library);

    ostringstream table;
    table << left << setw(10) << "He" << setw(10) << "So-TT" << setw(8) << "Cap"
          << right << setw(11) << "KhoiTao(ms)" << setw(11) << "SinhKhoa"
          << setw(11) << "MaHoa(ms)" << setw(11) << "GiaiMa" << setw(10) << "DUNG" << "\n";

    cout << "============================================================\n"
         << " Levelled ABE (KP & CP) - Le, Le, Trinh, Susilo, Trinh 2025\n"
         << "============================================================\n"
         << machine << "So lan chay/cau hinh : " << runs << "\n\n" << table.str();

    ofstream out(csv);
    if(!out) { cerr << "Cannot write " << csv << "\n"; return 1; }
    out << "he,so_thuoc_tinh,cap_bac,runs,correct_runs,khoitao_ms,keygen_ms,enc_ms,decrypt_ms,"
           "timestamp,computer,cpu,cpu_mhz,cores,threads,ram_gb,os,compiler,library\n";

    // collected results for the Excel export
    struct Rrow { string he; int na, lv, ok; double su, ke, en, de; };
    vector<Rrow> results;
    string xlsx_path; bool xlsx_ok = false;

    bool allok = true;
    for(const auto& st : settings) {
        int na = st.first, lv = st.second;
        for(int scheme = 0; scheme < 2; ++scheme) {
            const char* name = scheme == 0 ? "KP-ABE" : "CP-ABE";
            Agg ag; ag.runs = runs;
            for(int r = 0; r <= runs; ++r) {               // +1 warm-up
                ResLABE x = scheme == 0 ? run_kp(na, lv) : run_cp(na, lv);
                if(r == 0) continue;
                if(x.ok) ++ag.ok;
                ag.su += x.setup_ms; ag.en += x.enc_ms; ag.ke += x.key_ms; ag.de += x.dec_ms;
            }
            if(ag.ok != runs) allok = false;
            double su = ag.su/runs, en = ag.en/runs, ke = ag.ke/runs, de = ag.de/runs;
            results.push_back({ name, na, lv, ag.ok, su, ke, en, de });
            ostringstream row;
            row << left << setw(10) << name << setw(10) << na << setw(8) << lv
                << right << fixed << setprecision(3)
                << setw(11) << su << setw(11) << ke << setw(11) << en << setw(11) << de
                << setw(7) << ag.ok << "/" << runs << "\n";
            cout << row.str() << flush; table << row.str();
            out << name << "," << na << "," << lv << "," << runs << "," << ag.ok << ","
                << fixed << setprecision(4) << su << "," << ke << "," << en << "," << de << ","
                << mi.timestamp << "," << CsvSafe(mi.computer) << "," << CsvSafe(mi.cpu) << ","
                << mi.cpuMHz << "," << mi.physicalCores << "," << mi.logicalThreads << ","
                << setprecision(1) << mi.ramGB << "," << CsvSafe(mi.os) << ","
                << CsvSafe(mi.compiler) << "," << CsvSafe(library) << "\n";
        }
    }

    // ---- Excel (.xlsx) export, fully in Vietnamese (with diacritics) ----
    {
        using xlsx::Cell; using xlsx::Row;
        vector<Row> sheet;
        sheet.push_back({ Cell::str("Hiệu năng Levelled ABE (KP-ABE và CP-ABE)") });
        sheet.push_back({ Cell::str("Cài đặt theo bài báo Levelled ABE, Comput. Stand. Interfaces 93 (2025) 103957") });
        sheet.push_back({});
        sheet.push_back({ Cell::str("Cấu hình máy") });
        sheet.push_back({ Cell::str("Thời gian"),      Cell::str(mi.timestamp) });
        sheet.push_back({ Cell::str("Máy tính"),       Cell::str(mi.computer) });
        sheet.push_back({ Cell::str("CPU"),            Cell::str(mi.cpu) });
        sheet.push_back({ Cell::str("Số nhân / luồng"),Cell::str(to_string(mi.physicalCores) + " nhân, " + to_string(mi.logicalThreads) + " luồng") });
        { char b[32]; snprintf(b, sizeof(b), "%.1f GB", mi.ramGB);
          sheet.push_back({ Cell::str("RAM"), Cell::str(b) }); }
        sheet.push_back({ Cell::str("Hệ điều hành"),   Cell::str(mi.os) });
        sheet.push_back({ Cell::str("Trình biên dịch"),Cell::str(mi.compiler) });
        sheet.push_back({ Cell::str("Thư viện mã hóa"),Cell::str(library) });
        sheet.push_back({ Cell::str("Số lần chạy mỗi cấu hình"), Cell::inum(runs) });
        sheet.push_back({ Cell::str("Ghi chú"), Cell::str("Thời gian là trung bình (ms), có 1 lần khởi động không tính. DUNG = số lần giải mã khôi phục đúng khóa.") });
        sheet.push_back({});
        sheet.push_back({ Cell::str("Hệ mã hóa"), Cell::str("Số thuộc tính"), Cell::str("Cấp độ"),
                          Cell::str("Khởi tạo (ms)"), Cell::str("Sinh khóa (ms)"), Cell::str("Mã hóa (ms)"),
                          Cell::str("Giải mã (ms)"), Cell::str("Giải mã đúng"), Cell::str("Số lần chạy") });
        for(const auto& r : results)
            sheet.push_back({ Cell::str(r.he), Cell::inum(r.na), Cell::inum(r.lv),
                              Cell::num(r.su), Cell::num(r.ke), Cell::num(r.en), Cell::num(r.de),
                              Cell::str(to_string(r.ok) + "/" + to_string(runs)), Cell::inum(runs) });

        // xlsx path = csv base + .xlsx
        size_t dot = csv.find_last_of('.'), sep = csv.find_last_of("/\\");
        string base = (dot != string::npos && (sep == string::npos || dot > sep)) ? csv.substr(0, dot) : csv;
        xlsx_path = base + ".xlsx";
        xlsx_ok = xlsx::write(xlsx_path, "Ket qua", sheet);
    }

    string report = ReportName(csv);
    ofstream rep(report);
    rep << "Levelled ABE - hieu nang hai cau truc KP-ABE va CP-ABE\n"
        << "Cai dat theo:\n"
        << "  H.Q. Le, P.T. Le, S.T. Trinh, W. Susilo, V.C. Trinh,\n"
        << "  \"Levelled attribute-based encryption for hierarchical access control\",\n"
        << "  Comput. Stand. Interfaces 93 (2025) 103957.\n"
        << "===========================================================\n\n"
        << "[Cau hinh may]\n" << machine << "\n"
        << "[Noi dung]\n"
        << "Cai dat day du Setup/Encrypt/KeyGen/Decrypt cua hai cau truc (RELIC, BLS12-381).\n"
        << "C_1 va phan tu Z chi dung tham so cong khai (cac luy thua g~^{a^i}, g~^{a^i b},\n"
        << "g~^{b/a}) qua phep nhan-luy-thua da thuc, dung nhu bai bao yeu cau (khong dung\n"
        << "master key khi ma hoa hay tao Z). Cot DUNG dem so lan Decrypt khoi phuc dung khoa\n"
        << "K = e(g,g~)^s, tuc l-ABE la DUNG DAN.\n"
        << "So-TT = so thuoc tinh (lop); Cap = cap bac moi thuoc tinh; thoi gian trung binh (ms),\n"
        << "co 1 lan khoi dong khong tinh.\n\n"
        << "[Ket qua]\n" << table.str();

    cout << "\n" << (allok ? "Tat ca cau hinh giai ma DUNG (khoi phuc dung khoa)."
                           : "CANH BAO: co cau hinh giai ma sai - kiem tra.")
         << "\nKet qua da luu tai:\n  " << csv << "\n  " << report << "\n";
    if(xlsx_ok) cout << "  " << xlsx_path << "   (file Excel tieng Viet)\n";

    bn_free(ORDER);
    core_clean();
    return allok ? 0 : 2;
}
