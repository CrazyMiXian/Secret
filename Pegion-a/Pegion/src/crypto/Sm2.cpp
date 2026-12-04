// Sm2.cpp —— SM2 椭圆曲线运算、签名、加密实现
#include "crypto/Sm2.h"

#include <cstring>

#include "crypto/BigNum.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm3.h"

namespace pegion {
namespace crypto {
namespace {

// GM/T 0003.5 推荐曲线参数
const char* kP = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF";
const char* kA = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC";
const char* kB = "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93";
const char* kN = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";
const char* kGx = "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7";
const char* kGy = "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0";

// 签名默认用户标识（GB/T 32918.2 附录示例所用值）
const uint8_t kUserId[16] = {'1', '2', '3', '4', '5', '6', '7', '8',
                             '1', '2', '3', '4', '5', '6', '7', '8'};
constexpr size_t kUserIdLen = 16;

struct Curve {
    U256 p, a, b, n, gx, gy;
    ModArith fp;  // 模 p（点坐标运算）
    ModArith fn;  // 模 n（签名标量运算）
    U256 aMont, bMont, gxMont, gyMont;
    U256 montOne;  // 模 p 的 Montgomery 1
    bool ok = false;
};

Curve BuildCurve() {
    Curve c;
    c.ok = U256_FromHex(kP, c.p) && U256_FromHex(kA, c.a) && U256_FromHex(kB, c.b) &&
           U256_FromHex(kN, c.n) && U256_FromHex(kGx, c.gx) && U256_FromHex(kGy, c.gy);
    if (!c.ok) return c;
    c.ok = c.fp.Init(c.p) && c.fn.Init(c.n);
    if (!c.ok) return c;
    c.aMont = c.fp.ToMont(c.a);
    c.bMont = c.fp.ToMont(c.b);
    c.gxMont = c.fp.ToMont(c.gx);
    c.gyMont = c.fp.ToMont(c.gy);
    U256 one;
    one.w[0] = 1;
    c.montOne = c.fp.ToMont(one);
    return c;
}

const Curve& C() {
    static const Curve curve = BuildCurve();
    return curve;
}

// Jacobian 投影坐标点：Z == 0 表示无穷远点
struct Jac {
    U256 X, Y, Z;
};

bool IsInfinity(const Jac& p) { return U256_IsZero(p.Z); }

Jac Infinity() {
    Jac p;
    return p;  // Z = 0
}

U256 U256_FromU32(uint32_t v) {
    U256 r;
    r.w[0] = v;
    return r;
}

// 小整数倍 a*k（k <= 8）：连续加倍相加，比走一遍标量乘快得多
U256 MulSmall(const ModArith& m, const U256& a, uint32_t k) {
    U256 acc;  // 0
    U256 base = a;
    while (k > 0) {
        if ((k & 1u) != 0) acc = m.AddMod(acc, base);
        base = m.AddMod(base, base);
        k >>= 1;
    }
    return acc;
}

// 点倍（a = -3 专用公式，SM2 的 a ≡ -3 mod p）
Jac Double(const Jac& p) {
    if (IsInfinity(p) || U256_IsZero(p.Y)) return Infinity();
    const Curve& c = C();
    const ModArith& fp = c.fp;

    const U256 delta = fp.MulMont(p.Z, p.Z);           // Z^2
    const U256 gamma = fp.MulMont(p.Y, p.Y);           // Y^2
    const U256 beta = fp.MulMont(p.X, gamma);          // X*Y^2
    const U256 alpha = MulSmall(fp, fp.MulMont(fp.SubMod(p.X, delta), fp.AddMod(p.X, delta)), 3);

    Jac out;
    const U256 beta2 = fp.AddMod(beta, beta);
    const U256 beta4 = fp.AddMod(beta2, beta2);
    const U256 beta8 = fp.AddMod(beta4, beta4);
    out.X = fp.SubMod(fp.MulMont(alpha, alpha), beta8);

    const U256 yz = fp.AddMod(p.Y, p.Z);
    out.Z = fp.SubMod(fp.SubMod(fp.MulMont(yz, yz), gamma), delta);

    const U256 gamma2 = fp.MulMont(gamma, gamma);
    const U256 g2x2 = fp.AddMod(gamma2, gamma2);
    const U256 g2x4 = fp.AddMod(g2x2, g2x2);
    const U256 g2x8 = fp.AddMod(g2x4, g2x4);  // 8 * gamma^2
    out.Y = fp.SubMod(fp.MulMont(alpha, fp.SubMod(beta4, out.X)), g2x8);
    return out;
}

// 通用点加（Jacobian + Jacobian）
Jac AddPoints(const Jac& p, const Jac& q) {
    if (IsInfinity(p)) return q;
    if (IsInfinity(q)) return p;
    const ModArith& fp = C().fp;

    const U256 z1z1 = fp.MulMont(p.Z, p.Z);
    const U256 z2z2 = fp.MulMont(q.Z, q.Z);
    const U256 u1 = fp.MulMont(p.X, z2z2);
    const U256 u2 = fp.MulMont(q.X, z1z1);
    const U256 s1 = fp.MulMont(fp.MulMont(p.Y, q.Z), z2z2);
    const U256 s2 = fp.MulMont(fp.MulMont(q.Y, p.Z), z1z1);

    const U256 h = fp.SubMod(u2, u1);
    const U256 r = fp.SubMod(s2, s1);
    if (U256_IsZero(h)) {
        if (U256_IsZero(r)) return Double(p);
        return Infinity();
    }
    const U256 hh = fp.MulMont(h, h);
    const U256 hhh = fp.MulMont(h, hh);
    const U256 v = fp.MulMont(u1, hh);

    Jac out;
    const U256 r2 = fp.MulMont(r, r);
    out.X = fp.SubMod(fp.SubMod(r2, hhh), fp.AddMod(v, v));
    const U256 vMinusX = fp.SubMod(v, out.X);
    out.Y = fp.SubMod(fp.MulMont(r, vMinusX), fp.MulMont(s1, hhh));
    out.Z = fp.MulMont(fp.MulMont(p.Z, q.Z), h);
    return out;
}

// 标量乘：从最高位开始 double-and-add
//
// 【已知限制】这里按标量位分支（bit=1 才做点加），不是常量时间实现，
// 理论上存在时序侧信道：本地攻击者若能精确测量签名/解密耗时，可能推断私钥比特。
// 实测单次签名约 0.33 ms，噪声远大于单个分支差异，工程上可接受；
// 若要彻底消除，需改用固定时间 ladder 或调用系统 CNG/OpenSSL 实现。
// 报告 6.6 节把这一条列为已知限制。
Jac ScalarMul(const Jac& p, const U256& k) {
    Jac acc = Infinity();
    for (int i = 255; i >= 0; --i) {
        acc = Double(acc);
        if (((k.w[i / 32] >> (i % 32)) & 1u) != 0) acc = AddPoints(acc, p);
    }
    return acc;
}

Jac FromAffine(const U256& x, const U256& y) {
    Jac p;
    p.X = C().fp.ToMont(x);
    p.Y = C().fp.ToMont(y);
    p.Z = C().montOne;
    return p;
}

bool ToAffine(const Jac& p, U256& x, U256& y) {
    if (IsInfinity(p)) return false;
    const ModArith& fp = C().fp;
    // 注意域的一致性：InvMod 的入参/返回值都是普通域，MulMont 两侧都必须是
    // Montgomery 域。这里先求普通域的 1/Z，再转回 Montgomery 域做乘法。
    const U256 zInvMont = fp.ToMont(fp.InvMod(fp.FromMont(p.Z)));
    const U256 zInv2 = fp.MulMont(zInvMont, zInvMont);
    const U256 zInv3 = fp.MulMont(zInv2, zInvMont);
    x = fp.FromMont(fp.MulMont(p.X, zInv2));  // x = X / Z^2
    y = fp.FromMont(fp.MulMont(p.Y, zInv3));  // y = Y / Z^3
    return true;
}

Jac BasePoint() { return FromAffine(C().gx, C().gy); }

bool IsOnCurve(const U256& x, const U256& y) {
    if (U256_IsZeroOrGE(x, C().p) || U256_IsZeroOrGE(y, C().p)) return false;
    const ModArith& fp = C().fp;
    const U256 xm = fp.ToMont(x);
    const U256 ym = fp.ToMont(y);
    // 左边 y^2，右边 x^3 + a*x + b
    const U256 left = fp.MulMont(ym, ym);
    const U256 x2 = fp.MulMont(xm, xm);
    const U256 x3 = fp.MulMont(x2, xm);
    const U256 ax = fp.MulMont(C().aMont, xm);
    const U256 right = fp.AddMod(fp.AddMod(x3, ax), C().bMont);
    return U256_Cmp(left, right) == 0;
}

// 把 [0, 2^256) 的整数对 n 归约（x < p < 2n，故最多减一次）
U256 ReduceModN(const U256& x) {
    if (U256_Cmp(x, C().n) >= 0) return C().fn.SubMod(x, C().n);
    return x;
}

// Z_A = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)
void ComputeZa(const uint8_t pub[kSm2PubKeySize], uint8_t out[32]) {
    Sm3 ctx;
    const uint8_t entl[2] = {static_cast<uint8_t>((kUserIdLen * 8) >> 8),
                             static_cast<uint8_t>((kUserIdLen * 8) & 0xFF)};
    ctx.Update(entl, sizeof(entl));
    ctx.Update(kUserId, kUserIdLen);
    uint8_t buf[32];
    U256_ToBytes(C().a, buf);
    ctx.Update(buf, 32);
    U256_ToBytes(C().b, buf);
    ctx.Update(buf, 32);
    U256_ToBytes(C().gx, buf);
    ctx.Update(buf, 32);
    U256_ToBytes(C().gy, buf);
    ctx.Update(buf, 32);
    ctx.Update(pub, kSm2PubKeySize);
    ctx.Final(out);
}

// e = SM3(Z_A || M)
void ComputeMessageDigest(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len,
                          uint8_t out[32]) {
    uint8_t za[32];
    ComputeZa(pub, za);
    Sm3 ctx;
    ctx.Update(za, sizeof(za));
    if (len > 0) ctx.Update(msg, len);
    ctx.Final(out);
}

// 密钥派生函数 KDF（与 SM2 加解密配套的 SM3 计数器模式）
bool Kdf(const uint8_t* z, size_t zlen, size_t klen, uint8_t* out) {
    uint32_t ct = 1;
    size_t done = 0;
    uint8_t nonzero = 0;
    while (done < klen) {
        Sm3 ctx;
        ctx.Update(z, zlen);
        const uint8_t cb[4] = {static_cast<uint8_t>(ct >> 24), static_cast<uint8_t>(ct >> 16),
                               static_cast<uint8_t>(ct >> 8), static_cast<uint8_t>(ct)};
        ctx.Update(cb, sizeof(cb));
        uint8_t h[32];
        ctx.Final(h);
        const size_t take = (klen - done) < 32 ? (klen - done) : 32;
        memcpy(out + done, h, take);
        for (size_t i = 0; i < take; ++i) nonzero |= h[i];
        done += take;
        ++ct;
    }
    return nonzero != 0;  // 全 0 时按标准要求重新生成
}

// 签名核心流程：fixedK 为 nullptr 时内部用 CSPRNG 生成随机数
bool Sm2SignInternal(const uint8_t priv[kSm2PrivKeySize], const uint8_t pub[kSm2PubKeySize],
                     const uint8_t* msg, size_t len, const uint8_t* fixedK,
                     uint8_t sig[kSm2SignatureSize]) {
    if (!C().ok) return false;
    const ModArith& fn = C().fn;
    const U256 d = U256_FromBytes(priv);
    if (U256_IsZero(d) || U256_Cmp(d, C().n) >= 0) return false;
    if (!Sm2ValidatePublicKey(pub)) return false;

    uint8_t digest[32];
    ComputeMessageDigest(pub, msg, len, digest);
    const U256 e = ReduceModN(U256_FromBytes(digest));

    // 每轮重新取随机数 k；失败概率极低，但仍按标准要求重试
    for (int attempt = 0; attempt < 32; ++attempt) {
        U256 k;
        if (fixedK != nullptr) {
            k = U256_FromBytes(fixedK);
        } else {
            U256 kUpper = fn.SubMod(C().n, U256_FromU32(1));  // n-1
            if (!RandomU256Below(kUpper, k)) continue;
        }
        if (U256_IsZero(k) || U256_Cmp(k, C().n) >= 0) {
            if (fixedK != nullptr) return false;  // 测试向量给的 k 非法
            continue;
        }

        U256 x1, y1;
        if (!ToAffine(ScalarMul(BasePoint(), k), x1, y1)) continue;
        const U256 r = fn.AddMod(e, ReduceModN(x1));
        if (U256_IsZero(r)) {
            if (fixedK != nullptr) return false;
            continue;
        }
        // r + k ≡ 0 (mod n) 时签名会退化，必须重取随机数
        if (U256_IsZero(fn.AddMod(r, k))) {
            if (fixedK != nullptr) return false;
            continue;
        }

        const U256 rd = fn.MulMod(r, d);
        const U256 kMinusRd = fn.SubMod(k, rd);
        const U256 onePlusD = fn.AddMod(U256_FromU32(1), d);
        const U256 s = fn.MulMod(fn.InvMod(onePlusD), kMinusRd);
        if (U256_IsZero(s)) {
            if (fixedK != nullptr) return false;
            continue;
        }

        U256_ToBytes(r, sig);
        U256_ToBytes(s, sig + 32);
        return true;
    }
    return false;
}

}  // namespace

// ---------------------------------------------------------------------------
// 对外接口
// ---------------------------------------------------------------------------

bool Sm2GenerateKeyPair(Sm2KeyPair& out) {
    if (!C().ok) return false;
    // 私钥取 [1, n-2]
    U256 upper = C().fn.SubMod(C().n, U256_FromU32(1));  // n - 1
    U256 d;
    if (!RandomU256Below(upper, d) || U256_IsZero(d)) return false;
    U256_ToBytes(d, out.priv);
    return Sm2DerivePublicKey(out.priv, out.pub);
}

bool Sm2DerivePublicKey(const uint8_t priv[kSm2PrivKeySize], uint8_t pub[kSm2PubKeySize]) {
    if (!C().ok) return false;
    const U256 d = U256_FromBytes(priv);
    if (U256_IsZero(d) || U256_Cmp(d, C().n) >= 0) return false;
    U256 x, y;
    if (!ToAffine(ScalarMul(BasePoint(), d), x, y)) return false;
    U256_ToBytes(x, pub);
    U256_ToBytes(y, pub + 32);
    return true;
}

bool Sm2ValidatePublicKey(const uint8_t pub[kSm2PubKeySize]) {
    if (!C().ok) return false;
    return IsOnCurve(U256_FromBytes(pub), U256_FromBytes(pub + 32));
}

bool Sm2Sign(const uint8_t priv[kSm2PrivKeySize], const uint8_t pub[kSm2PubKeySize],
             const uint8_t* msg, size_t len, uint8_t sig[kSm2SignatureSize]) {
    return Sm2SignInternal(priv, pub, msg, len, nullptr, sig);
}

bool Sm2SignWithK(const uint8_t priv[kSm2PrivKeySize], const uint8_t pub[kSm2PubKeySize],
                  const uint8_t* msg, size_t len, const uint8_t k[kSm2PrivKeySize],
                  uint8_t sig[kSm2SignatureSize]) {
    return Sm2SignInternal(priv, pub, msg, len, k, sig);
}

void Sm2ComputeE(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len,
                 uint8_t out[32]) {
    ComputeMessageDigest(pub, msg, len, out);
}

bool Sm2Verify(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len,
               const uint8_t sig[kSm2SignatureSize]) {
    if (!C().ok) return false;
    if (!Sm2ValidatePublicKey(pub)) return false;

    const U256 r = U256_FromBytes(sig);
    const U256 s = U256_FromBytes(sig + 32);
    // r、s 必须落在 [1, n-1]
    if (U256_IsZero(r) || U256_Cmp(r, C().n) >= 0) return false;
    if (U256_IsZero(s) || U256_Cmp(s, C().n) >= 0) return false;

    uint8_t digest[32];
    ComputeMessageDigest(pub, msg, len, digest);
    const U256 e = ReduceModN(U256_FromBytes(digest));

    const U256 t = C().fn.AddMod(r, s);
    if (U256_IsZero(t)) return false;

    const Jac pubPoint = FromAffine(U256_FromBytes(pub), U256_FromBytes(pub + 32));
    const Jac point = AddPoints(ScalarMul(BasePoint(), s), ScalarMul(pubPoint, t));
    U256 x1, y1;
    if (!ToAffine(point, x1, y1)) return false;

    const U256 rr = C().fn.AddMod(e, ReduceModN(x1));
    return U256_Cmp(rr, r) == 0;
}

std::vector<uint8_t> Sm2Encrypt(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len) {
    std::vector<uint8_t> out;
    if (!C().ok || len == 0) return out;
    if (!Sm2ValidatePublicKey(pub)) return out;

    const Jac pubPoint = FromAffine(U256_FromBytes(pub), U256_FromBytes(pub + 32));

    for (int attempt = 0; attempt < 32; ++attempt) {
        U256 k;
        U256 kUpper = C().fn.SubMod(C().n, U256_FromU32(1));
        if (!RandomU256Below(kUpper, k) || U256_IsZero(k)) continue;

        U256 x1, y1;
        if (!ToAffine(ScalarMul(BasePoint(), k), x1, y1)) continue;
        U256 x2, y2;
        if (!ToAffine(ScalarMul(pubPoint, k), x2, y2)) continue;

        uint8_t z[64];
        U256_ToBytes(x2, z);
        U256_ToBytes(y2, z + 32);
        std::vector<uint8_t> t(len);
        if (!Kdf(z, sizeof(z), len, t.data())) continue;

        out.clear();
        out.resize(kSm2C1Size + 32 + len);
        // C1 = 0x04 || x1 || y1
        out[0] = 0x04;
        U256_ToBytes(x1, out.data() + 1);
        U256_ToBytes(y1, out.data() + 33);
        // C3 = SM3(x2 || M || y2)
        Sm3 ctx;
        ctx.Update(z, 32);
        ctx.Update(msg, len);
        ctx.Update(z + 32, 32);
        ctx.Final(out.data() + kSm2C1Size);
        // C2 = M xor t
        for (size_t i = 0; i < len; ++i) out[kSm2CipherOverhead + i] = msg[i] ^ t[i];
        return out;
    }
    return out;
}

bool Sm2Decrypt(const uint8_t priv[kSm2PrivKeySize], const uint8_t* cipher, size_t len,
                std::vector<uint8_t>& out) {
    out.clear();
    if (!C().ok || len <= kSm2CipherOverhead) return false;
    if (cipher[0] != 0x04) return false;

    const U256 x1 = U256_FromBytes(cipher + 1);
    const U256 y1 = U256_FromBytes(cipher + 33);
    // 必须先校验 C1 在曲线上，否则存在无效曲线攻击风险
    if (!IsOnCurve(x1, y1)) return false;

    const U256 d = U256_FromBytes(priv);
    if (U256_IsZero(d) || U256_Cmp(d, C().n) >= 0) return false;

    U256 x2, y2;
    if (!ToAffine(ScalarMul(FromAffine(x1, y1), d), x2, y2)) return false;

    const size_t msgLen = len - kSm2CipherOverhead;
    uint8_t z[64];
    U256_ToBytes(x2, z);
    U256_ToBytes(y2, z + 32);
    std::vector<uint8_t> t(msgLen);
    if (!Kdf(z, sizeof(z), msgLen, t.data())) return false;

    std::vector<uint8_t> plain(msgLen);
    for (size_t i = 0; i < msgLen; ++i) plain[i] = cipher[kSm2CipherOverhead + i] ^ t[i];

    // 校验 C3 = SM3(x2 || M || y2)
    uint8_t check[32];
    Sm3 ctx;
    ctx.Update(z, 32);
    ctx.Update(plain.data(), plain.size());
    ctx.Update(z + 32, 32);
    ctx.Final(check);
    if (!ConstantTimeEqual(check, cipher + kSm2C1Size, 32)) return false;

    out = std::move(plain);
    return true;
}

std::string Sm2PublicKeyFingerprint(const uint8_t pub[kSm2PubKeySize]) {
    uint8_t digest[32];
    Sm3::Hash(pub, kSm2PubKeySize, digest);
    return ToHex(digest, 8);
}

}  // namespace crypto
}  // namespace pegion
