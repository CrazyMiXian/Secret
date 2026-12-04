import io, os
ren = {
 "kNonceSize":"kSecNonceSize",
 "kPwdSaltSize":"kSecSaltSize",
 "kPwdHashSize":"kSecPwdHashSize",
 "kSm2PubSize":"kSecPubKeySize",
 "kSm2SigSize":"kSecSigSize",
 "kSm3DigestSize":"kSecDigestSize",
 "kSm4KeySize":"kSecSm4KeySize",
 "kMaxTextSize":"kSecMaxTextSize",
}
files = ["common/Protocol.h","client/KeyStore.cpp","common/AntiReplay.h","common/Protocol.cpp"]
for f in files:
    s = io.open(f, encoding="utf-8-sig").read()
    orig = s
    for a,b in ren.items():
        s = s.replace(a,b)
    if s != orig:
        io.open(f,"w",encoding="utf-8").write(s)
        print("updated", f)
