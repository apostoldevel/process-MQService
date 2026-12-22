#pragma once
#include "MQWire.hpp"
#include "apostol/base64.hpp"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <memory>
#include <ctime>
namespace apostol::mqservice
{
inline std::string b64(std::string_view bytes)
{
    auto s = base64_encode(bytes);
    while (!s.empty() && s.back() == '=')
        s.pop_back();
    std::replace(s.begin(), s.end(), '+', '-');
    std::replace(s.begin(), s.end(), '/', '_');
    return s;
}
inline std::string decode(std::string s)
{
    auto original = s;
    std::replace(s.begin(), s.end(), '-', '+');
    std::replace(s.begin(), s.end(), '_', '/');
    auto raw = base64_decode(s);
    require(b64(raw) == original);
    return raw;
}
inline std::string hex(const unsigned char *bytes, size_t size)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < size; i++) {
        out += digits[bytes[i] >> 4];
        out += digits[bytes[i] & 15];
    }
    return out;
}
inline std::string hash_bytes(const std::string &s)
{
    unsigned char buf[32];
    require(EVP_Digest(s.data(), s.size(), buf, nullptr, EVP_sha256(), nullptr) == 1);
    return hex(buf, 32);
}
struct Provider {
    std::string audience, secret;
    std::set<std::string> issuers;
};
struct Identity {
    std::string issuer, audience, subject, fingerprint;
};
template <class Lookup> Identity verify_access(const std::string &header, Lookup lookup, long long now)
{
    try {
        require(header.starts_with("Bearer ") && header.size() < 16384);
        auto token = header.substr(7);
        auto a = token.find('.'), b = token.rfind('.');
        require(a < b && parse_wire(decode(token.substr(0, a))).at("alg") == "HS256");
        auto claims = parse_wire(decode(token.substr(a + 1, b - a - 1)));
        auto iss = field(claims, "iss"), aud = field(claims, "aud"), sub = field(claims, "sub");
        auto p = storage([&] { return lookup(aud); });
        require(p.audience == aud && !p.secret.empty() && p.issuers.contains(iss) &&
                cursor(claims.at("exp")) > now);
        auto sig = decode(token.substr(b + 1));
        unsigned char mac[32];
        require(sig.size() == 32 &&
                HMAC(EVP_sha256(), p.secret.data(), static_cast<int>(p.secret.size()),
                     reinterpret_cast<const unsigned char *>(token.data()), b, mac, nullptr) &&
                CRYPTO_memcmp(sig.data(), mac, 32) == 0);
        return {iss, aud, sub, hash_bytes(token)};
    } catch (const std::exception &) {
        throw Error(401, "unauthorized");
    }
}
// The transport adapter owns TLS, form encoding and the protected secret.
template <class Post> std::string access_token(const Json &config, Post post)
{
    require(profile(config) == MQRole::edge);
    Json reply = post(field(config, "token_url"), field(config, "ca_file"), field(config, "client_secret_file"),
                      Json{{"grant_type", "client_credentials"}, {"client_id", field(config, "client_id")}});
    auto token = field(reply, "access_token");
    require(token.find_first_of(" \r\n\t") == std::string::npos);
    return "Bearer " + token;
}
template <auto Free, class T> auto owned(T *p)
{
    require(p != nullptr);
    return std::unique_ptr<T, decltype(Free)>(p, Free);
}
inline auto certificate(const std::string &pem)
{
    auto bio = owned<BIO_free>(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    return owned<X509_free>(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}
inline std::string key_id(X509 *cert)
{
    unsigned char digest[32];
    require(X509_digest(cert, EVP_sha256(), digest, nullptr) == 1);
    return "node:sha256:" + hex(digest, 32);
}
class Credentials
{
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    Key key{nullptr, EVP_PKEY_free};
    std::string local;
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> trust{nullptr, X509_STORE_free};
    auto checked(const std::string &pem, const std::string &kid) const
    {
        auto cert = certificate(pem);
        auto ctx = owned<X509_STORE_CTX_free>(X509_STORE_CTX_new());
        require(X509_STORE_CTX_init(ctx.get(), trust.get(), cert.get(), nullptr) == 1 &&
                X509_verify_cert(ctx.get()) == 1);
        auto usage = X509_get_key_usage(cert.get());
        require(usage != UINT32_MAX && (usage & KU_DIGITAL_SIGNATURE) && X509_check_ca(cert.get()) == 0 &&
                key_id(cert.get()) == kid);
        auto pub = owned<EVP_PKEY_free>(X509_get_pubkey(cert.get()));
        require(EVP_PKEY_base_id(pub.get()) == EVP_PKEY_ED25519);
        return pub;
    }
    static std::string canonical(Json message)
    {
        require(canonicalizer != nullptr);
        message.erase("signature");
        auto bytes = canonicalizer(message);
        require(!bytes.empty());
        return bytes;
    }

  public:
    Credentials(const std::string &pkcs8, const std::string &pem, const std::string &ca)
    {
        trust = owned<X509_STORE_free>(X509_STORE_new());
        require(X509_STORE_add_cert(trust.get(), certificate(ca).get()) == 1);
        local = key_id(certificate(pem).get());
        auto pub = checked(pem, local);
        auto bio = owned<BIO_free>(BIO_new_mem_buf(pkcs8.data(), static_cast<int>(pkcs8.size())));
        auto info = owned<PKCS8_PRIV_KEY_INFO_free>(
            PEM_read_bio_PKCS8_PRIV_KEY_INFO(bio.get(), nullptr, nullptr, nullptr));
        key = owned<EVP_PKEY_free>(EVP_PKCS82PKEY(info.get()));
        require(EVP_PKEY_eq(key.get(), pub.get()) == 1);
    }
    std::string sign(const Json &m) const
    {
        auto bytes = canonical(m);
        unsigned char sig[64];
        size_t n = 64;
        auto ctx = owned<EVP_MD_CTX_free>(EVP_MD_CTX_new());
        require(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
                EVP_DigestSign(ctx.get(), sig, &n, reinterpret_cast<const unsigned char *>(bytes.data()),
                               bytes.size()) == 1 &&
                n == 64);
        return Json{{"alg", "Ed25519"}, {"kid", local}, {"sig", b64({reinterpret_cast<char *>(sig), n})}}
            .dump();
    }
    template <class Cert> void verify(const Json &m, Cert wire_cert) const
    {
        auto signature = parse_wire(field(m, "signature"));
        auto kid = field(signature, "kid"), sig = decode(field(signature, "sig"));
        require(signature.at("alg") == "Ed25519" && sig.size() == 64);
        auto pub = checked(wire_cert(field(m, "source"), kid), kid);
        auto bytes = canonical(m);
        auto ctx = owned<EVP_MD_CTX_free>(EVP_MD_CTX_new());
        require(EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pub.get()) == 1 &&
                EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(sig.data()), sig.size(),
                                 reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size()) == 1);
    }
};
} // namespace apostol::mqservice
