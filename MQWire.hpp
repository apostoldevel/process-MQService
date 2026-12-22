#pragma once
#include <nlohmann/json.hpp>
#include <zlib.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace apostol
{
enum class MQRole { disabled, edge, hub };
namespace mqservice
{
using Json = nlohmann::json;
using Canonicalizer = std::string (*)(const Json &);
inline Canonicalizer canonicalizer = nullptr;
inline constexpr long long max_integer = 9007199254740991LL;
struct Error : std::runtime_error {
    int status;
    Error(int s, const char *code) : std::runtime_error(code), status(s) {}
};
// Only typed refusals from the adapter can cross the storage boundary.
enum class Refusal { version, session, key, protocol, unauthorized, forbidden };
struct StorageFailure {};
template <class F> auto storage(F f)
{
    try {
        return f();
    } catch (Refusal reason) {
        throw reason;
    } catch (...) {
        throw StorageFailure{};
    }
}
inline Error public_error(Refusal reason)
{
    switch (reason) {
    case Refusal::version: return {400, "ERR-400-180"};
    case Refusal::session: return {400, "ERR-400-181"};
    case Refusal::key: return {400, "ERR-400-182"};
    case Refusal::protocol: return {400, "ERR-400-183"};
    case Refusal::unauthorized: return {401, "unauthorized"};
    case Refusal::forbidden: return {403, "ERR-403-189"};
    }
    return {500, "exchange"};
}
inline void require(bool ok, int status = 400, const char *code = "ERR-400-183")
{
    if (!ok)
        throw Error(status, code);
}
inline std::string field(const Json &j, const char *key)
{
    auto s = j.at(key).get<std::string>();
    require(!s.empty() && s.find('\0') == std::string::npos);
    return s;
}
inline long long cursor(const Json &v)
{
    require(v.is_number_integer() && v >= 0 && v <= max_integer);
    return v.get<long long>();
}
inline MQRole profile(const Json &j)
{
    if (j.is_null() || !j.value("enable", false) || !j.contains("role"))
        return MQRole::disabled;
    auto role = field(j, "role");
    require(role == "edge" || role == "hub");
    for (auto k : {"node", "node_cert_file", "node_key_file", "node_ca_file"})
        field(j, k);
    if (role == "edge") {
        for (auto k : {"url", "token_url"}) {
            auto url = field(j, k);
            require(url.starts_with("https://") && url.size() > 8 && url[8] != '/' &&
                    url.find_first_of("@# \r\n\t") == std::string::npos);
        }
        for (auto k : {"peer", "ca_file", "client_id", "client_secret_file"})
            field(j, k);
        require(j.at("peer") != j.at("node"));
    }
    if (!canonicalizer)
        throw std::runtime_error("MQService: missing canonicalizer");
    return role == "edge" ? MQRole::edge : MQRole::hub;
}
inline Json parse_wire(const std::string &input)
{
    std::vector<std::set<std::string>> names;
    using Event = Json::parse_event_t;
    return Json::parse(input, [&](int depth, Event event, Json &value) {
        require(depth < 64);
        if (event == Event::object_start)
            names.emplace_back();
        if (event == Event::key)
            require(names.back().insert(value.get<std::string>()).second);
        if (event == Event::object_end)
            names.pop_back();
        if (event == Event::value && value.is_number_integer())
            require(value >= -max_integer && value <= max_integer);
        return true;
    });
}
inline constexpr size_t limit = 4 * 1024 * 1024;
inline std::string transform_gzip(const std::string &input, size_t bound, bool compress)
{
    require(input.size() <= limit && bound <= limit, 413, "size");
    z_stream z{};
    int rc = compress ? deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY)
                      : inflateInit2(&z, 31);
    require(rc == Z_OK);
    struct Cleanup {
        z_stream *z;
        bool compress;
        ~Cleanup()
        {
            if (compress)
                deflateEnd(z);
            else
                inflateEnd(z);
        }
    } cleanup{&z, compress};
    z.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(input.data()));
    z.avail_in = static_cast<uInt>(input.size());
    std::string out;
    std::array<Bytef, 16384> block{};
    do {
        z.next_out = block.data();
        z.avail_out = block.size();
        rc = compress ? deflate(&z, Z_FINISH) : inflate(&z, Z_NO_FLUSH);
        require(rc == Z_OK || rc == Z_STREAM_END);
        require(z.total_out <= bound, 413, "size");
        out.append(reinterpret_cast<char *>(block.data()), block.size() - z.avail_out);
    } while (rc != Z_STREAM_END);
    require(!z.avail_in);
    return out;
}
inline std::string gzip(const std::string &s) { return transform_gzip(s, limit, true); }
inline std::string inflate_one(const std::string &s, size_t bound = limit)
{
    return transform_gzip(s, bound, false);
}
struct Request {
    std::string path, key, authorization, body;
    std::string content_type = "application/json", encoding = "gzip", accept_encoding = "gzip", method = "POST";
};
struct Response {
    int status;
    std::string body;
    std::string content_type = "application/json", encoding = "gzip";
    // Preserve individual MQ-Wire-Bytes fields so duplicates cannot be hidden.
    std::vector<std::string> wire_bytes{};
    long long charge() const
    {
        require(wire_bytes.size() == 1);
        const auto &v = wire_bytes.front();
        long long n = 0;
        auto end = v.data() + v.size();
        auto [ptr, ec] = std::from_chars(v.data(), end, n);
        require(ec == std::errc{} && ptr == end && n > 0 && n <= max_integer);
        return n;
    }
    Json json() const
    {
        require(encoding == "gzip");
        return parse_wire(inflate_one(body));
    }
};
inline bool uuid(const std::string &s, bool v4 = false)
{
    if (s.size() != 36)
        return false;
    for (size_t i = 0; i < s.size(); i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return false;
        } else if (std::string_view("0123456789abcdef").find(s[i]) == std::string_view::npos)
            return false;
    }
    return !v4 || (s[14] == '4' && std::string_view("89ab").find(s[19]) != std::string_view::npos);
}
} // namespace mqservice
inline void set_mq_canonicalizer(mqservice::Canonicalizer fn)
{
    if (!fn || mqservice::canonicalizer)
        throw std::logic_error("MQService: invalid canonicalizer registration");
    mqservice::canonicalizer = fn;
}
} // namespace apostol
