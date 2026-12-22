#pragma once
#include "MQCrypto.hpp"
#include <map>
#include <chrono>
#include <cstdio>

namespace apostol::mqservice
{
using Serial = long long;
inline constexpr auto root = "/mq/v1/sessions";
inline Json list() { return Json::array(); }
inline const Json &array(const Json &j, const char *key)
{
    auto &a = j.at(key);
    require(a.is_array());
    return a;
}
inline std::string utc(Serial time)
{
    std::time_t t = time;
    std::tm tm{};
    char buf[32];
    require(gmtime_r(&t, &tm) && std::strftime(buf, sizeof buf, "%FT%T.000Z", &tm));
    return buf;
}
struct Lane {
    bool operator==(const Lane &) const = default;
    std::string source, target, link;
    Serial published = 0, sent = 0, received = 0;
    unsigned batch = 32, timeout = 60;
    bool results_complete = false;
};
struct Session {
    bool operator==(const Session &) const = default;
    std::string id, peer;
    Serial expires = 0;
    bool closed = false;
    std::map<std::string, Serial> bounds;
    std::map<std::string, std::pair<Serial, Serial>> counts;
    Json totals() const
    {
        Json a = list();
        for (auto &[channel, n] : counts)
            a.push_back({{"channel", channel}, {"messages", n.first}, {"bytes", n.second}});
        return a;
    }
};
struct CacheEntry {
    bool operator==(const CacheEntry &) const = default;
    std::string path, digest;
    int status;
    Json body;
    Serial wire_bytes = 0;
    std::string compressed{};
};
inline void account(std::pair<Serial, Serial> &counts, Serial messages, Serial bytes)
{
    // Totals must also round-trip through the closing JSON document.
    require(counts.first >= 0 && counts.first <= std::numeric_limits<int>::max() - messages &&
            counts.second >= 0 && counts.second <= max_integer - bytes, 500, "exchange");
    counts.first += messages;
    counts.second += bytes;
}
// A callback may reject external input. Failures from starting or committing
// the transaction itself are always internal unless explicitly classified.
template <class Store, class F> auto transact(Store &store, F f)
{
    struct Rejected { Error error; };
    try {
        return store.transaction([&](auto &tx) {
            try {
                return f(tx);
            } catch (const Error &e) {
                throw Rejected{e};
            } catch (const Json::exception &) {
                throw Rejected{{400, "ERR-400-183"}};
            } catch (const std::out_of_range &) {
                throw Rejected{{400, "ERR-400-183"}};
            }
        });
    } catch (const Rejected &r) {
        throw r.error;
    } catch (Refusal r) {
        throw public_error(r);
    } catch (...) {
        throw Error(500, "exchange");
    }
}
inline void check_session(const Session &s, const Json &q, const std::string &peer, Serial now)
{
    require(!s.id.empty(), 400, "ERR-400-181");
    require(s.peer == peer, 403, "ERR-403-189");
    require(!s.closed && now < s.expires && s.id == field(q, "session"), 400, "ERR-400-181");
}
// A channel outside the negotiated set is a protocol error. Missing
// state for a negotiated channel is a storage error.
template <class Tx> Lane &session_lane(Tx &tx, const std::string &channel)
{
    auto &s = tx.session;
    require(s.bounds.contains(channel) == s.counts.contains(channel), 500, "exchange");
    require(s.bounds.contains(channel));
    require(tx.lanes.contains(channel), 500, "exchange");
    return tx.lanes.at(channel);
}
inline void check_result_state(const Json &result)
{
    auto state = field(result, "state");
    if (state == "applied")
        require(result.at("code") == nullptr && result.at("detail") == nullptr);
    else {
        require(state == "parked" || state == "waiting_predecessor" || state == "conflict");
        field(result, "code");
        field(result, "detail");
    }
}
inline void check_result(const Json &result, const Json &m)
{
    require(cursor(result.at("serial")) == cursor(m.at("serial")) &&
            result.at("operation_id") == m.at("payload").value("operation_id", Json(nullptr)));
    check_result_state(result);
}
inline Serial check_message(const Json &m, const std::string &source, const std::string &target,
                            const std::string &channel)
{
    auto n = cursor(m.at("serial"));
    require(n && m.at("source") == source && m.at("target") == target && m.at("channel") == channel &&
            m.at("key") == nullptr);
    field(m, "type");
    field(m, "route");
    field(m.at("payload"), "v");
    auto date = field(m, "created");
    require(date.size() == 24 && date[19] == '.' && date[23] == 'Z' &&
            date.find_first_not_of("0123456789", 20) == 23);
    std::tm tm{};
    auto end = strptime(date.c_str(), "%FT%T", &tm);
    require(end == date.data() + 19 && utc(timegm(&tm)).substr(0, 19) == date.substr(0, 19));
    return n;
}
template <class Tx>
void verify_batch(Tx &tx, const Credentials &keys, const Json &messages, const std::string &channel,
                  const Lane &lane, Serial bound)
{
    require(messages.is_array() && messages.size() <= lane.batch);
    Serial last = 0;
    for (auto &m : messages) {
        auto n = check_message(m, lane.source, lane.target, channel);
        require(n > last && n <= bound);
        keys.verify(m, [&](const auto &source, const auto &kid) {
            return storage([&] { return tx.wire_cert(source, kid); });
        });
        last = n;
    }
}
// The transaction commits the returned seals before the transport sees them.
template <class Tx> Json queue(Tx &tx, const Credentials &keys, const std::string &channel, Serial bound)
{
    auto &lane = tx.lanes.at(channel);
    Json messages = list();
    for (auto m : tx.wire_queue(channel, lane.sent, lane.batch)) {
        auto n = cursor(m.at("serial"));
        if (n > bound)
            break;
        require(n > lane.sent);
        if (m.at("signature") == nullptr) {
            auto saved = tx.wire_seal(channel, n, keys.sign(m));
            m["signature"] = saved.at("signature");
            require(saved == m);
        }
        messages.push_back(m);
    }
    verify_batch(tx, keys, messages, channel, lane, bound);
    return messages;
}
inline Session opened_session(const Json &body, const std::string &peer, std::optional<Serial> now)
{
    auto &versions = array(body, "v_supported");
    require(body.at("v") == "0.4" && std::find(versions.begin(), versions.end(), "0.4") != versions.end());
    Session s;
    s.peer = peer;
    s.id = field(body, "session");
    require(uuid(s.id));
    auto expires = field(body, "expires");
    std::tm tm{};
    auto end = strptime(expires.c_str(), "%FT%T", &tm);
    require(end == expires.data() + 19 && std::string_view(end) == ".000Z");
    s.expires = timegm(&tm);
    require(utc(s.expires) == expires && (!now || s.expires > *now));
    return s;
}
template <class Tx> Json open(Tx &tx, const Json &q, const std::string &peer)
{
    require(q.at("peer") == peer, 403, "ERR-403-189");
    for (auto k : {"name", "version", "build"})
        field(q.at("software"), k);
    auto link = field(q, "link");
    std::map<std::string, Serial> requested;
    for (auto &item : array(q, "lanes")) {
        auto c = field(item, "channel");
        if (!tx.lanes.contains(c))
            continue;
        auto &l = tx.lanes.at(c);
        if (l.link != link || l.target != field(item, "target") || !l.timeout || !l.batch)
            continue;
        bool up = l.source == peer;
        require(up ? l.target == tx.node : l.target == peer && l.source == tx.node);
        auto published = cursor(item.at("published")), received = cursor(item.at("received"));
        require(up ? received == 0 : published == 0 && received <= l.published);
        require(requested.emplace(c, up ? published : l.published).second);
    }
    require(!requested.empty(), 403, "ERR-403-189");
    return storage([&] {
        auto body = tx.wire_open(peer, q);
        auto s = opened_session(body, peer, tx.now());
        for (auto &item : array(body, "lanes")) {
            auto c = field(item, "channel");
            auto bound = requested.at(c);
            auto &l = tx.lanes.at(c);
            require(field(item, "target") == l.target);
            require(cursor(item.at("published")) == (l.source == peer ? 0 : bound));
            auto received = cursor(item.at("received"));
            require(received == (l.source == peer ? l.received : 0) && received <= bound);
            require(s.bounds.emplace(c, bound).second);
            s.counts[c] = {0, 0};
        }
        require(!s.bounds.empty());
        tx.session = std::move(s);
        return body;
    });
}
inline std::string fit_batch(const Json &body, Json &batch, size_t budget)
{
    for (;;) {
        auto bytes = body.dump();
        if (bytes.size() <= limit) {
            try {
                auto packed = gzip(bytes);
                if (packed.size() <= budget)
                    return packed;
            } catch (const Error &e) {
                if (e.status != 413)
                    throw;
            }
        }
        require(batch.size() > 1, 413, "size");
        batch.erase(batch.begin() + batch.size() / 2, batch.end());
    }
}
// Storage returns the immutable first outcome and the current contiguous
// cursor together. A gap can keep the cursor below this message's serial.
template <class Tx>
Json accept_message(Tx &tx, const std::string &channel, const Json &message, Serial bound)
{
    return storage([&] {
        auto receipt = tx.wire_accept(channel, message);
        require(receipt.is_object() && receipt.size() == 2);
        auto &result = receipt.at("result");
        check_result(result, message);
        auto received = cursor(receipt.at("received"));
        auto &lane = tx.lanes.at(channel);
        require(received >= lane.received && received <= bound);
        lane.received = received;
        return result;
    });
}
template <class Tx> Json exchange(Tx &tx, const Credentials &keys, const Json &q, std::string &packed)
{
    auto c = field(q, "channel");
    auto &l = session_lane(tx, c);
    auto bound = tx.session.bounds.at(c);
    bool up = l.target == tx.node;
    auto &messages = array(q, "messages");
    auto &confirm = q.at("confirm");
    auto &results = array(confirm, "results");
    auto ack = cursor(confirm.at("received"));
    require(q.at("target") == l.target && q.at("floor") == nullptr && confirm.at("floor") == "none" &&
            ack <= bound);
    require(up ? (ack == 0 && results.empty()) : messages.empty());
    require(results.size() <= l.batch);
    verify_batch(tx, keys, messages, c, l, bound);
    Json serials = list(), accepted = list(), parked = list(), outcomes = list(), out = list();
    if (!up) {
        for (auto &r : results) {
            auto n = cursor(r.at("serial"));
            require(n && n <= bound && (serials.empty() || cursor(serials.back()) < n));
            auto message = storage([&] {
                auto m = tx.message(c, n);
                require(cursor(m.at("serial")) == n && m.at("payload").is_object());
                return m;
            });
            check_result(r, message);
            storage([&] { tx.save_result(c, n, r); });
            serials.push_back(n);
        }
        if (ack)
            l.sent = std::max(l.sent, ack);
        out = storage([&] { return queue(tx, keys, c, bound); });
    } else
        for (auto &m : messages) {
            auto r = accept_message(tx, c, m, bound);
            outcomes.push_back(r);
            if (r.at("state") == "applied")
                accepted.push_back(r.at("serial"));
            else
                parked.push_back(
                    {{"serial", r.at("serial")}, {"code", r.at("code")}, {"detail", r.at("detail")}});
        }
    Json body = {{"v", "0.4"},
                 {"channel", c},
                 {"target", l.target},
                 {"received", up ? l.received : 0},
                 {"accepted", accepted},
                 {"parked", parked},
                 {"results", outcomes},
                 {"depth", std::max(0LL, bound - (up ? l.received : l.sent))},
                 {"messages", out},
                 {"floor", nullptr},
                 {"confirmed", {{"received", ack}, {"floor", "none"}, {"results", serials}}}};
    auto budget = cursor(q.at("max_bytes"));
    packed = fit_batch(body, body.at("messages"), budget);
    return body;
}
template <class Tx> Json close(Tx &tx, const Json &q)
{
    auto &s = tx.session;
    auto result = field(q, "result");
    require(result == "ok" || result == "partial" || result == "failed");
    require(!s.bounds.empty() && s.bounds.size() == s.counts.size(), 500, "exchange");
    for (const auto &item : s.bounds)
        session_lane(tx, item.first);
    auto counts = s.counts;
    for (auto &row : array(q, "lanes")) {
        auto c = field(row, "channel");
        auto messages = cursor(row.at("messages"));
        require(messages <= std::numeric_limits<int>::max() && counts.contains(c) &&
                counts.at(c) == std::pair{messages, cursor(row.at("bytes"))});
        counts.erase(c);
    }
    require(counts.empty());
    if (result == "ok")
        for (auto &[c, bound] : s.bounds) {
            auto &lane = tx.lanes.at(c);
            require(lane.target == tx.node ? lane.received >= bound
                                           : lane.sent >= bound && lane.results_complete);
        }
    s.closed = true;
    return {
        {"v", "0.4"}, {"session", s.id}, {"result", result}, {"evidence", list()}, {"evidence_pending", false}};
}
inline Json check_lane_reply(const Json &q, const Json &body)
{
    require(body.at("channel") == q.at("channel") && body.at("target") == q.at("target") &&
            body.at("floor") == nullptr);
    auto &confirm = q.at("confirm");
    auto &ack = body.at("confirmed");
    require(ack.at("floor") == "none" && ack.at("received") == confirm.at("received"));
    Json numbers = list();
    for (auto &r : array(confirm, "results"))
        numbers.push_back(r.at("serial"));
    require(array(ack, "results") == numbers);
    array(body, "messages");
    auto &results = array(body, "results");
    auto &sent = array(q, "messages");
    cursor(body.at("received"));
    require(results.size() == sent.size());
    cursor(body.at("depth"));

    Json accepted = list(), parked = list();
    for (size_t i = 0; i < results.size(); ++i) {
        auto &r = results[i];
        check_result(r, sent[i]);
        if (r.at("state") == "applied")
            accepted.push_back(r.at("serial"));
        else
            parked.push_back({{"serial", r.at("serial")}, {"code", r.at("code")}, {"detail", r.at("detail")}});
    }
    require(array(body, "accepted") == accepted && array(body, "parked") == parked);
    return numbers;
}
inline void check_close_reply(const Json &q, const Json &body)
{
    require(body.at("v") == "0.4" && body.at("session") == q.at("session") &&
            body.at("result") == q.at("result") && array(body, "evidence").empty() &&
            body.at("evidence_pending") == false);
}
// A replay belongs to the original call, even after its session has expired
// or the peer has negotiated a different set of channels.
inline void check_cached_reply(const std::string &path, const Json &q, const Json &body,
                               const std::string &node, const std::string &peer)
{
    if (path == root) {
        auto session = opened_session(body, peer, std::nullopt);
        auto &requested = array(q, "lanes");
        for (auto &lane : array(body, "lanes")) {
            auto c = field(lane, "channel");
            auto target = field(lane, "target");
            auto it = std::find_if(requested.begin(), requested.end(), [&](const auto &item) {
                return item.at("channel") == c && item.at("target") == target;
            });
            require(it != requested.end());
            auto received = cursor(lane.at("received"));
            auto published = cursor(lane.at("published"));
            require(target == session.peer ? received == 0 && published >= cursor(it->at("received"))
                                           : published == 0 && received <= cursor(it->at("published")));
            require(session.bounds.emplace(c, published).second);
        }
        require(!session.bounds.empty());
    } else if (path.find("/lanes/") == std::string::npos) {
        check_close_reply(q, body);
    } else {
        check_lane_reply(q, body);
        auto &messages = array(body, "messages");
        bool up = q.at("target") == node;
        require(up ? messages.empty() : body.at("received") == 0);
        auto last = cursor(q.at("confirm").at("received"));
        for (auto &m : messages) {
            auto n = check_message(m, node, peer, field(q, "channel"));
            require(n > last);
            field(m, "signature");
            last = n;
        }
    }
}
inline Response problem(const Request &req, int status, const std::string &code)
{
    Json j = {{"type", "urn:apostol:error:" + code},
              {"title", "Exchange request rejected"},
              {"status", status},
              {"code", code},
              {"v", "0.4"},
              {"instance", req.path.substr(0, 512)},
              {"v_supported", {"0.4"}}};
    return {status, gzip(j.dump()), "application/problem+json"};
}
// transaction() serializes the peer and call key, rolls back on exceptions,
// and returns only after commit. No network calls inside the transaction.
template <class Store, class Lookup>
Response handle(Store &store, const Credentials &keys, Lookup lookup, const Request &req)
{
    try {
        require(req.method == "POST", 405, "method");
        require(req.encoding == "gzip" && req.accept_encoding == "gzip" &&
                    req.content_type == "application/json",
                415, "encoding");
        auto now = storage([&] { return store.now(); });
        auto id = verify_access(req.authorization, lookup, now);
        require(uuid(req.key, true));
        auto bytes = inflate_one(req.body), digest = hash_bytes(bytes);
        auto q = parse_wire(bytes);

        return transact(store, [&](auto &tx) -> Response {
            auto peer = storage([&] { return tx.wire_peer(id); });
            require(!peer.empty(), 403, "ERR-403-189");
            // Lock the verified peer and key, then load a fresh cache snapshot.
            // The digest covers the original bytes, including JSON whitespace.
            storage([&] { tx.wire_lock(peer, req.key, digest, q); });
            auto key = std::pair{peer, req.key};
            auto old = storage([&] { return tx.cached(key, digest); });
            auto locked_at = storage([&] { return tx.now(); });
            if (old) {
                auto &entry = *old;
                require(entry.path.starts_with(root) && entry.digest.size() == 64 &&
                        entry.digest.find_first_not_of("0123456789abcdef") == std::string::npos,
                        500, "exchange");
                require(entry.path == req.path && entry.digest == digest, 400, "ERR-400-182");
                // Trust can change during the retention period.
                auto recheck = [&](const Json &obj) {
                    if (obj.contains("messages"))
                        for (auto &m : array(obj, "messages"))
                            keys.verify(m, [&](const auto &node, const auto &kid) {
                                return storage([&] { return tx.wire_cert(node, kid); });
                            });
                };
                recheck(q);
                return storage([&] {
                    bool lane = req.path.find("/lanes/") != std::string::npos;
                    require(entry.status == (req.path == root ? 201 : 200) && entry.body.at("v") == "0.4");
                    check_cached_reply(req.path, q, entry.body, tx.node, peer);
                    Response res{entry.status, lane ? entry.compressed : gzip(entry.body.dump())};
                    if (lane) {
                        require(entry.wire_bytes > 0 && entry.wire_bytes <= max_integer &&
                                res.json() == entry.body &&
                                res.body.size() <= static_cast<size_t>(cursor(q.at("max_bytes"))));
                        res.wire_bytes.push_back(std::to_string(entry.wire_bytes));
                    } else {
                        require(entry.wire_bytes == 0 && entry.compressed.empty());
                    }
                    // Only a refused binding is reported to the caller. Any other
                    // failure to verify a stored message is a storage error.
                    try {
                        recheck(entry.body);
                    } catch (Refusal r) {
                        require(r == Refusal::forbidden);
                        throw;
                    }
                    return res;
                });
            }
            require(q.at("v") == "0.4", 400, "ERR-400-180");
            Json body;
            Response res{req.path == root ? 201 : 200, {}};
            Serial charge = 0;
            if (req.path == root)
                body = open(tx, q, peer);
            else {
                auto &s = tx.session;
                check_session(s, q, peer, locked_at);
                auto path = root + std::string("/") + s.id;
                if (req.path == path + "/close")
                    body = close(tx, q);
                else {
                    auto c = field(q, "channel");
                    require(req.path == path + "/lanes/" + c && c.find_first_of("/?#%") == std::string::npos);
                    body = exchange(tx, keys, q, res.body);
                    charge = req.body.size() + res.body.size();
                    res.wire_bytes.push_back(std::to_string(charge));
                    account(s.counts.at(c), q.at("messages").size() + body.at("messages").size(), charge);
                }
            }
            if (!charge)
                res.body = gzip(body.dump());
            storage([&] {
                tx.persist(key, q, CacheEntry{req.path, digest, res.status, std::move(body), charge,
                                              charge ? res.body : std::string{}},
                           std::max(tx.session.expires, tx.now() + 86400));
            });
            return res;
        });
    } catch (const Error &e) {
        return problem(req, e.status, e.what());
    } catch (const Json::exception &) {
        return problem(req, 400, "ERR-400-183");
    } catch (Refusal r) {
        auto e = public_error(r);
        return problem(req, e.status, e.what());
    } catch (...) {
        return problem(req, 500, "exchange");
    }
}
// The caller retains the complete request across retries. Local state is
// updated in a new transaction after a successful response.
template <class Tx> Json start(const Tx &tx, const std::string &link, const Json &software)
{
    Json a = list();
    for (auto &[c, l] : tx.lanes)
        if (l.link == link)
            a.push_back(
                {{"channel", c}, {"target", l.target}, {"published", l.published}, {"received", l.received}});
    return {{"v", "0.4"}, {"peer", tx.node}, {"link", link}, {"software", software}, {"lanes", a}};
}
template <class Tx> void attach(Tx &tx, const std::string &peer, const Json &request, const Response &response)
{
    require(response.status == 201 && response.content_type == "application/json");
    auto body = response.json();
    auto s = opened_session(body, peer, tx.now());
    auto &requested = array(request, "lanes");
    for (auto &item : array(body, "lanes")) {
        auto c = field(item, "channel");
        auto it =
            std::find_if(requested.begin(), requested.end(), [&](auto &x) { return x.at("channel") == c; });
        auto &l = tx.lanes.at(c);
        bool up = l.source == tx.node;
        require(it != requested.end() && l.target == field(item, "target") &&
                (up ? l.target == peer : l.source == peer && l.target == tx.node));
        auto bound = cursor((up ? *it : item).at("published"));
        require(up ? cursor(item.at("published")) == 0 && cursor(item.at("received")) <= bound
                   : cursor(item.at("received")) == 0 && l.received <= bound);
        require(s.bounds.emplace(c, bound).second);
        s.counts[c] = {0, 0};
    }
    require(!s.bounds.empty());
    tx.session = s;
}
template <class Tx>
Json next_batch(Tx &tx, const Credentials &keys, const std::string &channel, size_t max_bytes = limit) try
{
    auto &s = tx.session;
    require(!s.closed && storage([&] { return tx.now(); }) < s.expires);
    auto &l = session_lane(tx, channel);
    auto bound = s.bounds.at(channel);
    bool up = l.source == tx.node;
    Json q = {{"v", "0.4"},
              {"session", s.id},
              {"channel", channel},
              {"target", l.target},
              {"floor", nullptr},
              {"messages", up ? storage([&] { return queue(tx, keys, channel, bound); }) : list()},
              {"max_bytes", max_bytes},
              {"confirm",
               {{"received", up ? 0 : l.received},
                {"floor", "none"},
                {"results", up ? list() : storage([&] {
                    auto pending = tx.wire_pending(channel, l.batch);
                    require(pending.is_array() && pending.size() <= l.batch);
                    Serial last = 0;
                    for (const auto &result : pending) {
                        auto n = cursor(result.at("serial"));
                        require(n > last && n <= bound);
                        check_result_state(result);
                        if (result.at("operation_id").is_null())
                            require(result.at("state") == "parked");
                        else
                            require(uuid(field(result, "operation_id")));
                        last = n;
                    }
                    return pending;
                })}}}};
    fit_batch(q, up ? q.at("messages") : q.at("confirm").at("results"), limit);
    return q;
} catch (Refusal r) {
    throw public_error(r);
} catch (StorageFailure &) {
    throw Error(500, "exchange");
}
template <class Tx>
void apply_response(Tx &tx, const Credentials &keys, const Request &request, const Response &response)
{
    require(response.status == 200 && response.content_type == "application/json");
    auto bytes = inflate_one(request.body);
    auto q = parse_wire(bytes), body = response.json();
    require(static_cast<Serial>(response.body.size()) <= cursor(q.at("max_bytes")));
    auto charge = response.charge();
    auto c = field(q, "channel");
    auto &s = tx.session;
    require(uuid(request.key, true));
    // The adapter locks (peer, key) and reads the durable marker on a fresh
    // snapshot. Insertion rolls back with all other changes on any failure.
    Json marker = {{"session", field(q, "session")}, {"channel", c}, {"path", request.path},
                   {"digest", hash_bytes(bytes)}, {"response", body}, {"wire_bytes", charge}};
    auto previous = storage([&] { return tx.mark_finished(s.peer, request.key, marker, q); });
    if (previous) {
        require(*previous == marker, 400, "ERR-400-182");
        return;
    }
    check_session(s, q, s.peer, storage([&] { return tx.now(); }));
    require(request.path == root + std::string("/") + s.id + "/lanes/" + c);
    auto &l = session_lane(tx, c);
    auto bound = s.bounds.at(c);
    bool up = l.source == tx.node;
    require(body.at("v") == "0.4" && body.at("channel") == c && body.at("target") == l.target &&
            body.at("floor") == nullptr);
    auto numbers = check_lane_reply(q, body);
    auto &messages = array(body, "messages");
    auto &results = array(body, "results");
    auto &sent = array(q, "messages");
    auto n = cursor(body.at("received"));
    require(n <= bound && (up ? messages.empty() : n == 0));
    auto depth = cursor(body.at("depth"));
    require(up ? depth == bound - n : depth <= bound - cursor(q.at("confirm").at("received")));
    verify_batch(tx, keys, messages, c, l, bound);
    if (up) {
        for (auto &r : results)
            storage([&] { tx.save_result(c, cursor(r.at("serial")), r); });
        // A retry can be smaller than the batch already received by the peer.
        if (!sent.empty())
            l.sent = std::max(l.sent, std::min(n, cursor(sent.back().at("serial"))));
    } else {
        for (auto &k : numbers)
            storage([&] { tx.ack_result(c, cursor(k)); });
        for (auto &m : messages)
            accept_message(tx, c, m, bound);
    }
    auto &count = s.counts.at(c);
    account(count, sent.size() + messages.size(), charge);
}
// The completion marker, outcomes, acknowledgements and totals commit together.
template <class Store>
void finish(Store &store, const Credentials &keys, const Request &request, const Response &response)
{
    transact(store, [&](auto &tx) { apply_response(tx, keys, request, response); });
}
inline Json closing(const Session &s, const std::string &result)
{
    return {{"v", "0.4"}, {"session", s.id}, {"lanes", s.totals()}, {"result", result}};
}
inline void complete(Session &session, const Json &request, const Response &response)
{
    require(response.status == 200 && response.content_type == "application/json");
    auto body = response.json();
    require(request.at("session") == session.id);
    check_close_reply(request, body);
    session.closed = true;
}
} // namespace apostol::mqservice
