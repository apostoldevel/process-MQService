#include "../MQSession.hpp"
#include <cassert>
#include <fstream>
#include <mutex>
#include <iostream>
#include <future>
#include <optional>
#include <utility>
using namespace apostol;
using namespace apostol::mqservice;

template <class F> void rejects(F f, int status = 400, std::string code = "ERR-400-183")
{
    try {
        f();
    } catch (const Error &e) {
        assert(e.status == status && e.what() == code);
        return;
    }
    assert(false);
}

void problem_is(const Response &reply, int status, const std::string &code)
{
    auto body = reply.json();
    if (reply.status != status || body.at("code") != code)
        std::cerr << "expected " << code << ", got " << body.value("code", "success") << "\n";
    assert(reply.status == status && reply.content_type == "application/problem+json" &&
           body.at("status") == status && body.at("code") == code);
}
void wire_tests()
{
    assert(profile(Json::object()) == MQRole::disabled);
    assert(profile({{"enable", false}, {"role", "edge"}}) == MQRole::disabled);
    rejects([] { profile({{"enable", true}, {"role", "invalid"}}); });
    rejects([] { parse_wire(R"({"a":[{"b":1,"\u0062":2}]})"); });
    Json large = {{"messages", {std::string(limit / 2, 'x'), std::string(limit / 2, 'y')}}};
    fit_batch(large, large.at("messages"), limit);
    assert(large.at("messages").size() == 1);
    auto z = gzip("hello");
    assert(inflate_one(z, 5) == "hello");
    rejects([&] { inflate_one(z, 4); }, 413, "size");
    rejects([&] { inflate_one(z + z, 10); });
    rejects([&] { inflate_one(z.substr(1), 10); });
}

std::string read_file(std::string path)
{
    std::ifstream f(path);
    assert(f);
    return {std::istreambuf_iterator<char>(f), {}};
}
std::string uid(int i)
{
    char buf[48];
    std::snprintf(buf, sizeof buf, "00000000-0000-4000-8000-%012d", i);
    return buf;
}
using Index = std::pair<std::string, Serial>;
struct Probe {
    int accepts = 0;
    std::string fail, refuse;
    bool rollback_once = false;
    std::function<void(Json &)> alter, alter_open;
    void hit(const std::string &point) const
    {
        if (fail == point)
            throw std::runtime_error("private diagnostic");
    }
};
struct State {
    bool operator==(const State &) const = default;
    std::shared_ptr<Probe> probe = std::make_shared<Probe>();
    std::map<Index, Json> current;
    std::string node, fingerprint;
    Serial clock = 1700000000;
    int sequence = 0;
    bool is_edge = false;
    Session session;
    std::map<std::string, Lane> lanes;
    using Call = std::pair<std::string, std::string>;
    std::map<Call, CacheEntry> cache;
    std::map<Call, Serial> expiry;
    std::optional<CacheEntry> cached(const Call &key, const std::string &) const
    {
        if (cache.contains(key) && expiry.at(key) > now())
            return cache.at(key);
        return {};
    }
    void persist(const Call &key, const Json &, CacheEntry entry, Serial until)
    {
        cache.insert_or_assign(key, std::move(entry));
        expiry[key] = until;
    }
    std::map<std::pair<std::string, std::string>, std::string> certs;
    std::map<Index, Json> messages, first, results, pending;
    std::map<std::pair<std::string, std::string>, Json> finished;
    Serial now() const { return clock; }
    Json wire_open(const std::string &peer, const Json &q)
    {
        Json selected = list();
        Serial expires = 0;
        for (auto &item : array(q, "lanes")) {
            auto c = field(item, "channel");
            if (!lanes.contains(c))
                continue;
            auto &l = lanes.at(c);
            if (l.link != field(q, "link") || l.target != field(item, "target") || !l.timeout || !l.batch)
                continue;
            expires = std::max(expires, now() + l.timeout);
            selected.push_back({{"channel", c}, {"target", l.target},
                                {"published", l.source == peer ? 0 : l.published},
                                {"received", l.source == peer ? l.received : 0}});
        }
        Json body = {{"v", "0.4"}, {"session", uid(++sequence)}, {"v_supported", {"0.4"}},
                     {"expires", utc(expires)}, {"lanes", selected}};
        if (probe->alter_open)
            probe->alter_open(body);
        return body;
    }
    std::string wire_peer(const Identity &id) const
    {
        return id.fingerprint == fingerprint && id.subject == "session" && id.audience == "client" &&
                       id.issuer == "issuer" ? "edge" : "";
    }
    // Store::transaction already holds the mutex for the entire snapshot.
    void wire_lock(const std::string &, const std::string &, const std::string &, const Json &) const
    {
        probe->hit("lock");
    }
    std::string wire_cert(const std::string &peer, const std::string &kid) const
    {
        if (probe->refuse == peer)
            throw Refusal::forbidden;
        if (!certs.contains({peer, kid}))
            throw Refusal::protocol;
        return certs.at({peer, kid});
    }
    Json wire_queue(std::string c, Serial after, unsigned batch) const
    {
        probe->hit("queue");
        Json a = list();
        for (auto &[k, m] : messages)
            if (k.first == c && k.second > after && a.size() < batch)
                a.push_back(m);
        return a;
    }
    Json wire_seal(std::string c, Serial n, std::string sig)
    {
        auto &m = messages.at({c, n});
        if (m.at("signature") == nullptr)
            m["signature"] = sig;
        return m;
    }
    Json message(std::string c, Serial n) const { return messages.at({c, n}); }
    Json wire_accept(std::string c, const Json &m)
    {
        auto n = cursor(m.at("serial"));
        Index key{c, n};
        ++probe->accepts;
        auto receipt = [&] {
            Serial received = 0;
            while (first.contains({c, received + 1}))
                ++received;
            Json value = {{"result", first.at(key)}, {"received", received}};
            if (probe->alter)
                probe->alter(value);
            return value;
        };
        if (first.contains(key)) {
            if (messages.at(key) != m)
                throw Refusal::protocol;
            return receipt();
        }
        messages[key] = m;
        bool parked = m.at("type") == "unknown";
        Json r = {{"serial", n},
                  {"operation_id", m.at("payload").at("operation_id")},
                  {"state", parked ? "parked" : "applied"},
                  {"code", nullptr},
                  {"detail", nullptr}};
        if (parked) {
            r["code"] = "ERR-400-188";
            r["detail"] = "Unknown type";
        }
        if (m.at("type") == "dependent" && !first.contains({c, n - 1})) {
            r["state"] = "waiting_predecessor";
            r["code"] = "waiting";
            r["detail"] = "Missing predecessor";
        }
        first[key] = current[key] = r;
        Index successor{c, n + 1};
        if (current.contains(successor) && current.at(successor).at("state") == "waiting_predecessor")
            current[successor].update(Json{{"state", "applied"}, {"code", nullptr}, {"detail", nullptr}});
        if (is_edge)
            pending[key] = r;
        probe->hit("accept");
        return receipt();
    }
    Json wire_pending(std::string c, unsigned batch) const
    {
        probe->hit("pending");
        Json a = list();
        for (auto &[k, r] : pending)
            if (k.first == c && a.size() < batch)
                a.push_back(r);
        return a;
    }
    void save_result(std::string c, Serial n, const Json &r)
    {
        auto [it, added] = results.emplace(Index{c, n}, r);
        if (!added && it->second != r)
            throw Refusal::protocol;
        probe->hit("save");
    }
    bool results_complete(std::string c, Serial n) const
    {
        for (; n > 0; --n)
            if (!results.contains({c, n}))
                return false;
        return true;
    }
    void ack_result(std::string c, Serial n) { pending.erase({c, n}); probe->hit("ack"); }
    std::optional<Json> mark_finished(std::string peer, std::string key, const Json &marker, const Json &)
    {
        auto [it, added] = finished.emplace(std::pair{peer, key}, marker);
        probe->hit("marker");
        if (!added)
            return it->second;
        return {};
    }
};
struct Store : State {
    mutable std::mutex lock;
    Serial now() const
    {
        std::lock_guard guard(lock);
        return State::now();
    }
    template <class F> auto transaction(F f)
    {
        std::lock_guard guard(lock);
        State copy = *this;
        for (auto &[c, bound] : copy.session.bounds)
            if (copy.lanes.contains(c))
                copy.lanes.at(c).results_complete = copy.results_complete(c, bound);
        auto commit = [&] {
            if (std::exchange(probe->rollback_once, false))
                throw std::runtime_error("rollback");
            probe->hit("commit");
            static_cast<State &>(*this) = std::move(copy);
        };
        if constexpr (std::is_void_v<decltype(f(copy))>) {
            f(copy);
            commit();
        } else {
            auto reply = f(copy);
            commit();
            return reply;
        }
    }
};
void rollback(Store &store, const Credentials &keys, const Request &req, const Response &reply,
              std::string point)
{
    State before = store;
    store.probe->fail = point;
    try {
        finish(store, keys, req, reply);
        assert(false);
    } catch (const Error &e) {
        assert(e.status == 500 && std::string(e.what()) == "exchange");
    }
    store.probe->fail.clear();
    assert(store.first == before.first && store.messages == before.messages && store.current == before.current &&
           store.results == before.results && store.pending == before.pending && store.finished == before.finished &&
           store.session.counts == before.session.counts);
    for (auto &[c, l] : before.lanes)
        assert(l.sent == store.lanes.at(c).sent && l.received == store.lanes.at(c).received);
}
Json message(std::string c, Serial n, std::string type = "event")
{
    return {{"source", c == "up" ? "edge" : "hub"},
            {"target", c == "up" ? "hub" : "edge"},
            {"channel", c},
            {"serial", n},
            {"type", type},
            {"route", "event/new"},
            {"created", "2026-12-22T10:00:00.000Z"},
            {"payload", {{"v", "0.4"}, {"operation_id", uid(n)}}},
            {"key", nullptr},
            {"signature", nullptr}};
}
std::string jwt(const Provider &p, Serial exp)
{
    auto bytes = b64(R"({"alg":"HS256"})") + "." +
                 b64(Json{{"aud", p.audience}, {"iss", "issuer"}, {"sub", "session"}, {"exp", exp}}.dump());
    unsigned char buf[32];
    assert(HMAC(EVP_sha256(), p.secret.data(), p.secret.size(),
                reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), buf, nullptr));
    return bytes + "." + b64({reinterpret_cast<char *>(buf), 32});
}
#ifdef TEST_CANONICALIZER
void controls(const Json &fixtures, const Credentials &ek, const Credentials &hk, const State &trusted)
{
    Store local, remote;
    // Verify a signature against fixed bytes without calling the signing
    // implementation's serializer or its signature verification helper.
    const auto probe = Json::parse(R"({"source":"edge","n":1e-6,"signature":null,"z":-0.0})");
    const std::string bytes = R"({"n":0.000001,"source":"edge","z":0})";
    auto signature = Json::parse(ek.sign(probe));
    auto sig = decode(field(signature, "sig"));
    auto cert = certificate(trusted.wire_cert("edge", field(signature, "kid")));
    auto ctx = owned<EVP_MD_CTX_free>(EVP_MD_CTX_new());
    assert(EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, X509_get0_pubkey(cert.get())) == 1);
    assert(EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(sig.data()), sig.size(),
                            reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size()) == 1);

    auto up = fixtures.at(0), down = fixtures.at(1);
    local.is_edge = true;
    local.node = field(up, "source");
    remote.node = field(up, "target");
    auto a = field(up, "channel"), b = field(down, "channel");
    for (auto &[key, pem] : trusted.certs) {
        auto name = key.first == "edge" ? local.node : remote.node;
        local.certs[{name, key.second}] = pem;
    }
    remote.certs = local.certs;
    local.lanes = remote.lanes = {{a, {local.node, remote.node, "link"}},
                                  {b, {remote.node, local.node, "link"}}};
    local.messages[{a, 1}] = up;
    remote.messages[{b, 1}] = down;
    local.lanes.at(a).published = remote.lanes.at(b).published = 1;
    auto q = start(local, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}});
    attach(local, remote.node, q, {201, gzip(open(remote, q, local.node).dump())});
    int i = 0;
    auto transfer = [&](const std::string &channel) {
        auto batch = next_batch(local, ek, channel);
        Request req{root + std::string("/") + local.session.id + "/lanes/" + channel,
                    uid(++i), "", gzip(batch.dump())};
        Response res{200, {}};
        auto body = exchange(remote, hk, batch, res.body);
        res.wire_bytes = {std::to_string(req.body.size() + res.body.size())};
        finish(local, ek, req, res);
        return body;
    };
    assert(transfer(a) == fixtures.at(2));
    transfer(b);
    assert(local.pending.at({b, 1}).at("operation_id") == down.at("payload").at("operation_id"));
    assert(transfer(b).at("confirmed").at("results") == Json::array({1}));
    assert(local.pending.empty() && remote.lanes.at(b).sent == 1);
    std::cout << "control envelopes passed\n";
}
#endif
void sessions(std::string dir, const char *fixtures)
{
    auto file = [&](std::string name) { return read_file(dir + "/" + name); };
    auto ca = file("ca.crt");
    auto credentials = [&](std::string n) { return Credentials(file(n + ".key"), file(n + ".crt"), ca); };
    auto ek = credentials("edge"), hk = credentials("hub"), rotated = credentials("next");
    rejects([&] { Credentials bad(file("hub.key"), file("edge.crt"), ca); });
    Store hub;
    Store edge;
    hub.node = "hub";
    edge.is_edge = true;
    edge.node = "edge";
    for (auto name : {"edge", "hub", "next"}) {
        auto pem = file(std::string(name) + ".crt");
        hub.certs[{std::string(name) == "next" ? "edge" : name, key_id(certificate(pem).get())}] = pem;
    }
#ifdef TEST_CANONICALIZER
    if (fixtures)
        controls(Json::parse(read_file(fixtures)), ek, hk, hub);
#else
    assert(!fixtures);
#endif
    edge.certs = hub.certs;
    edge.lanes = hub.lanes = {{"up", {"edge", "hub", "link"}}, {"down", {"hub", "edge", "link"}}};
    edge.messages[{"up", 1}] = message("up", 1);
    edge.messages[{"up", 2}] = message("up", 2, "dependent");
    hub.messages[{"down", 1}] = message("down", 1);
    edge.lanes.at("up").published = 2;
    hub.lanes.at("down").published = 1;
    Provider p{"client", hash_bytes(file("edge.key")), {"issuer"}};
    auto lookup = [&](const std::string &) { return p; };
    auto token = jwt(p, hub.now() + 200000);
    Json cfg = {{"enable", true},
                {"role", "edge"},
                {"node", "edge"},
                {"peer", "hub"},
                {"client_id", p.audience},
                {"url", "https://example.org"},
                {"token_url", "https://example.org/token"},
                {"ca_file", "ca"},
                {"node_cert_file", "crt"},
                {"node_key_file", "key"},
                {"node_ca_file", "ca"},
                {"client_secret_file", "client"}};
    auto auth = access_token(cfg, [&](auto url, auto tls, auto secret, Json form) {
        assert(url == field(cfg, "token_url") && tls == "ca" && secret == "client" &&
               form.at("grant_type") == "client_credentials" && form.at("client_id") == p.audience);
        return Json{{"access_token", token}};
    });
    hub.fingerprint = hash_bytes(token);
    assert(verify_access(auth, lookup, hub.now()).fingerprint == hub.fingerprint);
    rejects([&] { verify_access(auth, lookup, hub.now() + 200000); }, 401, "unauthorized");
    rejects([&] { verify_access(auth + "x", lookup, hub.now()); }, 401, "unauthorized");
    p.issuers.clear();
    rejects([&] { verify_access(auth, lookup, hub.now()); }, 401, "unauthorized");
    p.issuers.insert("issuer");
    auto call = [&](const Request &req) { return handle(hub, hk, lookup, req); };
    int i = 100;
    auto post = [&](std::string path, Json q) { return Request{path, uid(++i), auth, gzip(q.dump())}; };
    auto broken_open = [&](std::function<void(Json &)> change) {
        auto q = start(edge, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}});
        hub.probe->alter_open = change;
        State before = hub;
        problem_is(call(post(root, q)), 500, "exchange");
        assert(hub == before);
        hub.probe->alter_open = {};
    };
    broken_open([](Json &v) { v["session"] = "invalid"; });
    broken_open([&](Json &v) { v["expires"] = utc(hub.clock); });
    broken_open([](Json &v) { v["lanes"][0]["channel"] = "other"; });
    broken_open([](Json &v) { v["lanes"][0]["target"] = "other"; });
    broken_open([](Json &v) { v["lanes"][0]["published"] = 42; });
    broken_open([](Json &v) { v["lanes"].push_back(Json(v["lanes"][0])); });
    auto connect = [&] {
        auto q = start(edge, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}});
        auto req = post(root, q);
        auto bad = q;
        bad["v"] = "0.3";
        problem_is(call(post(root, bad)), 400, "ERR-400-180");
        auto plain = req;
        plain.encoding = "";
        problem_is(call(plain), 415, "encoding");
        auto a = std::async(std::launch::async, call, req);
        auto b = call(req);
        assert(a.get().body == b.body && b.status == 201);
        hub.probe->fail = "lock";
        problem_is(call(req), 500, "exchange");
        hub.probe->fail.clear();
        auto saved = hub.fingerprint;
        hub.fingerprint.clear();
        problem_is(call(req), 403, "ERR-403-189");
        hub.fingerprint = saved;
        req.path += "/close";
        problem_is(call(req), 400, "ERR-400-182");
        attach(edge, "hub", q, b);
        return root + std::string("/") + edge.session.id;
    };
    {
        Store local, remote;
        static_cast<State &>(local) = edge;
        static_cast<State &>(remote) = hub;
        local.probe = std::make_shared<Probe>();
        remote.probe = std::make_shared<Probe>();
        local.messages[{"up", 2}] = message("up", 2, "unknown");
        auto exchange = [&](const Request &r) { return handle(remote, hk, lookup, r); };
        auto reopen = [&] {
            auto q = start(local, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}});
            attach(local, "hub", q, exchange(post(root, q)));
        };
        auto send = [&] {
            return post(root + std::string("/") + local.session.id + "/lanes/up", next_batch(local, ek, "up"));
        };
        reopen();
        auto lost = exchange(send());
        assert(lost.status == 200 && remote.lanes.at("up").received == 2 && local.results.empty());
        Index second{"up", 2};
        auto parked = remote.first.at(second);
        assert(parked.at("state") == "parked");
        local.clock = remote.clock = local.session.expires + 1;
        local.session = {};
        local.lanes.at("up").batch = 1;
        reopen();
        auto first = send();
        auto reply = exchange(first);
        assert(reply.json().at("depth") == 0 && reply.json().at("received") == 2);
        finish(local, ek, first, reply);
        assert(local.lanes.at("up").sent == 1 && !local.results.contains(second));
        auto retry = send();
        finish(local, ek, retry, exchange(retry));
        assert(local.lanes.at("up").sent == 2 && local.results.at(second) == parked &&
               local.results.size() == 2 && remote.first.size() == 2);
    }
    auto path = connect();
    auto lane = [&](std::string c, Json q) { return post(path + "/lanes/" + c, q); };
    edge.lanes.at("up").published = 3;
    edge.messages[{"up", 3}] = message("up", 3, "unknown");
    for (auto channel : {"up", "down"}) {
        edge.probe->fail = channel == std::string("up") ? "queue" : "pending";
        rejects([&] { next_batch(edge, ek, channel); }, 500, "exchange");
    }
    edge.probe->fail.clear();
    auto up = next_batch(edge, ek, "up");
    assert(up.at("messages").size() == 2);
    assert(next_batch(edge, rotated, "up") == up);
    auto saved = edge.certs;
    edge.certs.clear();
    rejects([&] { next_batch(edge, rotated, "up"); });
    edge.certs = saved;
    auto bad = up;
    bad["messages"][1]["type"] = "changed";
    auto invalid = call(lane("up", bad));
    assert(invalid.status == 400 && invalid.json().at("code") == "ERR-400-183" && hub.first.empty());
    bad = up;
    bad["messages"][1]["target"] = "other";
    invalid = call(lane("up", bad));
    assert(invalid.status == 400 && invalid.json().at("code") == "ERR-400-183");
    assert(hub.probe->accepts == 0);
    auto gap = up;
    gap["messages"].erase(0);
    assert(call(lane("up", gap)).json().at("received") == 0);
    Index second{"up", 2};
    assert(hub.first.at(second).at("state") == "waiting_predecessor");
    auto req = lane("up", up);
    auto fault = [&](std::function<void(Json &)> change, int status = 500, std::string code = "exchange") {
        hub.probe->alter = change;
        auto before = hub.session.counts;
        auto attempts = hub.probe->accepts;
        auto response = call(req);
        problem_is(response, status, code);
        assert(response.json().dump().find("private diagnostic") == std::string::npos);
        assert(hub.probe->accepts > attempts && !hub.first.contains({"up", 1}) &&
               !hub.cache.contains({"edge", req.key}) && !hub.lanes.at("up").received &&
               hub.session.counts == before);
        hub.probe->alter = {};
    };
    fault([](Json &v) { v = nullptr; });
    fault([](Json &v) { v = Json::object(); });
    fault([](Json &v) { v.erase("received"); });
    fault([](Json &v) { v.erase("result"); });
    fault([](Json &v) { v["result"] = nullptr; });
    fault([](Json &v) { v["received"] = "1"; });
    fault([](Json &v) { v["received"] = 3; });
    fault([](Json &v) { v["result"]["serial"] = 2; });
    fault([](Json &v) { v["result"]["operation_id"] = "different"; });
    fault([](Json &v) { v["result"]["state"] = "invalid"; });
    fault([](Json &v) { v.at("missing"); });
    fault([](Json &) { throw std::out_of_range("private diagnostic"); });
    fault([](Json &) { throw std::invalid_argument("private diagnostic"); });
    fault([](Json &) { throw std::runtime_error("private diagnostic ERR-400-181"); });
    fault([](Json &) { throw Error(400, "private diagnostic"); });
    fault([](Json &) { throw static_cast<Refusal>(99); });
    fault([](Json &) { throw Refusal::version; }, 400, "ERR-400-180");
    fault([](Json &) { throw Refusal::session; }, 400, "ERR-400-181");
    fault([](Json &) { throw Refusal::key; }, 400, "ERR-400-182");
    fault([](Json &) { throw Refusal::protocol; }, 400, "ERR-400-183");
    fault([](Json &) { throw Refusal::unauthorized; }, 401, "unauthorized");
    fault([](Json &) { throw Refusal::forbidden; }, 403, "ERR-403-189");
    problem_is(handle(hub, hk, [](auto) -> Provider { throw std::invalid_argument("private diagnostic"); },
                      req), 500, "exchange");
    Store conflict;
    static_cast<State &>(conflict) = hub;
    conflict.probe = std::make_shared<Probe>();
    conflict.probe->alter = [](Json &v) {
        v["result"].update(Json{{"state", "conflict"}, {"code", "conflict"}, {"detail", "Conflict"}});
    };
    auto outcome = handle(conflict, hk, lookup, req);
    assert(outcome.status == 200 && outcome.json().at("results").at(0).at("state") == "conflict");
    hub.probe->fail = "commit";
    auto failure = call(req);
    assert(failure.status == 500 && failure.json().at("code") == "exchange" &&
           failure.json().dump().find("private diagnostic") == std::string::npos &&
           !hub.first.contains({"up", 1}) && !hub.cache.contains({"edge", req.key}));
    hub.probe->fail.clear();
    assert(!edge.lanes.at("up").sent && !hub.lanes.at("up").received);
    for (int missing : {0, 1, 2}) {
        Store damaged;
        static_cast<State &>(damaged) = hub;
        if (missing == 0)
            damaged.session.counts.erase("up");
        else if (missing == 1)
            damaged.lanes.erase("up");
        else
            damaged.session.bounds.erase("up");
        State before = damaged;
        problem_is(handle(damaged, hk, lookup, req), 500, "exchange");
        assert(damaged == before);
    }
    auto concurrent = std::async(std::launch::async, call, req);
    auto lost = call(req);
    assert(concurrent.get().wire_bytes == lost.wire_bytes);
    assert(lost.charge() == static_cast<Serial>(req.body.size() + lost.body.size()));
    assert(lost.status == 200 && hub.lanes.at("up").received == 2 && !edge.lanes.at("up").sent);
    hub.certs.clear();
    problem_is(call(req), 400, "ERR-400-183");
    hub.certs = saved;
    assert(hub.current.at(second).at("state") == "applied");
    auto repeated = call(lane("up", gap)).json();
    assert(repeated.at("received") == 2 && repeated.at("results").at(0).at("state") == "waiting_predecessor");
    Store restarted;
    static_cast<State &>(restarted) = hub;
    restarted.probe = std::make_shared<Probe>();
    auto &cached = restarted.cache.at({"edge", req.key});
    cached.body = Json::parse(cached.body.dump(2));
    auto repacked = req;
    auto extend = [](std::string &z) {
        z[3] |= 8; // Optional gzip file name leaves the payload intact.
        z.insert(10, "retry", 6);
    };
    extend(repacked.body);
    assert(repacked.body.size() != req.body.size());
    assert(repacked.body != req.body && inflate_one(repacked.body) == inflate_one(req.body));
    auto replay = handle(restarted, hk, lookup, repacked);
    assert(replay.status == lost.status && replay.json() == lost.json() &&
           restarted.session.counts == hub.session.counts && restarted.probe->accepts == 0);
    assert(replay.charge() == lost.charge() && replay.body == lost.body);
    auto corrupt = [&](auto change) {
        Store damaged;
        static_cast<State &>(damaged) = restarted;
        change(damaged.cache.at({"edge", req.key}));
        State before = damaged;
        problem_is(handle(damaged, hk, lookup, repacked), 500, "exchange");
        assert(damaged == before && !damaged.probe->accepts);
    };
    corrupt([](auto &e) { e.path.clear(); });
    corrupt([](auto &e) { e.digest.clear(); });
    corrupt([](auto &e) { e.compressed.clear(); });
    corrupt([](auto &e) { e.compressed.pop_back(); });
    corrupt([](auto &e) { e.compressed = gzip("{}"); });
    corrupt([](auto &e) { e.wire_bytes = max_integer + 1; });
    restarted.cache.at({"edge", req.key}).wire_bytes = 0;
    problem_is(handle(restarted, hk, lookup, req), 500, "exchange");
    restarted.cache.at({"edge", req.key}).wire_bytes = lost.charge();
    auto tight = up;
    tight["max_bytes"] = lost.body.size();
    auto limited = lane("up", tight);
    auto original = handle(restarted, hk, lookup, limited);
    assert(original.status == 200 && original.body.size() == lost.body.size());
    Store bounded;
    static_cast<State &>(bounded) = edge;
    finish(bounded, ek, limited, original);
    State completed = bounded;
    auto oversized = original;
    extend(oversized.body);
    assert(oversized.json() == original.json() && oversized.body.size() > original.body.size());
    rejects([&] { finish(bounded, ek, limited, oversized); });
    assert(bounded == completed);
    auto alternate = gzip(original.json().dump(4));
    assert(alternate.size() > original.body.size());
    auto totals = restarted.session.counts;
    auto within = handle(restarted, hk, lookup, limited);
    assert(within.body == original.body && within.charge() == original.charge());
    restarted.cache.at({"edge", limited.key}).compressed = alternate;
    problem_is(handle(restarted, hk, lookup, limited), 500, "exchange");
    assert(totals == restarted.session.counts);
    auto retry = call(req);
    assert(retry.body == lost.body && retry.json().at("parked").size() == 1 && hub.first.size() == 2);
    auto changed = req;
    changed.body = gzip(up.dump() + " ");
    problem_is(call(changed), 400, "ERR-400-182");
    rollback(edge, ek, req, retry, "marker");
    rollback(edge, ek, req, retry, "save");
    rollback(edge, ek, req, retry, "commit");
    finish(edge, ek, req, retry);
    finish(edge, ek, req, retry);
    assert(edge.lanes.at("up").sent == 2 && edge.session.counts.at("up").second == retry.charge());
    auto down = next_batch(edge, ek, "down");
    auto high = down;
    high["confirm"]["received"] = 2;
    problem_is(call(lane("down", high)), 400, "ERR-400-183");
    auto tiny = down;
    tiny["max_bytes"] = 1;
    problem_is(call(lane("down", tiny)), 413, "size");
    auto pull = lane("down", down);
    auto reply = call(pull);
    assert(reply.status == 200);
    auto broken = reply.json();
    broken["messages"].push_back(Json(broken.at("messages").at(0)));
    broken["messages"][1]["signature"] = nullptr;
    broken["messages"][1]["serial"] = 2;
    edge.session.bounds.at("down") = 2;
    auto malformed = reply;
    malformed.body = gzip(broken.dump());
    rejects([&] { finish(edge, ek, pull, malformed); });
    edge.session.bounds.at("down") = 1;
    assert(!edge.lanes.at("down").received && !edge.probe->accepts);
    edge.probe->alter = [](Json &v) { v = nullptr; };
    rejects([&] { finish(edge, ek, pull, reply); }, 500, "exchange");
    assert(!edge.finished.contains({"hub", pull.key}) && edge.pending.empty());
    edge.probe->alter = {};
    rollback(edge, ek, pull, reply, "accept");
    rollback(edge, ek, pull, reply, "commit");
    finish(edge, ek, pull, reply);
    assert(edge.lanes.at("down").received == 1 && edge.pending.size() == 1 && !hub.lanes.at("down").sent);
    {
        State restored = edge;
        restored.session.bounds.at("down") = 3;
        restored.lanes.at("down").batch = 3;
        auto &first = restored.pending.at({"down", 1});
        auto &last = restored.pending[{"down", 3}] = first;
        last["serial"] = 3;
        last["operation_id"] = uid(3);
        auto q = next_batch(restored, ek, "down");
        assert(q.at("confirm").at("results") == Json::array({first, last}));
        int leaked = 0;
        auto invalid = [&](const char *name, Json result) {
            State damaged = restored;
            damaged.pending.at({"down", 3}) = result;
            State before = damaged;
            try {
                next_batch(damaged, ek, "down");
                std::cerr << "unexpected batch: " << name << "\n";
                ++leaked;
            } catch (const Error &e) {
                assert(e.status == 500 && std::string(e.what()) == "exchange");
            }
            assert(damaged == before);
        };
        for (auto name : {"serial", "operation_id", "state", "code", "detail"}) {
            auto missing = last;
            missing.erase(name);
            invalid(name, missing);
        }
        auto bad = last;
        bad["code"] = "unexpected";
        invalid("applied with code", bad);
        bad["state"] = "conflict";
        invalid("conflict without detail", bad);
        for (int n : {0, 1, 4}) {
            bad = last;
            bad["serial"] = n;
            invalid("serial out of order or range", bad);
        }
        bad = last;
        bad["operation_id"] = nullptr;
        invalid("applied without operation", bad);
        bad["operation_id"] = "invalid";
        invalid("invalid operation", bad);
        assert(!leaked);
        last.update(Json{{"operation_id", nullptr}, {"state", "parked"},
                         {"code", "unknown"}, {"detail", "Unknown type"}});
        assert(next_batch(restored, ek, "down").at("confirm").at("results").back() == last);
    }
    auto ack = lane("down", next_batch(edge, ek, "down"));
    for (auto name : {"serial", "payload"}) {
        Store damaged;
        static_cast<State &>(damaged) = hub;
        damaged.messages.at({"down", 1}).erase(name);
        State before = damaged;
        problem_is(handle(damaged, hk, lookup, ack), 500, "exchange");
        assert(damaged == before);
    }
    assert(call(ack).status == 200 && hub.lanes.at("down").sent == 1 && edge.pending.size() == 1);
    auto previous = path;
    path = connect();
    assert(path != previous);
    problem_is(call(post(previous + "/lanes/down", parse_wire(inflate_one(ack.body)))), 400, "ERR-400-181");
    ack = lane("down", next_batch(edge, ek, "down"));
    auto confirmation = call(ack);
    rollback(edge, ek, ack, confirmation, "ack");
    finish(edge, ek, ack, confirmation);
    assert(edge.pending.empty() && hub.results.size() == 1);
    assert(edge.session.counts.at("down").first == 0 &&
           edge.session.counts.at("down").second == confirmation.charge() && confirmation.charge() > 0);
    auto send = lane("up", next_batch(edge, rotated, "up"));
    State prior = hub;
    auto initial = call(send);
    Store expired;
    static_cast<State &>(expired) = prior;
    expired.probe = std::make_shared<Probe>();
    expired.cache[{"edge", send.key}] = {root, "old", 201, {}, 0, {}};
    expired.expiry[{"edge", send.key}] = expired.now();
    expired.probe->rollback_once = true;
    auto replace = [&] { return handle(expired, hk, lookup, send); };
    auto waiter = std::async(std::launch::async, replace);
    auto first_reply = replace(), second_reply = waiter.get();
    if (first_reply.status == 200)
        std::swap(first_reply, second_reply);
    problem_is(first_reply, 500, "exchange");
    assert(second_reply.status == 200 && second_reply.body == initial.body);
    assert(expired.cache == hub.cache && expired.session == hub.session && expired.first == hub.first);
    assert(replace().body == initial.body && expired.probe->accepts == 2);
    auto maximum = initial;
    maximum.wire_bytes = {"9007199254740991"};
    assert(maximum.charge() == max_integer);
    maximum.wire_bytes = {"9007199254740992"};
    rejects([&] { maximum.charge(); });
    constexpr Serial max_messages = std::numeric_limits<int>::max();
    for (int excess : {0, 1, 2}) {
        Store remote, local;
        static_cast<State &>(remote) = prior;
        static_cast<State &>(local) = edge;
        local.session.counts.at("up") = remote.session.counts.at("up") =
            {max_messages - 1 + (excess == 1), max_integer - initial.charge() + (excess == 2)};
        State before_remote = remote, before_local = local;
        auto response = handle(remote, hk, lookup, send);
        if (excess) {
            problem_is(response, 500, "exchange");
            rejects([&] { finish(local, rotated, send, initial); }, 500, "exchange");
            assert(remote == before_remote && local == before_local);
            continue;
        }
        finish(local, rotated, send, response);
        assert(local.session.counts == remote.session.counts);
        assert(local.session.counts.at("up") == std::pair(max_messages, max_integer));
        auto close_request = closing(local.session, "ok");
        for (auto name : {"messages", "bytes"}) {
            auto wrong = close_request;
            for (auto &row : wrong["lanes"])
                if (row["channel"] == "up")
                    row[name] = cursor(row[name]) + 1;
            State before = remote;
            problem_is(handle(remote, hk, lookup, post(path + "/close", wrong)), 400, "ERR-400-183");
            assert(remote == before);
        }
        auto closed = handle(remote, hk, lookup, post(path + "/close", close_request));
        assert(closed.status == 200 && remote.session.closed);
        complete(local.session, close_request, closed);
        assert(local.session.closed);
    }
    auto altered = send;
    extend(altered.body);
    auto restored = call(altered);
    assert(altered.body.size() != send.body.size() && restored.charge() == initial.charge());
    Store recovered_hub;
    static_cast<State &>(recovered_hub) = hub;
    extend(recovered_hub.cache.at({"edge", send.key}).compressed);
    auto longer = handle(recovered_hub, hk, lookup, altered);
    assert(longer.charge() == initial.charge());
    assert(longer.body.size() != initial.body.size() && longer.json() == initial.json());
    for (auto headers : std::vector<std::vector<std::string>>{
             {}, {"1", "1"}, {"-1"}, {"+1"}, {"0"}, {"1.5"}, {"1,2"}, {"9223372036854775808"}}) {
        auto invalid = initial;
        invalid.wire_bytes = headers;
        rejects([&] { finish(edge, rotated, send, invalid); });
        assert(!edge.finished.contains({"hub", send.key}) && edge.lanes.at("up").sent == 2);
    }
    for (int mask : {1, 2, 3}) {
        Store copy;
        static_cast<State &>(copy) = edge;
        finish(copy, rotated, mask & 1 ? altered : send, mask & 2 ? longer : restored);
        assert(copy.session.counts == hub.session.counts);
    }
    Store overflow;
    static_cast<State &>(overflow) = edge;
    overflow.session.counts.at("up").second = max_integer - initial.charge() + 1;
    rejects([&] { finish(overflow, rotated, send, initial); }, 500, "exchange");
    assert(overflow.finished == edge.finished);
    auto parallel = std::async(std::launch::async, [&] { finish(edge, rotated, altered, longer); });
    finish(edge, rotated, send, restored);
    parallel.get();
    assert(edge.session.counts == hub.session.counts);
    for (auto name : {"session", "channel", "path", "digest", "response", "wire_bytes"}) {
        Store changed_marker;
        static_cast<State &>(changed_marker) = edge;
        changed_marker.finished.at({"hub", send.key})[name] = "changed";
        State before = changed_marker;
        rejects([&] { finish(changed_marker, rotated, send, initial); }, 400, "ERR-400-182");
        assert(changed_marker == before);
    }
    auto mismatch = initial;
    mismatch.wire_bytes = {"1"};
    rejects([&] { finish(edge, rotated, send, mismatch); }, 400, "ERR-400-182");
    assert(edge.results.at({"up", 3}).at("state") == "parked");
    auto end = post(path + "/close", closing(edge.session, "ok"));
    {
        Store incomplete;
        static_cast<State &>(incomplete) = hub;
        incomplete.results.clear();
        problem_is(handle(incomplete, hk, lookup, end), 400, "ERR-400-183");
        assert(!incomplete.session.closed);
    }
    for (int variant : {0, 1, 2, 3}) {
        auto wrong = closing(edge.session, "ok");
        auto &rows = wrong["lanes"];
        if (variant < 2) {
            auto &v = rows[0][variant ? "messages" : "bytes"];
            v = cursor(v) + 1;
        } else if (variant == 2)
            rows.erase(0);
        else
            rows.push_back(Json(rows[0]));
        problem_is(call(post(path + "/close", wrong)), 400, "ERR-400-183");
        assert(!hub.session.closed && edge.session.counts == hub.session.counts);
    }
    auto done = call(end);
    assert(done.status == 200 && done.body == call(end).body && hub.session.closed);
    {
        // Every kind of stored success is checked before it is replayed.
        Store stored;
        static_cast<State &>(stored) = hub;
        auto opening = post(root, start(edge, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}}));
        auto opened = handle(stored, hk, lookup, opening);
        assert(opened.status == 201);
        stored.clock = stored.session.expires + 1;
        {
            // The channel name does not decide which kind of reply is stored.
            Store named;
            static_cast<State &>(named) = stored;
            auto q = parse_wire(inflate_one(send.body));
            q["channel"] = "close";
            auto renamed = send;
            renamed.key = uid(++i);
            renamed.path = path + "/lanes/close";
            for (auto &m : q["messages"]) {
                m["channel"] = "close";
                m["signature"] = nullptr;
                m["signature"] = ek.sign(m);
            }
            renamed.body = gzip(q.dump());
            auto entry = named.cache.at({"edge", send.key});
            entry.path = renamed.path;
            entry.digest = hash_bytes(q.dump());
            entry.body["channel"] = "close";
            entry.compressed = gzip(entry.body.dump());
            named.cache[{"edge", renamed.key}] = entry;
            named.expiry[{"edge", renamed.key}] = named.now() + 60;
            assert(handle(named, hk, lookup, renamed).status == 200);
        }
        int leaked = 0;
        auto corrupt = [&](const char *name, const Request &r, std::function<void(Json &)> change) {
            Store damaged;
            static_cast<State &>(damaged) = stored;
            auto intact = handle(damaged, hk, lookup, r);
            assert(intact.status == (r.path == root ? 201 : 200));
            auto &entry = damaged.cache.at({"edge", r.key});
            auto original = entry;
            change(entry.body);
            assert(entry.body != original.body);
            if (!entry.compressed.empty())
                entry.compressed = gzip(entry.body.dump());
            State before = damaged;
            auto reply = handle(damaged, hk, lookup, r);
            if (reply.status != 500 || reply.json().at("code") != "exchange") {
                std::cerr << "replayed damaged " << name << ": " << reply.status << "\n";
                ++leaked;
            }
            assert(damaged == before);
            damaged.cache.at({"edge", r.key}) = original;
            auto restored = handle(damaged, hk, lookup, r);
            assert(restored.status == intact.status && restored.body == intact.body &&
                   restored.wire_bytes == intact.wire_bytes);
        };
        for (auto key : {"session", "expires", "v_supported", "lanes"})
            corrupt(key, opening, [&](Json &v) { v.erase(key); });
        corrupt("open lanes", opening, [](Json &v) { v["lanes"].clear(); });
        corrupt("open channel", opening, [](Json &v) { v["lanes"][0]["channel"] = "other"; });
        corrupt("open cursor", opening, [](Json &v) { v["lanes"][0]["received"] = "0"; });
        corrupt("open duplicate", opening, [](Json &v) { v["lanes"].push_back(Json(v["lanes"][0])); });
        for (auto key : {"channel", "target", "received", "accepted", "parked", "results", "depth", "messages",
                         "floor", "confirmed"})
            for (auto &r : {send, pull})
                corrupt(key, r, [&](Json &v) { v.erase(key); });
        corrupt("up outcome", send, [](Json &v) { v["results"][0]["state"] = "invalid"; });
        corrupt("up messages", send, [&](Json &v) { v["messages"].push_back(message("up", 4)); });
        for (auto key : {"serial", "source", "target", "channel", "type", "route", "created", "payload", "key",
                         "signature"})
            corrupt(key, pull, [&](Json &v) { v["messages"][0].erase(key); });
        corrupt("null signature", pull, [](Json &v) { v["messages"][0]["signature"] = nullptr; });
        corrupt("message type", pull, [](Json &v) { v["messages"][0]["type"] = "changed"; });
        corrupt("signature text", pull, [](Json &v) { v["messages"][0]["signature"] = "damaged"; });
        auto seal = [&](const char *name, const char *key, std::function<void(std::string &)> change) {
            corrupt(name, pull, [&](Json &v) {
                auto &text = v["messages"][0]["signature"];
                auto parts = parse_wire(text.get<std::string>());
                auto value = field(parts, key);
                change(value);
                parts[key] = value;
                text = parts.dump();
            });
        };
        seal("signature bytes", "sig", [](std::string &v) { v[0] = v[0] == 'A' ? 'B' : 'A'; });
        seal("signature length", "sig", [](std::string &v) { v.resize(v.size() - 4); });
        seal("signature algorithm", "alg", [](std::string &v) { v = "other"; });
        seal("signature key", "kid", [](std::string &v) { v.back() = v.back() == '0' ? '1' : '0'; });
        {
            // A refused binding is a decision of the storage, not damage.
            Store refused;
            static_cast<State &>(refused) = stored;
            refused.probe = std::make_shared<Probe>();
            refused.probe->refuse = "hub";
            State before = refused;
            problem_is(handle(refused, hk, lookup, pull), 403, "ERR-403-189");
            assert(refused == before);
            refused.probe->refuse.clear();
            assert(handle(refused, hk, lookup, pull).status == 200);
        }
        for (auto key : {"session", "result", "evidence", "evidence_pending"})
            corrupt(key, end, [&](Json &v) { v.erase(key); });
        corrupt("close result", end, [](Json &v) { v["result"] = "partial"; });
        assert(!leaked);
    }
    complete(edge.session, parse_wire(inflate_one(end.body)), done);
    assert(edge.session.closed);
    Store recovered;
    static_cast<State &>(recovered) = edge;
    auto fresh = send;
    fresh.key = uid(++i);
    State closed_state = recovered;
    assert(recovered.now() < recovered.session.expires);
    rejects([&] { finish(recovered, rotated, fresh, initial); }, 400, "ERR-400-181");
    assert(recovered == closed_state);
    recovered.clock = recovered.session.expires;
    closed_state = recovered;
    finish(recovered, rotated, altered, longer);
    assert(recovered == closed_state);
    path = connect();
    State reopened = edge;
    assert(edge.session.id != recovered.session.id);
    finish(edge, rotated, send, initial);
    assert(edge == reopened);
    hub.clock = edge.clock = hub.session.expires;
    rejects([&] { next_batch(edge, ek, "up"); });
    problem_is(call(post(path + "/close", closing(edge.session, "partial"))), 400, "ERR-400-181");
    hub.clock += 86401;
    problem_is(call(end), 400, "ERR-400-181");
}
int main(int argc, char **argv)
{
    if (argc == 1) {
        wire_tests();
        std::cout << "wire passed\n";
        return 0;
    }
#ifdef TEST_CANONICALIZER
    set_mq_canonicalizer(TEST_CANONICALIZER);
    auto numbers = Json::parse("[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]");
    assert(canonicalizer(Json::parse("[-0.0,1e-6,1e-7]")) == "[0,0.000001,1e-7]");
    assert(canonicalizer(numbers) == "[333333333.3333333,1e+30,4.5,0.002,1e-27]");
    assert(canonicalizer(Json::parse(R"({"\ufb33":1,"\ud83d\ude00":2,"\r":3})")) ==
           R"({"\r":3,"😀":2,"דּ":1})");
    std::cout << "canonical bytes passed\n";
#else
    set_mq_canonicalizer([](const Json &v) { return v.dump(); });
#endif
    sessions(argv[1], argc > 2 ? argv[2] : nullptr);
    std::cout << "sessions passed\n";
}
