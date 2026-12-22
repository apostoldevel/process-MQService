#include "../MQSession.hpp"
#include <cassert>
#include <fstream>
#include <mutex>
#include <iostream>
#include <future>
using namespace apostol;
using namespace apostol::mqservice;

template <class F> void rejects(F f)
{
    try {
        f();
    } catch (const std::exception &) {
        return;
    }
    assert(false);
}

void wire_tests()
{
    assert(profile(Json::object()) == MQRole::disabled);
    assert(profile({{"enable", false}, {"role", "edge"}}) == MQRole::disabled);
    rejects([] { profile({{"enable", true}, {"role", "hub"}}); });
    rejects([] { parse_wire(R"({"a":[{"b":1,"\u0062":2}]})"); });
    Json large = {{"messages", {std::string(limit / 2, 'x'), std::string(limit / 2, 'y')}}};
    fit_batch(large, large.at("messages"), limit);
    assert(large.at("messages").size() == 1);
    auto z = gzip("hello");
    assert(inflate_one(z, 5) == "hello");
    rejects([&] { inflate_one(z, 4); });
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
struct State {
    std::string node, fingerprint;
    Serial clock = 1700000000;
    int sequence = 0;
    Session session;
    std::map<std::string, Lane> lanes;
    std::map<std::pair<std::string, std::string>, CacheEntry> cache;
    std::map<std::pair<std::string, std::string>, std::string> certs;
    std::map<Index, Json> messages, first, results, pending;
    std::set<std::string> finished;
    Serial now() const { return clock; }
    std::string uuid() { return uid(++sequence); }
    std::string wire_peer(const Identity &id) const
    {
        return id.fingerprint == fingerprint && id.subject == "session" ? "edge" : "";
    }
    std::string wire_cert(const std::string &peer, const std::string &kid) const
    {
        return certs.at({peer, kid});
    }
    Json wire_queue(std::string c, Serial after, unsigned batch) const
    {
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
        if (first.contains(key)) {
            require(messages.at(key) == m);
            return first.at(key);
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
        first[key] = r;
        if (node == "edge")
            pending[key] = r;
        auto &received = lanes.at(c).received;
        while (first.contains({c, received + 1}))
            ++received;
        return r;
    }
    Json wire_pending(std::string c, unsigned batch) const
    {
        Json a = list();
        for (auto &[k, r] : pending)
            if (k.first == c && a.size() < batch)
                a.push_back(r);
        return a;
    }
    void save_result(std::string c, Serial n, const Json &r)
    {
        auto [it, added] = results.emplace(Index{c, n}, r);
        require(added || it->second == r);
    }
    bool results_complete(std::string c, Serial n) const
    {
        for (; n > 0; --n)
            if (!results.contains({c, n}))
                return false;
        return true;
    }
    void ack_result(std::string c, Serial n) { pending.erase({c, n}); }
    bool mark_finished(std::string k) { return finished.insert(k).second; }
};
struct Store : State {
    std::mutex lock;
    template <class F> Response transaction(F f)
    {
        std::lock_guard guard(lock);
        State copy = *this;
        auto reply = f(copy);
        static_cast<State &>(*this) = std::move(copy);
        return reply;
    }
};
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
void sessions(std::string dir)
{
    auto file = [&](std::string name) { return read_file(dir + "/" + name); };
    auto ca = file("ca.crt");
    auto credentials = [&](std::string n) { return Credentials(file(n + ".key"), file(n + ".crt"), ca); };
    auto ek = credentials("edge"), hk = credentials("hub"), rotated = credentials("next");
    rejects([&] { Credentials bad(file("hub.key"), file("edge.crt"), ca); });
    Store hub;
    State edge;
    hub.node = "hub";
    edge.node = "edge";
    for (auto name : {"edge", "hub", "next"}) {
        auto pem = file(std::string(name) + ".crt");
        hub.certs[{std::string(name) == "next" ? "edge" : name, key_id(certificate(pem).get())}] = pem;
    }
    edge.certs = hub.certs;
    edge.lanes = hub.lanes = {{"up", {"edge", "hub", "link"}}, {"down", {"hub", "edge", "link"}}};
    edge.messages[{"up", 1}] = message("up", 1);
    edge.messages[{"up", 2}] = message("up", 2, "unknown");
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
    rejects([&] { verify_access(auth, lookup, hub.now() + 200000); });
    rejects([&] { verify_access(auth + "x", lookup, hub.now()); });
    p.issuers.clear();
    rejects([&] { verify_access(auth, lookup, hub.now()); });
    p.issuers.insert("issuer");
    auto call = [&](const Request &req) { return handle(hub, hk, lookup, req); };
    int i = 100;
    auto post = [&](std::string path, Json q) { return Request{path, uid(++i), auth, gzip(q.dump())}; };
    auto connect = [&] {
        auto q = start(edge, "link", {{"name", "test"}, {"version", "1"}, {"build", "1"}});
        auto req = post(root, q);
        auto bad = q;
        bad["v"] = "0.3";
        assert(call(post(root, bad)).json().at("code") == "ERR-400-180");
        auto plain = req;
        plain.encoding = "";
        assert(call(plain).status == 415);
        auto a = std::async(std::launch::async, call, req);
        auto b = call(req);
        assert(a.get().body == b.body && b.status == 201);
        auto saved = hub.fingerprint;
        hub.fingerprint.clear();
        assert(call(req).status == 403);
        hub.fingerprint = saved;
        req.path += "/close";
        assert(call(req).json().at("code") == "ERR-400-182");
        attach(edge, "hub", q, b);
        return root + std::string("/") + edge.session.id;
    };
    auto path = connect();
    auto lane = [&](std::string c, Json q) { return post(path + "/lanes/" + c, q); };
    edge.lanes.at("up").published = 3;
    edge.messages[{"up", 3}] = message("up", 3);
    auto up = next_batch(edge, ek, "up");
    assert(up.at("messages").size() == 2);
    assert(next_batch(edge, rotated, "up") == up);
    auto saved = edge.certs;
    edge.certs.clear();
    rejects([&] { next_batch(edge, rotated, "up"); });
    edge.certs = saved;
    auto bad = up;
    bad["messages"][1]["type"] = "changed";
    assert(call(lane("up", bad)).status == 400 && hub.first.empty());
    bad = up;
    bad["messages"][1]["target"] = "other";
    assert(call(lane("up", bad)).status == 400);
    auto gap = up;
    gap["messages"].erase(0);
    assert(call(lane("up", gap)).json().at("received") == 0);
    auto req = lane("up", up);
    assert(!edge.lanes.at("up").sent && !hub.lanes.at("up").received);
    auto lost = call(req);
    assert(lost.status == 200 && hub.lanes.at("up").received == 2 && !edge.lanes.at("up").sent);
    hub.certs.clear();
    assert(call(req).status == 400);
    hub.certs = saved;
    auto retry = call(req);
    assert(retry.body == lost.body && retry.json().at("parked").size() == 1 && hub.first.size() == 2);
    auto changed = req;
    changed.body = gzip(up.dump() + " ");
    assert(call(changed).json().at("code") == "ERR-400-182");
    finish(edge, ek, req, retry);
    finish(edge, ek, req, retry);
    assert(edge.lanes.at("up").sent == 2);
    auto down = next_batch(edge, ek, "down");
    auto high = down;
    high["confirm"]["received"] = 2;
    assert(call(lane("down", high)).status == 400);
    auto tiny = down;
    tiny["max_bytes"] = 1;
    assert(call(lane("down", tiny)).status == 413);
    auto pull = lane("down", down);
    auto reply = call(pull);
    assert(reply.status == 200);
    auto broken = reply.json();
    broken["messages"][0]["signature"] = nullptr;
    rejects([&] { finish(edge, ek, pull, Response{200, gzip(broken.dump())}); });
    assert(!edge.lanes.at("down").received);
    finish(edge, ek, pull, reply);
    assert(edge.pending.size() == 1 && !hub.lanes.at("down").sent);
    auto ack = lane("down", next_batch(edge, ek, "down"));
    assert(call(ack).status == 200 && hub.lanes.at("down").sent == 1 && edge.pending.size() == 1);
    auto previous = path;
    path = connect();
    assert(path != previous);
    assert(call(post(previous + "/lanes/down", parse_wire(inflate_one(ack.body)))).json().at("code") ==
           "ERR-400-181");
    ack = lane("down", next_batch(edge, ek, "down"));
    finish(edge, ek, ack, call(ack));
    assert(edge.pending.empty() && hub.results.size() == 1);
    auto send = lane("up", next_batch(edge, rotated, "up"));
    finish(edge, rotated, send, call(send));
    auto end = post(path + "/close", closing(edge.session, "ok"));
    auto done = call(end);
    assert(done.status == 200 && done.body == call(end).body && hub.session.closed);
    complete(edge.session, parse_wire(inflate_one(end.body)), done);
    assert(edge.session.closed);
    path = connect();
    hub.clock = edge.clock = hub.session.expires;
    rejects([&] { next_batch(edge, ek, "up"); });
    assert(call(post(path + "/close", closing(edge.session, "partial"))).json().at("code") == "ERR-400-181");
    hub.clock += 86401;
    assert(call(end).json().at("code") == "ERR-400-181");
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
#else
    set_mq_canonicalizer([](const Json &v) { return v.dump(); });
#endif
    sessions(argv[1]);
    std::cout << "sessions passed\n";
}
