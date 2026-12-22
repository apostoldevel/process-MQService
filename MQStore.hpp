#pragma once
#include "MQDatabase.hpp"

namespace apostol::mqservice
{
inline std::string binary(const std::string &bytes)
{
    return "\\x" + hex(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size());
}

inline std::string unbinary(const std::string &data)
{
    size_t size = 0;
    auto bytes = owned<PQfreemem>(PQunescapeBytea(reinterpret_cast<const unsigned char *>(data.c_str()), &size));
    require(bytes && size && size <= limit);
    return {reinterpret_cast<const char *>(bytes.get()), size};
}

struct LateReply {};

class WireTx {
    Database &db;
    std::optional<Identity> identity;
    Binding binding;
    std::map<std::string,std::string> lane_ids;
    using Call = std::pair<std::string,std::string>;

    Json object(const char *sql, const Parameters &args)
    {
        auto value = Json::parse(db.query(sql,args).single().value());
        require(value.is_object());
        return value;
    }
    Json many(const char *sql, const Parameters &args, unsigned batch)
    {
        auto rows = db.query(sql,args);
        require(rows.size() <= static_cast<int>(batch));
        auto values = list();
        for (int i = 0; i < rows.size(); ++i)
            values.push_back(Json::parse(rows.value(i,0).value()));
        return values;
    }

    void restore()
    {
        auto rows = db.query("SELECT state,call_key,call_path,call_body FROM api.mq_wire_restore($1)",{binding.peer});
        require(rows.size() == 1);
        auto state = Json::parse(rows.value(0,0).value());
        auto key = rows.value(0,1), path = rows.value(0,2), body = rows.value(0,3);
        if (key || path || body) {
            require(!identity && key && uuid(*key,true) && path && path->starts_with(root) && body);
            pending = Request{*path,*key,{},unbinary(*body)};
            parse_wire(inflate_one(pending->body));
        }
        auto &s = state.at("session");
        session.peer = binding.peer;
        if (!s.is_null()) {
            session.id = field(s,"id");
            require(uuid(session.id) && s.at("version") == "0.4");
            link = field(s,"link");
            session.closed = s.at("closed").get<bool>();
            auto stamp = field(s,"expires");
            std::tm tm{};
            auto end = strptime(stamp.c_str(), "%FT%T", &tm);
            require(end && *end == '.');
            session.expires = timegm(&tm);
            require(utc(session.expires) == stamp);
        }
        for (auto &v : array(state,"lanes")) {
            auto c = field(v,"channel");
            auto batch = cursor(v.at("batch")), timeout = cursor(v.at("timeout"));
            require(batch && batch <= INT_MAX && timeout && timeout <= INT_MAX);
            Lane l{field(v,"source"),field(v,"target"),field(v,"link"),
                   cursor(v.at("published")),cursor(v.at("sent")),cursor(v.at("received")),
                   unsigned(batch),unsigned(timeout),v.at("results_complete").get<bool>()};
            require(l.source == node ? l.target == binding.peer && !l.received && l.sent <= l.published
                                     : l.source == binding.peer && l.target == node && !l.published && !l.sent);
            require(lanes.emplace(c,l).second);
            auto &id = v.at("lane_id");
            if (v.at("bound").is_null()) {
                require(id.is_null() && v.at("messages").is_null() && v.at("bytes").is_null());
                continue;
            }
            auto bound = cursor(v.at("bound"));
            require(!s.is_null() && link == l.link && l.sent <= bound && l.received <= bound &&
                    (l.source != node || bound <= l.published));
            session.bounds[c] = bound;
            auto count = cursor(v.at("messages")), bytes = cursor(v.at("bytes"));
            require(count <= INT_MAX);
            session.counts[c] = {count,bytes};
            if (id.is_null()) require(!count && !bytes);
            else {
                require(id.is_number_integer() && id > 0 && id <= INT64_MAX);
                lane_ids[c] = id.dump();
            }
        }
        require(s.is_null() || !session.bounds.empty());
    }

    std::string lane(const std::string &c)
    {
        if (!lane_ids.contains(c)) {
            const auto &l = lanes.at(c);
            auto row = object("SELECT jsonb_build_object('id',lane_id,'batch',batch,'expires',"
                              "extract(epoch from expires),'direction',direction) "
                              "FROM api.mq_wire_lane($1,$2,$3,$4,$5)",
                              {binding.peer,session.id,"0.4",c,l.target});
            auto &id = row.at("id");
            require(id.is_number_integer() && id > 0 && id <= INT64_MAX &&
                    cursor(row.at("batch")) == l.batch && row.at("expires") == session.expires &&
                    row.at("direction") == (l.source == node ? "send" : "receive"));
            lane_ids[c] = id.dump();
        }
        return lane_ids.at(c);
    }

public:
    std::string node, link;
    Session session;
    std::map<std::string,Lane> lanes;
    std::optional<Request> pending;

    WireTx(Database &db, std::string local) : db(db), node(std::move(local)) {}
    static Serial now() { return std::time(nullptr); }

    std::string wire_peer(const Identity &id)
    {
        identity = id;
        binding = resolve(db,node,id);
        return binding.peer;
    }
    void wire_lock(const std::string &, const std::string &key, const std::string &, const Json &)
    {
        lock_peer(db,binding,node,identity,key);
    }
    void remote(const std::string &peer, const Parameter &key)
    {
        binding = resolve(db,node,{});
        if (binding.peer != peer) throw Refusal::forbidden;
        lock_peer(db,binding,node,{},key);
        restore();
    }
    std::string wire_cert(const std::string &source, const std::string &kid)
    {
        require(source == binding.peer || source == node);
        return db.query("SELECT api.mq_wire_cert($1,$2)",{source,kid}).single().value();
    }
    std::optional<CacheEntry> cached(const Call &key, const std::string &digest)
    {
        auto rows = db.query("SELECT response,compressed FROM api.mq_idempotency_get($1,$2,$3)",
                             {key.first,key.second,digest});
        if (!rows.size()) {
            restore();
            return {};
        }
        require(rows.size() == 1);
        auto j = Json::parse(rows.value(0,0).value());
        auto path = field(j,"path");
        auto status = cursor(j.at("status"));
        require(status == 200 || status == 201);
        auto bytes = rows.value(0,1);
        bool batch = path.find("/lanes/") != std::string::npos;
        require(batch == bytes.has_value() && batch == j.contains("wire_bytes"));
        return CacheEntry{path,digest,int(status),j.at("body"),batch ? cursor(j.at("wire_bytes")) : 0,
                          batch ? unbinary(*bytes) : std::string{}};
    }
    Json wire_open(const std::string &peer, const Json &q)
    {
        return object("SELECT api.mq_wire_open($1,$2)",{peer,q.dump()});
    }
    void finish(const std::string &key, const Json &q, const Json &answer, Serial charge)
    {
        db.query("SELECT api.mq_wire_finish($1,$2,$3,$4,$5,$6)",
                 {binding.peer,key,lane(field(q,"channel")),q.dump(),answer.dump(),std::to_string(charge)}).single();
    }
    void close_call(const Parameter &key, const Json &q, const Json &answer)
    {
        auto saved = object("SELECT api.mq_wire_close($1,$2,$3)",{binding.peer,key,q.dump()});
        require(saved == answer);
    }
    void persist(const Call &key, const Json &q, const CacheEntry &entry, Serial expiry)
    {
        Json j{{"path",entry.path},{"status",entry.status},{"body",entry.body}};
        Parameter compressed;
        if (entry.wire_bytes) {
            finish(key.second,q,entry.body,entry.wire_bytes);
            j["wire_bytes"] = entry.wire_bytes;
            compressed = binary(entry.compressed);
        } else if (entry.path != root)
            close_call({},q,entry.body);
        db.query("SELECT api.mq_idempotency_put($1,$2,$3,$4,$5,$6)",
                 {key.first,key.second,entry.digest,j.dump(),compressed,utc(expiry)}).single();
    }
    Json wire_queue(const std::string &c, Serial after, unsigned batch)
    {
        return many("SELECT api.mq_wire_queue($1,$2,$3,$4)",
                    {binding.peer,lane(c),std::to_string(after),std::to_string(batch)},batch);
    }
    Json wire_pending(const std::string &c, unsigned batch)
    {
        return many("SELECT api.mq_wire_pending($1,$2,$3)",{binding.peer,lane(c),std::to_string(batch)},batch);
    }
    Json wire_seal(const std::string &c, Serial n, const std::string &sig)
    {
        return object("SELECT api.mq_wire_seal($1,$2,$3,$4)",{binding.peer,lane(c),std::to_string(n),sig});
    }
    Json wire_accept(const std::string &c, const Json &m)
    {
        return object("SELECT api.mq_wire_accept($1,$2,$3)",{binding.peer,lane(c),m.dump()});
    }
    Json message(const std::string &c, Serial n)
    {
        return object("SELECT api.mq_wire_message($1,$2,$3)",{binding.peer,lane(c),std::to_string(n)});
    }
    void save_result(const std::string &c, Serial n, const Json &r)
    {
        db.query("SELECT api.mq_wire_outcome($1,$2,$3,$4)",{binding.peer,lane(c),std::to_string(n),r.dump()}).single();
    }
    void ack_result(const std::string &c, Serial n)
    {
        db.query("SELECT api.mq_wire_ack($1,$2,$3)",{binding.peer,lane(c),std::to_string(n)}).single();
    }
    void save(const Request &r)
    {
        db.query("SELECT api.mq_wire_call($1,$2,$3,$4)",{binding.peer,r.key,r.path,binary(r.body)}).single();
    }
    void drop(const std::string &key, const std::string &reason)
    {
        db.query("SELECT api.mq_wire_drop($1,$2,$3)",{binding.peer,key,reason}).single();
    }
    void attach_call(const std::string &key, const Json &q, const Json &answer)
    {
        db.query("SELECT api.mq_wire_attach($1,$2,$3,$4)",{binding.peer,key,q.dump(),answer.dump()}).single();
    }
    std::optional<Json> mark_finished(const std::string &, const std::string &key,
                                      const Json &marker, const Json &)
    {
        auto old = db.query("SELECT api.mq_wire_mark($1,$2,$3)",{binding.peer,key,marker.dump()}).single();
        if (old) return Json::parse(*old);
        if (!pending || pending->key != key) throw LateReply{};
        return {};
    }
};

struct WireStore {
    Database db;
    std::string node;
    static Serial now() { return WireTx::now(); }

    template<class F> auto transaction(F f)
    {
        WireTx tx(db,node);
        using T = decltype(f(tx));
        if constexpr (std::is_void_v<T>)
            db.transaction([&] { f(tx); });
        else {
            std::optional<T> reply;
            db.transaction([&] { reply.emplace(f(tx)); });
            return std::move(*reply);
        }
    }
};
} // namespace apostol::mqservice
