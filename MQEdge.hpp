#pragma once
#if defined(WITH_SSL) && defined(WITH_CURL)
#include "MQWorker.hpp"
#include <curl/curl.h>
#include <openssl/rand.h>
#include <strings.h>

namespace apostol::mqservice
{
inline std::string call_id()
{
    unsigned char bytes[16];
    require(RAND_bytes(bytes,sizeof bytes) == 1);
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    auto id = hex(bytes,sizeof bytes);
    return id.substr(0,8)+"-"+id.substr(8,4)+"-"+id.substr(12,4)+"-"+id.substr(16,4)+"-"+id.substr(20);
}

class Post {
    Response reply{0,{},"",""};
    static size_t append(char *p, size_t size, size_t count, void *arg) noexcept
    {
        auto &body = static_cast<Post *>(arg)->reply.body;
        auto n = size * count;
        if (n > limit - body.size()) return 0;
        try { body.append(p,n); } catch (...) { return 0; }
        return n;
    }
    static size_t header(char *p, size_t size, size_t count, void *arg) noexcept try
    {
        auto &r = static_cast<Post *>(arg)->reply;
        std::string_view line(p,size*count);
        if (line.starts_with("HTTP/")) r = Response{0,{},"",""};
        auto split = line.find(':');
        if (split != line.npos) {
            auto name = line.substr(0,split);
            auto value = line.substr(split+1);
            value.remove_prefix(std::min(value.size(),value.find_first_not_of(" \t")));
            value = value.substr(0,value.find_last_not_of(" \t\r\n")+1);
            auto is = [&](const char *s) { return name.size() == strlen(s) && !strncasecmp(name.data(),s,name.size()); };
            if (is("MQ-Wire-Bytes")) r.wire_bytes.emplace_back(value);
            if (is("Content-Type")) r.content_type = r.content_type.empty() ? std::string(value) : "duplicate";
            if (is("Content-Encoding")) r.encoding = r.encoding.empty() ? std::string(value) : "duplicate";
        }
        return line.size();
    } catch (...) { return 0; }

public:
    Response send(const std::string &url, const std::string &ca, const std::string &body,
                  const std::vector<std::string> &headers, std::stop_token stop)
    {
        auto easy = owned<curl_easy_cleanup>(curl_easy_init());
        auto multi = owned<curl_multi_cleanup>(curl_multi_init());
        std::unique_ptr<curl_slist,decltype(&curl_slist_free_all)> list(nullptr,curl_slist_free_all);
        for (auto &h : headers) {
            require(h.find_first_of("\r\n") == h.npos);
            auto updated = curl_slist_append(list.get(),h.c_str());
            require(updated);
            list.release();
            list.reset(updated);
        }
        auto set = [&](CURLoption name, auto value) {
            require(curl_easy_setopt(easy.get(),name,value) == CURLE_OK);
        };
        set(CURLOPT_URL,url.c_str());
        set(CURLOPT_CAINFO,ca.c_str());
        set(CURLOPT_SSLVERSION,long(CURL_SSLVERSION_TLSv1_2));
        set(CURLOPT_SSL_VERIFYPEER,1L);
        set(CURLOPT_SSL_VERIFYHOST,2L);
        set(CURLOPT_NOSIGNAL,1L);
        set(CURLOPT_TIMEOUT_MS,30000L);
        set(CURLOPT_HTTP_CONTENT_DECODING,0L);
        set(CURLOPT_HTTPHEADER,list.get());
        set(CURLOPT_POSTFIELDSIZE_LARGE,curl_off_t(body.size()));
        set(CURLOPT_POSTFIELDS,body.data());
        set(CURLOPT_WRITEFUNCTION,&append);
        set(CURLOPT_WRITEDATA,this);
        set(CURLOPT_HEADERFUNCTION,&header);
        set(CURLOPT_HEADERDATA,this);
        require(curl_multi_add_handle(multi.get(),easy.get()) == CURLM_OK);
        struct Remove {
            CURLM *m;
            CURL *e;
            ~Remove() { curl_multi_remove_handle(m,e); }
        } remove{multi.get(),easy.get()};
        int active = 0;
        for (;;) {
            require(!stop.stop_requested());
            require(curl_multi_perform(multi.get(),&active) == CURLM_OK);
            if (!active) break;
            require(curl_multi_poll(multi.get(),nullptr,0,50,nullptr) == CURLM_OK);
        }
        int left = 0;
        auto msg = curl_multi_info_read(multi.get(),&left);
        require(msg && msg->msg == CURLMSG_DONE && msg->data.result == CURLE_OK);
        long status = 0;
        require(curl_easy_getinfo(easy.get(),CURLINFO_RESPONSE_CODE,&status) == CURLE_OK);
        reply.status = int(status);
        return std::move(reply);
    }
};

inline Request prepare(WireStore &store, const Credentials &keys, const std::string &peer,
                       const std::string &preferred)
{
    return store.transaction([&](WireTx &tx) {
        tx.remote(peer,{});
        bool live = !tx.session.id.empty() && !tx.session.closed && tx.session.expires > tx.now();
        if (tx.pending) {
            auto &r = *tx.pending;
            if (live || r.path.find("/lanes/") == r.path.npos) return r;
            tx.drop(r.key,"expired");
        }
        Request request{root,call_id(),{},{}};
        if (!live) {
            require(!tx.lanes.empty());
            auto link = preferred.empty() ? tx.lanes.begin()->second.link : preferred;
            auto q = start(tx,link,{{"name","MQService"},{"version","0.4"},{"build","1"}});
            require(!q.at("lanes").empty());
            request.body = gzip(q.dump());
        } else {
            request.path += "/" + tx.session.id;
            for (auto &[c,bound] : tx.session.bounds) {
                auto &l = tx.lanes.at(c);
                if ((l.source == tx.node ? l.sent : l.received) < bound || !l.results_complete) {
                    require(c.find_first_of("/?#%") == c.npos);
                    request.path += "/lanes/" + c;
                    request.body = gzip(next_batch(tx,keys,c).dump());
                    break;
                }
            }
            if (request.body.empty()) {
                request.path += "/close";
                request.body = gzip(closing(tx.session,"ok").dump());
            }
        }
        tx.save(request);
        return request;
    });
}

inline void abandon(WireStore &store, const std::string &peer, const Request &r)
{
    store.transaction([&](WireTx &tx) {
        tx.remote(peer,r.key);
        if (tx.pending && tx.pending->key == r.key) tx.drop(r.key,"abandoned");
    });
}

inline bool apply(WireStore &store, const Credentials &keys, const std::string &peer,
                  const Request &r, const Response &reply)
{
    return store.transaction([&](WireTx &tx) {
        tx.remote(peer,r.key);
        auto q = parse_wire(inflate_one(r.body));
        if (r.path.find("/lanes/") != r.path.npos) {
            apply_response(tx,keys,r,reply);
            if (tx.pending && tx.pending->key == r.key)
                tx.finish(r.key,q,reply.json(),reply.charge());
        } else if (tx.pending && tx.pending->key == r.key) {
            if (r.path == root) {
                attach(tx,peer,q,reply);
                tx.attach_call(r.key,q,reply.json());
            } else {
                complete(tx.session,q,reply);
                tx.close_call(r.key,q,reply.json());
                return true;
            }
        }
        return false;
    });
}

class Edge {
    Json cfg;
    std::string token;
    std::string peer;
    std::string base;

    static std::string escape(const std::string &text)
    {
        auto value = owned<curl_free>(curl_easy_escape(nullptr,text.data(),int(text.size())));
        return value.get();
    }

public:
    Edge(Application &app, Json config) : cfg(std::move(config)), peer(field(cfg,"peer")), base(field(cfg,"url"))
    {
        for (auto path : {"ca_file","client_secret_file"})
            cfg[path] = app.resolve_path(field(cfg,path)).string();
        if (base.back() == '/') base.pop_back();
        require(base.find('?') == base.npos);
        contents(field(cfg,"ca_file"));
        contents(field(cfg,"client_secret_file"));
    }

    // One durable call per job. Returning to the loop between batches lets
    // pause and shutdown take effect even on a continuously active stream.
    Response step(WireStore &store, const Credentials &keys, std::stop_token stop)
    {
        if (token.empty())
            token = access_token(cfg,[&](const auto &url, const auto &ca, const auto &file, const Json &form) {
                auto secret = contents(file);
                while (!secret.empty() && (secret.back() == '\n' || secret.back() == '\r')) secret.pop_back();
                require(!secret.empty());
                auto data = "grant_type=client_credentials&client_id=" + escape(field(form,"client_id")) +
                            "&client_secret=" + escape(secret);
                auto answer = Post{}.send(url,ca,data,{"Content-Type: application/x-www-form-urlencoded"},stop);
                require(answer.status == 200);
                return parse_wire(answer.body);
            });
        auto request = prepare(store,keys,peer,cfg.value("link",std::string{}));
        auto answer = Post{}.send(base + request.path,field(cfg,"ca_file"),request.body,
                                 {"Content-Type: application/json","Content-Encoding: gzip","Accept-Encoding: gzip",
                                  "Authorization: "+token,"Idempotency-Key: "+request.key},stop);
        auto status = answer.status;
        if (status == 401) token.clear();
        else if (status >= 400 && status < 500 && status != 408 && status != 429)
            abandon(store,peer,request);
        else if (status == 201 || status == 200) {
            try {
                bool closed = apply(store,keys,peer,request,answer);
                return Response{closed ? 204 : 202,{}};
            } catch (Refusal refusal) {
                if (refusal == Refusal::session || request.path == root) abandon(store,peer,request);
            } catch (const Error &error) {
                if (request.path == root || std::string_view(error.what()) == "ERR-400-181")
                    abandon(store,peer,request);
            } catch (const Json::exception &) {
                if (request.path == root) abandon(store,peer,request);
            } catch (const std::out_of_range &) {
                if (request.path == root) abandon(store,peer,request);
            }
        }
        return Response{503,{}};
    }
};
} // namespace apostol::mqservice
#endif
