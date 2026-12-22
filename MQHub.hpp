#pragma once
#include "MQWorker.hpp"
#include "apostol/http.hpp"
#include <strings.h>

namespace apostol::mqservice
{
class Hub final : public Module {
    Application &app;
    std::string info;
    std::unique_ptr<WireWorker> worker;

    static void write(HttpResponse &out, Response answer)
    {
        out.set_status(static_cast<HttpStatus>(answer.status))
           .set_header("Content-Encoding","gzip")
           .set_body(std::move(answer.body),answer.content_type);
        if (!answer.wire_bytes.empty())
            out.set_header("MQ-Wire-Bytes",answer.wire_bytes.front());
    }

public:
    Hub(Application &app, std::string info) : app(app), info(std::move(info)) {}
    std::string_view name() const override { return "MQService"; }
    bool enabled() const override { return true; }

    void on_start() override
    {
        const auto &cfg = *app.module_config("MQService");
        worker = std::make_unique<WireWorker>(app.worker_loop(),info,field(cfg,"node"),credentials(app,cfg));
    }
    void on_stopping() override { if (worker) worker->stop(); }
    bool busy() const override { return worker && worker->busy(); }
    void on_stop() override
    {
        if (worker) worker->unregister();
        worker.reset();
    }

    bool execute(const HttpRequest &req, HttpResponse &out) override
    {
        if (req.path != root && !req.path.starts_with(std::string(root)+"/")) return false;
        auto header = [&](const char *key) {
            std::string value;
            bool seen = false;
            for (auto &[name,data] : req.headers)
                if (!strcasecmp(name.c_str(),key)) {
                    if (seen) return std::string{};
                    seen = true;
                    value = data;
                }
            return value;
        };
        Request r{req.path,header("Idempotency-Key"),header("Authorization"),{},
                  header("Content-Type"),header("Content-Encoding"),header("Accept-Encoding"),req.method};
        if (req.body.size() > limit || !req.query.empty()) {
            write(out,problem(r,400,"ERR-400-183"));
            return true;
        }
        r.body = req.body;
        std::weak_ptr<HttpConnection> conn = std::static_pointer_cast<HttpConnection>(req.connection_ctx);
        auto work = [request = std::move(r), providers = app.providers()](WireStore &store,
                            const Credentials &keys, std::stop_token) {
            return handle(store,keys,[&](const std::string &audience) {
                auto client = providers.find_default_by_client_id(audience);
                if (!client || client->algorithm != "HS256") return Provider{};
                return Provider{client->client_id,client->client_secret,
                                {client->issuers.begin(),client->issuers.end()}};
            },request);
        };
        if (worker && worker->submit(std::move(work),[conn](Response answer) {
                if (auto live = conn.lock(); live && !live->closed()) {
                    HttpResponse reply;
                    write(reply,std::move(answer));
                    live->send_response(reply);
                }
            }))
            out.set_deferred();
        else
            write(out,problem({},503,"exchange"));
        return true;
    }
};
} // namespace apostol::mqservice
