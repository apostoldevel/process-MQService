#pragma once
#include "MQSession.hpp"
#include <libpq-fe.h>
#include <poll.h>
#include <optional>
#include <future>
#include <thread>
#include <stop_token>

namespace apostol::mqservice
{
using Parameter = std::optional<std::string>;
using Parameters = std::vector<Parameter>;

class Rows {
    std::unique_ptr<PGresult, decltype(&PQclear)> data;
public:
    explicit Rows(PGresult *p) : data(p, PQclear) {}
    PGresult *get() const { return data.get(); }
    int size() const { return PQntuples(get()); }
    Parameter value(int row, int col) const
    {
        require(row >= 0 && row < size() && col >= 0 && col < PQnfields(get()));
        if (PQgetisnull(get(), row, col))
            return {};
        return std::string(PQgetvalue(get(), row, col), PQgetlength(get(), row, col));
    }
    Parameter single() const
    {
        require(size() == 1 && PQnfields(get()) == 1);
        return value(0, 0);
    }
};

enum class ResultKind { command, peer, wire };

[[noreturn]] inline void database_error(PGresult *result, ResultKind kind)
{
    auto primary = PQresultErrorField(result, PG_DIAG_MESSAGE_PRIMARY);
    if (primary && kind != ResultKind::command) {
        std::string_view text(primary);
        if (text.starts_with("ERR-400-180: ")) throw Refusal::version;
        if (text.starts_with("ERR-400-181: ")) throw Refusal::session;
        if (text.starts_with("ERR-400-182: ")) throw Refusal::key;
        if (text.starts_with("ERR-400-183: ")) throw Refusal::protocol;
        if (text.starts_with("ERR-403-189: ")) throw Refusal::forbidden;
        if (kind == ResultKind::peer && text.starts_with("ERR-401-008: "))
            throw Refusal::unauthorized;
    }
    throw StorageFailure{};
}

// One connection per background thread. Abandon the connection on any
// failed transaction, including a lost commit reply. Never replay SQL here.
class Database {
    std::unique_ptr<PGconn, decltype(&PQfinish)> connection{nullptr, PQfinish};
    std::string address;
    std::stop_token stop;
    using Clock = std::chrono::steady_clock;
    Clock::time_point deadline;

    void check() const
    {
        if (stop.stop_requested() || Clock::now() >= deadline)
            throw StorageFailure{};
    }
    void wait(short events)
    {
        pollfd fd{PQsocket(connection.get()), events, 0};
        if (fd.fd < 0) throw StorageFailure{};
        for (;;) {
            check();
            int n = poll(&fd, 1, 50);
            if (n > 0) return;
            if (n < 0 && errno != EINTR) throw StorageFailure{};
        }
    }
    void connect()
    {
        check();
        // libpq may resolve hostnames synchronously. Only the startup task
        // owns its arguments and result, so cancellation can leave it to
        // dispose of a late connection without touching the worker.
        std::packaged_task<decltype(connection)()> start([info = address] {
            return decltype(connection)(PQconnectStart(info.c_str()), PQfinish);
        });
        auto pending = start.get_future();
        std::thread(std::move(start)).detach();
        while (pending.wait_for(std::chrono::milliseconds(50)) != std::future_status::ready)
            check();
        check();
        connection = pending.get();
        auto p = connection.get();
        if (!p) throw StorageFailure{};
        for (;;) {
            check();
            switch (PQconnectPoll(p)) {
            case PGRES_POLLING_OK:
                if (PQsetnonblocking(p, 1)) throw StorageFailure{};
                return;
            case PGRES_POLLING_READING: wait(POLLIN); break;
            case PGRES_POLLING_WRITING: wait(POLLOUT); break;
            default: throw StorageFailure{};
            }
        }
    }

public:
    explicit Database(std::string info, std::stop_token token = {})
        : address(std::move(info)), stop(token) {}

    Rows query(const char *sql, const Parameters &args = {}, ResultKind kind = ResultKind::wire)
    {
        check();
        auto p = connection.get();
        std::vector<const char *> values;
        for (auto &v : args) {
            if (v && v->find('\0') != std::string::npos) throw StorageFailure{};
            values.push_back(v ? v->c_str() : nullptr);
        }
        if (!p || !PQsendQueryParams(p, sql, values.size(), nullptr, values.data(), nullptr, nullptr, 0))
            throw StorageFailure{};
        while (int pending = PQflush(p)) {
            if (pending < 0) throw StorageFailure{};
            wait(POLLOUT);
        }
        auto next = [&] {
            while (PQisBusy(p)) {
                wait(POLLIN);
                if (!PQconsumeInput(p)) throw StorageFailure{};
            }
            return Rows(PQgetResult(p));
        };
        auto rows = next();
        if (!rows.get() || next().get()) throw StorageFailure{};
        auto expected = kind == ResultKind::command ? PGRES_COMMAND_OK : PGRES_TUPLES_OK;
        if (PQresultStatus(rows.get()) != expected) database_error(rows.get(), kind);
        return rows;
    }

    template<class F> void transaction(F body)
    {
        deadline = Clock::now() + std::chrono::seconds(30);
        try {
            if (!connection) connect();
            query("BEGIN ISOLATION LEVEL READ COMMITTED", {}, ResultKind::command);
            body();
            auto result = query("COMMIT", {}, ResultKind::command);
            if (std::string_view(PQcmdStatus(result.get())) != "COMMIT") throw StorageFailure{};
        } catch (...) {
            connection.reset();
            throw;
        }
    }
};

struct Binding {
    std::string peer, area, tenant, vessel, pem;
    bool operator==(const Binding &) const = default;
};

inline Binding resolve(Database &db, const std::string &node, const std::optional<Identity> &id)
{
    auto rows = id ? db.query("SELECT peer,area_id,tenant_id,vessel_id,verify_pem "
                              "FROM api.mq_wire_peer($1,$2,$3,$4,$5)",
                              {id->issuer,id->audience,id->subject,node,id->fingerprint}, ResultKind::peer)
                   : db.query("SELECT peer,area_id,tenant_id,vessel_id,verify_pem FROM api.mq_wire_remote($1)",
                              {node});
    if (!rows.size()) throw Refusal::forbidden;
    require(rows.size() == 1);
    Binding b{rows.value(0,0).value(),rows.value(0,1).value(),rows.value(0,2).value(),
              rows.value(0,3).value(),rows.value(0,4).value()};
    require(!b.peer.empty() && !b.pem.empty() && uuid(b.area) && uuid(b.tenant) && uuid(b.vessel));
    return b;
}

inline void lock_peer(Database &db, const Binding &before, const std::string &node,
                      const std::optional<Identity> &id, const Parameter &key)
{
    db.query("SELECT api.mq_wire_lock($1,$2::uuid)", {before.peer,key}).single();
    if (resolve(db,node,id) != before) throw Refusal::forbidden;
}
} // namespace apostol::mqservice
