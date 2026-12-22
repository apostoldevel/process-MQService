#pragma once

#ifdef WITH_POSTGRESQL

#include "apostol/process_module.hpp"
#include "MQWire.hpp"

#include "apostol/bot_session.hpp"
#include "apostol/logger.hpp"
#include "apostol/pg.hpp"

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace apostol
{

class Application;
MQRole mq_role(Application&);
void register_mq_worker(Application&);
class EventLoop;

namespace mqservice { class WireWorker; class Edge; }

// The command listener and service session stay on the process loop.
// A configured edge delegates each exchange call to its own thread.
class MQService final : public ProcessModule
{
public:
    std::string_view name() const override { return "mq-service"; }

    void on_start(EventLoop& loop, Application& app) override;
    void heartbeat(std::chrono::system_clock::time_point now) override;
    void on_stopping() override;
    bool busy() const override;
    void on_stop() override;

private:
    using time_point   = std::chrono::system_clock::time_point;
    using milliseconds = std::chrono::milliseconds;

    // ── Run mode ─────────────────────────────────────────────────────────────
    //
    // Changed on the fly by an mq_cmd command, never by a restart.
    //   automatic — session runs on the interval, and on an explicit request;
    //   manual    — session runs ONLY on an explicit "sync now";
    //   paused    — nothing runs; the channel is held until resumed.
    //
    enum class Mode { automatic, paused, manual };

    enum class Status { stopped, running };

    // ── State ────────────────────────────────────────────────────────────────

    static constexpr auto k_pool_beat = std::chrono::seconds(60);   // as the framework's pool timer

    // The process's own pool, as role postgres.exchange.user (OwnPool.hpp) —
    // never the process's helper pool. The framework neither beats nor stops a
    // pool it did not open: the two timers, on_stopping(), busy() and on_stop()
    // do it here. Order matters: pool_logger_ outlives own_pool_ (~PgPool logs
    // into it), own_pool_ outlives bot_ (BotSession holds a reference to it).
    std::unique_ptr<Logger>  pool_logger_;   // stderr at log.level (README: Logging)
    std::unique_ptr<PgPool>  own_pool_;
    int                      pool_timer_{-1}; // EventLoop::TimerId of the beat; -1 = none
    int                      stop_timer_{-1}; // EventLoop::TimerId of the stop round, from on_stopping()
    milliseconds             round_{0};       // the stop round, set in on_start() before the pool

    Logger*     logger_{nullptr};   // borrowed from Application
    EventLoop*  loop_{nullptr};     // borrowed from Application

    std::unique_ptr<BotSession> bot_;

#if defined(WITH_SSL) && defined(WITH_CURL)
    std::shared_ptr<mqservice::WireWorker> worker_;
    std::shared_ptr<mqservice::Edge> edge_;
    time_point retry_at_{};
    unsigned failures_{0};
    bool active_{false};
#endif
    Status status_{Status::stopped};
    Mode   mode_{Mode::automatic};

    time_point   next_tick_{};
    milliseconds interval_{60'000};   // 1 minute default; real defaults are per (channel, link) on mq.channel

    // An explicit "sync now" request, honoured on the next heartbeat.
    bool         sync_requested_{false};

    // ── mq_cmd intake ────────────────────────────────────────────────────────
    //
    // Commands arrive on LISTEN "mq_cmd". The notify callback only enqueues; the
    // queue is drained in the heartbeat, on the process's own event loop — the
    // pattern MessageServer uses for "outbox", so command handling never runs
    // inside libpq's notify dispatch.
    //
    std::vector<std::string> pending_cmds_;
    std::size_t              max_pending_{256};

    void on_command(std::string_view payload);
    void process_command_queue();
    void apply_command(std::string_view payload);

    // ── Session ──────────────────────────────────────────────────────────────

    void run_session();

    void load_config(Application& app);
    void cancel_timer(int& id) noexcept;
    void release_pool() noexcept;

    static const char* mode_name(Mode m) noexcept;
    static bool         parse_mode(std::string_view s, Mode& out) noexcept;
};

} // namespace apostol

#endif // WITH_POSTGRESQL
