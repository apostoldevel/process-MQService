#pragma once
#include "MQStore.hpp"
#include "apostol/application.hpp"
#include <condition_variable>
#include <fstream>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <unistd.h>

namespace apostol::mqservice
{
inline std::string contents(const std::string &path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("MQService: cannot read credential file");
    std::string data{std::istreambuf_iterator<char>(file), {}};
    if (data.empty() || file.bad()) throw std::runtime_error("MQService: empty or unreadable credential");
    return data;
}

inline Credentials credentials(Application &app, const Json &cfg)
{
    auto read = [&](const char *name) { return contents(app.resolve_path(field(cfg,name)).string()); };
    return Credentials(read("node_key_file"),read("node_cert_file"),read("node_ca_file"));
}

// A single outstanding job bounds both retained request data and database
// connections. Only the event loop owns the completion and HTTP context.
class WireWorker {
public:
    using Work = std::function<Response(WireStore &,const Credentials &,std::stop_token)>;
    using Completion = std::function<void(Response)>;

private:
    EventLoop &loop;
    int fd;
    std::mutex mutex;
    std::condition_variable_any ready;
    Work work;
    Completion done;
    Response response{500,{}};
    std::jthread thread;

    void run(std::stop_token stop, std::string info, std::string node, Credentials keys)
    {
        WireStore store{Database(std::move(info),stop),std::move(node)};
        for (;;) {
            Work task;
            {
                std::unique_lock lock(mutex);
                if (!ready.wait(lock,stop,[&] { return bool(work); })) return;
                task = std::exchange(work,{});
            }
            Response result{500,{}};
            try { result = task(store,keys,stop); }
            catch (...) { result = problem({},500,"exchange"); }
            {
                std::lock_guard lock(mutex);
                response = std::move(result);
            }
            while (eventfd_write(fd,1) < 0 && errno == EINTR) {}
        }
    }

    void dispatch()
    {
        eventfd_t n;
        int rc;
        do { rc = eventfd_read(fd,&n); } while (rc < 0 && errno == EINTR);
        loop.rearm_io(fd);
        if (rc || !done) return;
        std::unique_lock lock(mutex);
        auto result = std::move(response);
        lock.unlock();
        auto complete = std::exchange(done,{});
        complete(std::move(result));
    }

public:
    WireWorker(EventLoop &loop, std::string info, std::string node, Credentials keys)
        : loop(loop), fd(eventfd(0,EFD_NONBLOCK | EFD_CLOEXEC))
    {
        if (fd < 0) throw std::runtime_error("MQService: eventfd failed");
        try {
            sigset_t all, previous;
            sigfillset(&all);
            if (pthread_sigmask(SIG_BLOCK,&all,&previous))
                throw std::runtime_error("MQService: signal mask failed");
            struct Restore {
                sigset_t mask;
                ~Restore() { pthread_sigmask(SIG_SETMASK,&mask,nullptr); }
            } restore{previous};
            thread = std::jthread([this, info = std::move(info), node = std::move(node),
                                   keys = std::move(keys)](std::stop_token stop) mutable {
                run(stop,std::move(info),std::move(node),std::move(keys));
            });
            loop.add_io(fd,EPOLLIN,[this](uint32_t) { dispatch(); });
        } catch (...) {
            ::close(fd);
            throw;
        }
    }
    ~WireWorker()
    {
        stop();
        thread.join();
        ::close(fd);
    }
    void stop() { thread.request_stop(); }
    void unregister() { loop.remove_io(fd); }
    bool busy() const { return bool(done); }
    bool submit(Work task, Completion complete)
    {
        if (busy() || thread.get_stop_token().stop_requested()) return false;
        done = std::move(complete);
        {
            std::lock_guard lock(mutex);
            work = std::move(task);
        }
        ready.notify_one();
        return true;
    }
};
} // namespace apostol::mqservice
