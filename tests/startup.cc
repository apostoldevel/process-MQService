#include "MQService/MQService.hpp"
#include "apostol/application.hpp"
#include <cassert>
#include <iostream>

int main(int argc, char **argv)
{
    using namespace apostol;
    Application app;
    // Load the fixture without starting workers or opening a listener.
    if (app.run(argc, argv) != 0)
        return 1;
    assert(app.module_config("MQService"));
    EventLoop loop;
    MQService process;
    if (app.module_config("MQService")->at("enable") == false) {
        assert(mq_role(app) == MQRole::disabled);
        register_mq_worker(app);
        process.on_start(loop, app);
        process.on_stop();
        std::cout << "disabled startup passed\n";
        return 0;
    }
    if (!app.module_config("MQService")->contains("role")) {
        assert(mq_role(app) == MQRole::disabled);
        register_mq_worker(app);
        process.on_start(loop, app);
        process.on_stop();
        std::cout << "legacy startup passed\n";
        return 0;
    }
    auto refusal = [&](const char *expected) {
        for (bool worker : {false, true}) {
            try {
                if (worker)
                    register_mq_worker(app);
                else
                    process.on_start(loop, app);
                assert(false);
            } catch (const std::runtime_error &e) {
                assert(std::string(e.what()) == expected);
            }
        }
    };
    refusal("MQService: missing canonicalizer");
    set_mq_canonicalizer([](const mqservice::Json &v) { return v.dump(); });
    refusal("MQService: no transaction adapter registered");
    std::cout << "enabled startup refusal passed\n";
}
