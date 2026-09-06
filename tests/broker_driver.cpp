// Test-only driver. No plugin, account, or recovered signing key is loaded.
#include "fake_broker.h"
#include <csignal>
#include <fstream>
#include <iostream>

bool g_verbose = false;
double g_t0 = now_s();

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::signal(SIGPIPE, SIG_IGN);
    FakePrinterBroker broker;
    if (!broker.start("TESTSERIAL")) return 3;
    std::ofstream(argv[1]) << broker.printer_cert_pem;
    std::cout << broker.port << std::endl;
    std::string stop;
    std::getline(std::cin, stop);
    broker.stop();
}
