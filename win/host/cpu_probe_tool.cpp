#include "cpu_probe.hpp"
#include <cstdio>
int main() {
    double m = bbl::cpu_probe_mops();
    std::printf("mops=%.1f auto_step_us=%d\n", m, bbl::auto_step_us());
    return 0;
}
