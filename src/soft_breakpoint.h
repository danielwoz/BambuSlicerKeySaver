#pragma once
#include <cstdint>
#include <cstring>

// The software fallback emulates only a four-byte mov [rsp+disp8], r32.
// Reject other addressing modes, widths or registers before modifying text.
inline bool supported_accumulator_mov(const uint8_t* code, const char* reg) {
    if (code[0] != 0x89 || code[2] != 0x24) return false;
    if (std::strcmp(reg, "rax") == 0) return code[1] == 0x44;
    if (std::strcmp(reg, "rcx") == 0) return code[1] == 0x4c;
    if (std::strcmp(reg, "rdx") == 0) return code[1] == 0x54;
    return false;
}
