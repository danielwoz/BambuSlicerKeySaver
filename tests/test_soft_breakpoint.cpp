#include "soft_breakpoint.h"
#include <cassert>

int main() {
    uint8_t code[] = {0x89, 0x44, 0x24, 0xf0};
    assert(supported_accumulator_mov(code, "rax"));
    assert(!supported_accumulator_mov(code, "rcx"));
    code[1] = 0x4c;
    assert(supported_accumulator_mov(code, "rcx"));
    code[1] = 0x54;
    assert(supported_accumulator_mov(code, "rdx"));
    assert(!supported_accumulator_mov(code, "rbx"));
    code[0] = 0x8b; // load instead of store
    assert(!supported_accumulator_mov(code, "rdx"));
    code[0] = 0x48; // REX/64-bit operation
    assert(!supported_accumulator_mov(code, "rdx"));
    code[0] = 0x89;
    code[1] = 0x94; // disp32 instead of disp8
    assert(!supported_accumulator_mov(code, "rdx"));
    code[1] = 0x54;
    code[2] = 0x25; // different base addressing
    assert(!supported_accumulator_mov(code, "rdx"));
}
