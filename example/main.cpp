#include <iostream>
#include <stack_unwind/unwinder.hpp>

__declspec(noinline) void inner_work() {
    auto trace = stack_unwind::unwinder::capture();
    std::cout << "[+] Live callstack capture (frames: " << trace.depth() << "):\n\n";
    std::cout << trace.to_string() << "\n";
}

__declspec(noinline) void sub_routine() {
    inner_work();
}

__declspec(noinline) void dispatch() {
    sub_routine();
}

void test_synthetic_unbacked_caller() {
    std::cout << "[*] Executing call from unbacked dynamic memory...\n";

    // Allocate executable memory outside of any legitimate module
    uint8_t* code = reinterpret_cast<uint8_t*>(
        VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    );

    // Assembly stub to call dispatch() from unbacked memory:
    // sub rsp, 28h
    // mov rax, <dispatch_addr>
    // call rax
    // add rsp, 28h
    // ret
    uint8_t stub[] = {
        0x48, 0x83, 0xEC, 0x28,
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xD0,
        0x48, 0x83, 0xC4, 0x28,
        0xC3
    };

    uintptr_t target = reinterpret_cast<uintptr_t>(dispatch);
    memcpy(stub + 6, &target, sizeof(target));
    memcpy(code, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), code, sizeof(stub));

    using StubFn = void(*)();
    auto fn = reinterpret_cast<StubFn>(code);
    fn();

    VirtualFree(code, 0, MEM_RELEASE);
}

int main() {
    std::cout << "==================================================\n"
              << "  stack-unwind: x64 Callstack & Ret-Check Demo     \n"
              << "==================================================\n\n";

    std::cout << "--- Scenario 1: Standard Legitimate Execution ---\n";
    dispatch();

    std::cout << "--- Scenario 2: Unbacked / Injected Caller Detection ---\n";
    test_synthetic_unbacked_caller();

    std::cout << "[+] SUCCESS: Callstack unwinding and return address verification completed.\n";
    return 0;
}
