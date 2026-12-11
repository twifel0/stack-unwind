# stack-unwind

header-only x64 callstack unwinder and return address validator in c++17.

walks windows x64 thread stacks using pe exception directory unwind tables (`RtlLookupFunctionEntry` / `RtlVirtualUnwind`) with no `dbghelp.dll` dependency, maps each `RIP` back to its owning module and pe section, and flags return frames pointing into unbacked or non-code pages.

### usage

```cpp
#include <stack_unwind/unwinder.hpp>
#include <iostream>

void inspect_stack() {
    auto trace = stack_unwind::unwinder::capture();
    if (trace.has_unbacked_frames()) {
        std::cerr << "unbacked return address on stack\n";
    }
    std::cout << trace.to_string() << '\n';
}
```

supports capturing the current thread or a suspended remote thread via `CONTEXT` (`capture_from_context`).

### example output

```text
FRAME RIP                 MODULE                SECTION     STATUS
--------------------------------------------------------------------------
0     0x7ff7960b6431      unwind_demo.exe       .text       VALID
1     0x1f635b80010       [unbacked/heap]       unknown     UNBACKED
2     0x7ff7960ba36c      unwind_demo.exe       .text       VALID
3     0x7fff133ce8d7      KERNEL32.DLL          .text       VALID
4     0x7fff13fa8d9c      ntdll.dll             .text       VALID
```

### build

```bash
cmake -B build
cmake --build build --config Release
```

### notes

- x64 only (relies on `.pdata` unwind metadata).
- leaf functions without a `RUNTIME_FUNCTION` entry fall back to popping `[rsp]` directly, matching standard x64 abi rules.

### license

mit
