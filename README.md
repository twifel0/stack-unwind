# stack-unwind

lightweight x64 callstack unwinder & return address validator in c++17.

walks runtime callstacks on windows x64 through exception directory unwind tables without dbghelp.dll, resolves owning modules and section bounds, and identifies unbacked or anomalous return addresses.

### features

- **zero dbghelp dependency**: unwinds thread callstacks via `RtlLookupFunctionEntry` & `RtlVirtualUnwind` without symbol server or debugger attachments.
- **return address verification**: cross-references caller instruction pointers (`RIP`) with mapped pe module headers and section tables.
- **unbacked frame detection**: detects callstack spoofing, synthetic stack frames, and hijacked execution originating from private heap / unbacked memory pages.
- **thread introspection**: supports capturing the current thread or suspended remote threads by handle.
- **header-only**: clean c++17, zero external dependencies.

### example output

```text
==================================================
  stack-unwind: x64 Callstack & Ret-Check Demo     
==================================================

--- Scenario 1: Standard Legitimate Execution ---
[+] Live callstack capture (frames: 5):

FRAME RIP                 MODULE                SECTION     STATUS        
--------------------------------------------------------------------------
0     0x7ff7960b6431      unwind_demo.exe       .text       VALID         
1     0x7ff7960b6dfe      unwind_demo.exe       .text       VALID         
2     0x7ff7960ba36c      unwind_demo.exe       .text       VALID         
3     0x7fff133ce8d7      KERNEL32.DLL          .text       VALID         
4     0x7fff13fa8d9c      ntdll.dll             .text       VALID         

--- Scenario 2: Unbacked / Injected Caller Detection ---
[*] Executing call from unbacked dynamic memory...
[+] Live callstack capture (frames: 4):

FRAME RIP                 MODULE                SECTION     STATUS        
--------------------------------------------------------------------------
0     0x7ff7960b6431      unwind_demo.exe       .text       VALID         
1     0x1f635b80010       [unbacked/heap]       unknown     UNBACKED      
2     0x7ff7960ba36c      unwind_demo.exe       .text       VALID         
3     0x7fff133ce8d7      KERNEL32.DLL          .text       VALID         
```

### usage

```cpp
#include <stack_unwind/unwinder.hpp>
#include <iostream>

void inspect() {
    auto trace = stack_unwind::unwinder::capture();
    if (trace.has_unbacked_frames()) {
        std::cerr << "[-] warning: unbacked return address detected on stack!\n";
    }
    std::cout << trace.to_string() << '\n';
}
```

### build

```bash
cmake -B build
cmake --build build --config Release
```

### license

mit
