#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <algorithm>

#if defined(_WIN32) || defined(_WIN64)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace stack_unwind {

    struct frame {
        uintptr_t rip = 0;
        uintptr_t rsp = 0;
        std::string module_name;
        uintptr_t module_base = 0;
        std::string section_name;
        bool is_unbacked = false;
        bool is_executable = false;

        bool is_valid() const {
            return !is_unbacked && is_executable && (section_name == ".text" || section_name == "CODE");
        }
    };

    struct trace_result {
        std::vector<frame> frames;

        bool has_unbacked_frames() const {
            for (const auto& f : frames) {
                if (f.is_unbacked) return true;
            }
            return false;
        }

        size_t depth() const {
            return frames.size();
        }

        std::string to_string() const {
            std::ostringstream ss;
            ss << std::left << std::setw(6) << "FRAME"
               << std::left << std::setw(20) << "RIP"
               << std::left << std::setw(22) << "MODULE"
               << std::left << std::setw(12) << "SECTION"
               << std::left << std::setw(14) << "STATUS" << "\n";
            ss << std::string(74, '-') << "\n";

            for (size_t i = 0; i < frames.size(); ++i) {
                const auto& f = frames[i];
                std::string status = f.is_unbacked ? "UNBACKED" : (f.is_valid() ? "VALID" : "ANOMALOUS");
                ss << std::left << std::setw(6) << i
                   << "0x" << std::hex << std::setw(18) << f.rip << std::dec
                   << std::left << std::setw(22) << f.module_name
                   << std::left << std::setw(12) << f.section_name
                   << std::left << std::setw(14) << status << "\n";
            }
            return ss.str();
        }
    };

    namespace detail {

        inline std::string query_address_info(uintptr_t addr, uintptr_t& out_base, std::string& out_sec, bool& out_unbacked, bool& out_exec) {
            out_base = 0;
            out_sec = "unknown";
            out_unbacked = true;
            out_exec = false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
                return "[invalid]";
            }

            out_exec = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

            HMODULE hMod = nullptr;
            if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   reinterpret_cast<LPCSTR>(addr), &hMod) && hMod) {
                out_base = reinterpret_cast<uintptr_t>(hMod);
                out_unbacked = false;

                char path[MAX_PATH]{};
                if (GetModuleFileNameA(hMod, path, MAX_PATH)) {
                    std::string s(path);
                    size_t idx = s.find_last_of("\\/");
                    std::string fname = (idx != std::string::npos) ? s.substr(idx + 1) : s;

                    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(hMod);
                    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(out_base + dos->e_lfanew);
                    auto* sec = IMAGE_FIRST_SECTION(nt);
                    uint32_t rva = static_cast<uint32_t>(addr - out_base);

                    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                        if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].Misc.VirtualSize) {
                            char sec_buf[9]{};
                            memcpy(sec_buf, sec[i].Name, 8);
                            out_sec = sec_buf;
                            break;
                        }
                    }
                    return fname;
                }
            }

            if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
                out_unbacked = true;
                return "[unbacked/heap]";
            }

            return "[unknown]";
        }

    } // namespace detail

    class unwinder {
    public:
        static trace_result capture_from_context(CONTEXT ctx, size_t max_depth = 64) {
            trace_result result;

#if defined(_WIN64)
            for (size_t i = 0; i < max_depth; ++i) {
                if (!ctx.Rip) break;

                frame f;
                f.rip = ctx.Rip;
                f.rsp = ctx.Rsp;
                f.module_name = detail::query_address_info(f.rip, f.module_base, f.section_name, f.is_unbacked, f.is_executable);
                result.frames.push_back(f);

                DWORD64 image_base = 0;
                auto* fn_entry = RtlLookupFunctionEntry(ctx.Rip, &image_base, nullptr);

                PVOID handler_data = nullptr;
                DWORD64 establisher_frame = 0;

                if (!fn_entry) {
                    // Leaf function: simulate return address pop
                    ctx.Rip = *reinterpret_cast<DWORD64*>(ctx.Rsp);
                    ctx.Rsp += 8;
                } else {
                    RtlVirtualUnwind(
                        UNW_FLAG_NHANDLER,
                        image_base,
                        ctx.Rip,
                        fn_entry,
                        &ctx,
                        &handler_data,
                        &establisher_frame,
                        nullptr
                    );
                }
            }
#endif
            return result;
        }

        static trace_result capture(size_t max_depth = 64, size_t skip_frames = 1) {
            CONTEXT ctx{};
#if defined(_WIN64)
            RtlCaptureContext(&ctx);
            auto full = capture_from_context(ctx, max_depth + skip_frames);
            if (skip_frames < full.frames.size()) {
                full.frames.erase(full.frames.begin(), full.frames.begin() + skip_frames);
            }
            return full;
#else
            return {};
#endif
        }

        static trace_result capture_thread(HANDLE hThread, size_t max_depth = 64) {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;

            SuspendThread(hThread);
            if (!GetThreadContext(hThread, &ctx)) {
                ResumeThread(hThread);
                return {};
            }
            ResumeThread(hThread);

            return capture_from_context(ctx, max_depth);
        }
    };

} // namespace stack_unwind
