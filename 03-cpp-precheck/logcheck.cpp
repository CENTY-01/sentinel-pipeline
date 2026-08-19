// logcheck.cpp — Stage: pre-flight sanity check (C++)
//
// A small, fast utility that runs BEFORE the expensive Rust detection
// pass: computes an FNV-1a checksum of the log file (so you can tell if
// the file changed between runs) and a quick heuristic count of lines
// that don't look like well-formed access-log lines, so obviously broken
// input is caught early and cheaply.
//
// This is intentionally light — the heavy lifting in this project is
// Ruby (rule DSL + orchestration) and Rust (the detection engine).
//
// Build: g++ -std=c++17 -O2 -o logcheck logcheck.cpp
// Run:   ./logcheck ../data/access.log

#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>

// FNV-1a 64-bit hash — simple, fast, dependency-free.
uint64_t fnv1a(const std::string& data, uint64_t hash = 1469598103934665603ULL) {
    constexpr uint64_t FNV_PRIME = 1099511628211ULL;
    for (unsigned char c : data) {
        hash ^= c;
        hash *= FNV_PRIME;
    }
    return hash;
}

// Very cheap heuristic: a well-formed line should contain '[', ']', and
// two '"' characters (timestamp brackets + the quoted request). This
// isn't a real parser (that's the Rust engine's job) — just a fast
// smell test.
bool looksWellFormed(const std::string& line) {
    if (line.find('[') == std::string::npos) return false;
    if (line.find(']') == std::string::npos) return false;
    size_t firstQuote = line.find('"');
    if (firstQuote == std::string::npos) return false;
    size_t secondQuote = line.find('"', firstQuote + 1);
    if (secondQuote == std::string::npos) return false;
    return true;
}

int main(int argc, char** argv) {
    std::string path = argc > 1 ? argv[1] : "../data/access.log";

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "[cpp-precheck] ERROR: could not open " << path << "\n";
        return 1;
    }

    uint64_t hash = 1469598103934665603ULL; // FNV offset basis
    constexpr uint64_t FNV_PRIME = 1099511628211ULL;

    std::string line;
    long totalLines = 0;
    long malformedLines = 0;

    while (std::getline(in, line)) {
        ++totalLines;
        if (!looksWellFormed(line)) ++malformedLines;

        // Fold this line into the running file hash (including the
        // newline we stripped, represented by a sentinel byte, so line
        // boundaries still affect the hash).
        for (unsigned char c : line) {
            hash ^= c;
            hash *= FNV_PRIME;
        }
        hash ^= '\n';
        hash *= FNV_PRIME;
    }

    double malformedPct = totalLines > 0 ? (100.0 * static_cast<double>(malformedLines) / static_cast<double>(totalLines)) : 0.0;

    std::cout << "[cpp-precheck] File: " << path << "\n";
    std::cout << "[cpp-precheck] FNV-1a checksum: " << std::hex << hash << std::dec << "\n";
    std::cout << "[cpp-precheck] Total lines: " << totalLines << "\n";
    std::cout << "[cpp-precheck] Malformed-looking lines: " << malformedLines
              << " (" << malformedPct << "%)\n";

    if (malformedPct > 5.0) {
        std::cout << "[cpp-precheck] WARNING: more than 5% of lines look malformed. "
                     "Consider inspecting the log before running the Rust engine.\n";
        return 2;
    }

    std::cout << "[cpp-precheck] OK — file looks sane, proceeding.\n";
    return 0;
}
