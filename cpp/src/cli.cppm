export module libctool.cli;

import std;
import libctool.abi;
import libctool.elf;
import libctool.index;
import libctool.packages;

// Argument dispatch and the four subcommands.  The contract is the same as the
// former Rust binary so libctool/compat and core/proc keep working unchanged.
export namespace libctool::cli {

constexpr std::string_view kUsage =
    "usage:\n"
    "  libc_tool_core extract-abi-tokens [PREFIX...]\n"
    "  libc_tool_core filter-package-urls <repo_root> <arch> <package_csv> [package_version] [package_filename]\n"
    "  libc_tool_core inspect-elf <path>\n"
    "  libc_tool_core build-index <db_path> <schema_version> <common_symbol_csv>\n"
    "  libc_tool_core --protocol-version";

int usage() {
    std::println(std::cerr, "{}", kUsage);
    return 2;
}

std::string read_stdin() {
    std::string text((std::istreambuf_iterator<char>(std::cin)),
                     std::istreambuf_iterator<char>());
    return text;
}

int extract_abi_tokens(const std::vector<std::string>& args) {
    const std::string text = read_stdin();
    for (const auto& token : abi::extract_tokens(text, args)) {
        std::println("{}", token);
    }
    return 0;
}

int filter_package_urls(const std::vector<std::string>& args) {
    // args[0] is the subcommand name itself
    if (args.size() < 5) return usage();

    packages::Request request;
    request.repo_root = args[1];
    request.arch = args[2];
    {
        std::string_view csv = args[3];
        std::size_t start = 0;
        while (start <= csv.size()) {
            const std::size_t comma = csv.find(',', start);
            const std::string_view piece = csv.substr(
                start, comma == std::string_view::npos ? std::string_view::npos : comma - start);
            if (!piece.empty()) request.package_names.emplace_back(piece);
            if (comma == std::string_view::npos) break;
            start = comma + 1;
        }
    }
    if (args.size() > 4 && !args[4].empty()) request.version = args[4];
    if (args.size() > 5 && !args[5].empty()) request.filename = args[5];

    for (const auto& line : packages::filter(request, read_stdin())) {
        std::println("{}", line);
    }
    return 0;
}

int inspect_elf_command(const std::vector<std::string>& args) {
    if (args.size() != 2) return usage();
    std::println("{}", elf::to_json(elf::parse_file(args[1])));
    return 0;
}

int build_index_command(const std::vector<std::string>& args) {
    if (args.size() != 4) return usage();

    const std::filesystem::path db_path{args[1]};
    std::uint32_t schema_version = 0;
    if (auto parsed = std::from_chars(args[2].data(), args[2].data() + args[2].size(), schema_version);
        parsed.ec != std::errc{}) {
        schema_version = 0;
    }

    std::vector<std::string> common_symbols;
    {
        std::string_view csv = args[3];
        std::size_t start = 0;
        while (start <= csv.size()) {
            const std::size_t comma = csv.find(',', start);
            const std::string_view piece = csv.substr(
                start, comma == std::string_view::npos ? std::string_view::npos : comma - start);
            if (!piece.empty()) common_symbols.emplace_back(piece);
            if (comma == std::string_view::npos) break;
            start = comma + 1;
        }
    }

    std::vector<std::filesystem::path> so_files;
    std::error_code error;
    for (const auto& item : std::filesystem::directory_iterator(db_path, error)) {
        const std::string name = item.path().filename().string();
        if (name.ends_with(".so")) so_files.push_back(item.path());
    }
    if (error) {
        std::println(std::cerr, "failed to read db path: {}", db_path.string());
        return 1;
    }
    std::ranges::sort(so_files, [](const auto& left, const auto& right) {
        return left.filename().string() < right.filename().string();
    });

    std::println("{}", index::build(so_files, schema_version, common_symbols, db_path));
    return 0;
}

int run(std::span<const std::string> argv) {
    if (argv.empty()) return usage();
    if (argv[0] == "--protocol-version") {
        if (argv.size() != 1) return usage();
        std::println("{{\"kind\":\"libc_tool_core.protocol\",\"schemaVersion\":1}}");
        return 0;
    }
    const std::string& command = argv[0];
    std::vector<std::string> args(argv.begin(), argv.end());

    if (command == "extract-abi-tokens") {
        args.erase(args.begin());
        return extract_abi_tokens(args);
    }
    if (command == "filter-package-urls") return filter_package_urls(args);
    if (command == "inspect-elf") return inspect_elf_command(args);
    if (command == "build-index") return build_index_command(args);
    return usage();
}

}  // namespace libctool::cli
